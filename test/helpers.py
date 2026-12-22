#!/usr/bin/env python3
import atexit
import json
import uuid
import queue
import logging
import psutil
import subprocess
import os
import socket
import ssl
import sys
import threading
import http.server
import socketserver
import hashlib
import datetime
import ipaddress
import tempfile
import xml.etree.ElementTree as ET
from base64 import b64decode, b64encode
from pathlib import Path
from time import sleep, monotonic

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# --- Patch subprocess.Popen to discard Firefox output ---
_original_popen = subprocess.Popen
def popen_no_output(args, **kwargs):
    if any("firefox" in str(arg).lower() for arg in args):
        kwargs["stdout"] = subprocess.DEVNULL
        kwargs["stderr"] = subprocess.DEVNULL
    return _original_popen(args, **kwargs)
subprocess.Popen = popen_no_output
# ---------------------------------------------------------------

from geckordp.actors.addon.addons import AddonsActor
from geckordp.actors.descriptors.tab import TabActor
from geckordp.actors.descriptors.web_extension import WebExtensionActor
from geckordp.actors.root import RootActor
from geckordp.actors.screenshot import ScreenshotActor
from geckordp.actors.web_console import WebConsoleActor
from geckordp.actors.events import Events
from geckordp.actors.targets.window_global import WindowGlobalActor
from geckordp.firefox import Firefox, _kill_instances
from geckordp.profile import ProfileManager
from geckordp.rdp_client import RDPClient

def kill_tree(proc, timeout=10):
    """Terminate a process and all its children. Killing only the browser
    leaves e.g. Tor Browser's tor daemon behind, which keeps holding the
    shared Tor data directory and ports and makes every later Tor Browser
    start fail with 'Tor exited during startup'."""
    try:
        procs = [psutil.Process(proc.pid)]
        procs += procs[0].children(recursive=True)
    except psutil.NoSuchProcess:
        return
    for p in procs:
        try:
            p.terminate()
        except psutil.NoSuchProcess:
            pass
    _, alive = psutil.wait_procs(procs, timeout=timeout)
    for p in alive:
        try:
            p.kill()
        except psutil.NoSuchProcess:
            pass

class Fatal(Exception):
    """A test failure that must not be retried."""

class Browser:
    # geckordp profile creation takes ~15s; do it once and clone per browser
    _template_profiles: dict = {}

    def __init__(self, override_firefox_path="", override_profiles_path="", additional_configs={}):
        self.host = "127.0.0.1"
        self.profile_name = f"geckordp-{uuid.uuid4()}"
        self.override_firefox_path = override_firefox_path
        self.pm = ProfileManager(override_firefox_path, override_profiles_path)
        template_key = (str(override_firefox_path), str(override_profiles_path))
        template = Browser._template_profiles.get(template_key)
        if template is None:
            template = f"geckordp-template-{uuid.uuid4()}"
            self.pm.create(template)
            # geckordp initializes the profile by launching the browser; kill
            # any instance that survived it, or its leftovers (e.g. the tor
            # daemon) block every later browser start
            for p in psutil.process_iter(["cmdline"]):
                if template in " ".join(p.info["cmdline"] or []):
                    kill_tree(p)
            Browser._template_profiles[template_key] = template
            atexit.register(self.pm.remove, template)
        self.pm.clone(template, self.profile_name, ignore_invalid_files=True)
        profile = self.pm.get_profile_by_name(self.profile_name)
        self.profile_path = profile.path
        profile.set_required_configs()
        profile.set_config("browser.shell.checkDefaultBrowser", False)
        profile.set_config("browser.startup.couldRestoreSession.count", -1)
        profile.set_config("dom.disable_open_during_load", False)
        profile.set_config("termsofuse.bypassNotification", True)
        profile.set_config("termsofuse.acceptedVersion", 5)
        profile.set_config("termsofuse.acceptedDate", "1766000000000")
        for key, value in additional_configs.items():
            profile.set_config(key, value)
        logging.info(f"Profile {self.profile_name} created.")
        subprocess.Popen(["pkill", "-f", f'\\-P {self.profile_name}']) # TBB hack

    def start(self, headless=False, start="about:blank", flags=None, port=6000):
        self.port = port
        flags = list(flags or [])
        if headless:
            flags.append("-headless")
        # fail fast if a stale browser still holds the debugger port; the RDP
        # client would otherwise silently connect to the wrong instance
        try:
            socket.create_connection((self.host, self.port), timeout=0.2).close()
            stale = True
        except OSError:
            stale = False
        if stale:
            raise RuntimeError(f"debugger port {self.port} is already in use")
        # wait=False skips geckordp's slow CPU-settle heuristic; we poll the
        # debugger port and the console instead
        self.proc = Firefox.start(start, self.port, self.profile_name, flags, self.override_firefox_path, False, False)
        logging.info("Firefox started.")
        try:
            deadline = monotonic() + 30
            while True:
                if self.proc.poll() is not None:
                    raise RuntimeError(
                        f"firefox exited during startup (code {self.proc.returncode})")
                try:
                    socket.create_connection((self.host, self.port), timeout=1).close()
                    break
                except OSError:
                    if monotonic() > deadline:
                        raise RuntimeError(f"debugger port {self.port} did not open within 30s")
                    sleep(0.1)
            self.client = RDPClient()
            self.client.connect(self.host, self.port)
            logging.info("RDP connection established.")
            self.root = RootActor(self.client)
            # a navigate() sent before the tab can service actor requests is
            # silently dropped, so wait until a console evaluation works
            while True:
                try:
                    if self.execute("true") is True:
                        break
                except Exception:
                    pass
                if monotonic() > deadline:
                    raise RuntimeError("browser tab not responsive within 30s")
                sleep(0.1)
        except Exception:
            # teardown never runs if start fails; don't leak the browser
            kill_tree(self.proc)
            raise
    
    def destroy(self):
        self.client.disconnect()
        logging.info("RDP disconnected.")
        try:
            _kill_instances()
            subprocess.Popen(["pkill", "-f", f'\\-p {self.profile_name}']) # TBB hack
            logging.info("Firefox process killed.")
        except:
            pass
        # Wait for exit and port release, or the next test's RDP client can
        # connect to this dying instance.
        proc = getattr(self, "proc", None)
        if proc is not None:
            kill_tree(proc)
        if hasattr(self, "port"):
            deadline = monotonic() + 10
            while True:
                try:
                    socket.create_connection((self.host, self.port), timeout=0.2).close()
                except OSError:
                    break
                if monotonic() > deadline:
                    logging.warning(f"debugger port {self.port} still open after kill")
                    break
                sleep(0.1)
        try:
            self.pm.remove(self.profile_name)
            logging.info(f"Profile {self.profile_name} removed.")
        except:
            pass

    def trust_cert(self, cert_path, port, dnsnames = []):
        """Add a certificate override for 127.0.0.1:port via cert_override.txt."""
        with open(cert_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        der_data = cert.public_bytes(serialization.Encoding.DER)
        sha256 = hashlib.sha256(der_data).hexdigest()
        fingerprint = ":".join(sha256[i:i+2].upper() for i in range(0, len(sha256), 2))
        db_key = b64encode(der_data).decode("ascii")
        override_file = self.profile_path / "cert_override.txt"
        with open(override_file, "a") as f:
            f.write(f"127.0.0.1:{port}\tOID.2.16.840.1.101.3.4.2.1\t{fingerprint}\t{db_key}\n")
            for name in dnsnames:
                f.write(f"{name}:{port}\tOID.2.16.840.1.101.3.4.2.1\t{fingerprint}\t{db_key}\n")

    def _list_addons(self, timeout=15):
        # geckordp returns None on transient RDP timeouts; retry
        deadline = monotonic() + timeout
        while True:
            addons = self.root.list_addons()
            if addons is not None:
                return addons
            if monotonic() > deadline:
                raise RuntimeError(f"list_addons unresponsive for {timeout}s")
            logging.warning("list_addons returned None, retrying")
            sleep(0.5)

    def install_extension(self, path):
        root_actor_ids = self.root.get_root()
        addons = [addon for addon in self._list_addons() if path in addon.get("url", "")]
        if not addons:
            logging.info(f"Installing temporary addon from {path}")
            response = AddonsActor(self.client, root_actor_ids["addonsActor"]).install_temporary_addon(path)
            addon_id = response.get("id")
            if addon_id is None:
                logging.error(f"Addon failed to load:\n{json.dumps(response, indent=2)}")
                return None
            logging.info(f"Addon {addon_id} installed.")
            return addon_id
        else:
            logging.info("Addon already installed")
            return addons[0].get("id")

    def attach_extension_console(self, addon_match="webcat"):
        # Subscribe to console-message resources from the extension's targets
        addons = self._list_addons()
        addon = next(
            (a for a in addons
             if addon_match in (a.get("id") or "")
             or addon_match in (a.get("name") or "").lower()
             or addon_match in (a.get("url") or "")),
            None,
        )
        if addon is None:
            raise RuntimeError(f"no addon matching {addon_match!r} in {addons!r}")
        watcher_resp = self.client.send_receive({"to": addon["actor"], "type": "getWatcher"})
        watcher_actor = watcher_resp.get("actor")
        if not watcher_actor:
            raise RuntimeError(f"no watcher actor in {watcher_resp!r}")

        self._ext_logs = []
        attached_targets = set()
        def on_resources(data):
            for entry in data.get("array", []):
                if len(entry) >= 2 and entry[0] == "console-message":
                    self._ext_logs.extend(entry[1])
        def on_target(data):
            tg = data.get("target", {})
            actor = tg.get("actor")
            if actor and actor not in attached_targets:
                attached_targets.add(actor)
                if tg.get("url", "").endswith("/_generated_background_page.html"):
                    self._ext_console_id = tg.get("consoleActor")
                self.client.add_event_listener(
                    actor, Events.Watcher.RESOURCES_AVAILABLE_ARRAY, on_resources
                )
        self.client.add_event_listener(
            watcher_actor, Events.Watcher.TARGET_AVAILABLE_FORM, on_target
        )
        self.client.send_receive({
            "to": watcher_actor, "type": "watchTargets", "targetType": "frame",
        })
        self.client.send_receive({
            "to": watcher_actor, "type": "watchResources",
            "resourceTypes": ["console-message", "error-message"],
        })
        self._ext_watcher_actor = watcher_actor

    def extension_logs(self):
        return list(getattr(self, "_ext_logs", []))

    def current_tab(self):
        return self.root.current_tab()

    def screenshot(self, path):
        """Save the whole browser window, toolbar included, as a PNG."""
        parent = next(p for p in self.client.send_receive({"to": "root", "type": "listProcesses"})["processes"] if p["isParent"])
        window = self.client.send_receive({"to": parent["actor"], "type": "getTarget"})["process"]
        # shortcut: Firefox renders only the first capture per session, later ones are blank; use a fresh browser per shot
        shot = ScreenshotActor(self.client, self.root.get_root()["screenshotActor"]).capture(
            browsing_context_id=window["browsingContextID"], fullpage=False, delay_sec=1)
        Path(path).write_bytes(b64decode(shot["value"]["data"].split(",", 1)[1]))

    def navigate(self, url):
        current_tab = self.current_tab()
        tab = TabActor(self.client, current_tab["actor"])
        actor_ids = tab.get_target()
        web = WindowGlobalActor(self.client, actor_ids["actor"])
        logging.info(f"Navigating to {url}")
        return web.navigate_to(url)
    
    def execute(self, javascript, in_extension=False, retries=3):
        # A tab that navigates while being evaluated (the extension replacing
        # it with the error page, for one) stops answering on the old target;
        # resolve the target again and retry
        for attempt in range(retries):
            if in_extension:
                console_actor_id = self._ext_console_id
            else:
                current_tab = self.current_tab()
                tab = TabActor(self.client, current_tab["actor"])
                actor_ids = tab.get_target()
                console_actor_id = actor_ids["consoleActor"]

            logging.info(f"Executing js...")
            try:
                return self.evaluate_js_sync(console_actor_id, javascript)
            except queue.Empty:
                if attempt == retries - 1:
                    raise
                logging.warning("evaluation timed out, retrying on the current target")
                sleep(1)

    def assert_page_text(self, expected, timeout=10):
        """Wait for the expected body text while the extension replaces the page."""
        deadline = monotonic() + timeout
        while True:
            text = self.execute("document.body?.textContent ?? ''")
            if "__WEBCAT_" in text:
                raise Fatal(f"Marker leaked to response content: {text}")
            if expected in text:
                return
            if monotonic() >= deadline:
                raise AssertionError(f"Expected {expected!r} in page text, got {text!r}")
            sleep(0.5)

    def evaluate_js_sync(self, console_actor_id, code, timeout=10):
        """
        Evaluates JavaScript asynchronously via the WebConsoleActor, waits for a result,
        then extracts the returned JSON string and parses it.
        """
        result_queue = queue.Queue()

        def on_eval(data):
            result_queue.put(data)

        self.client.add_event_listener(console_actor_id, Events.WebConsole.EVALUATION_RESULT, on_eval)
        console = WebConsoleActor(self.client, console_actor_id)
        console.start_listeners([])
        console.evaluate_js_async(code)
        eval_result = result_queue.get(timeout=timeout)

        result_field = eval_result.get("result")
        if isinstance(result_field, dict) and "value" in result_field:
            value = result_field["value"]
        else:
            value = result_field

        return value

class TorBrowser(Browser): 
    class SecurityLevel:
        Standard = 4
        Safer = 2
        Safest = 1

        @staticmethod
        def _get_config(level):
            if level < TorBrowser.SecurityLevel.Safest or level > TorBrowser.SecurityLevel.Standard:
                raise RuntimeError(f"unrecognized security level '{level}'")
            defaults = {
                # https://gitlab.torproject.org/tpo/applications/tor-browser/-/blob/tor-browser-150.0a1-16.0-2/toolkit/components/securitylevel/SecurityLevel.sys.mjs?ref_type=heads#L253
                "javascript.options.ion":                   [ None, False, False, False,  True ],
                "javascript.options.baselinejit":           [ None, False, False, False,  True ],
                "javascript.options.native_regexp":         [ None, False, False, False,  True ],
                "mathml.disabled":                          [ None,  True,  True,  True, False ],
                "gfx.font_rendering.graphite.enabled":      [ None, False, False, False,  True ],
                "gfx.font_rendering.opentype_svg.enabled":  [ None, False, False, False,  True ],
                "svg.disabled":                             [ None,  True, False, False, False ],
                "javascript.options.asmjs":                 [ None, False, False, False, False ],
                "javascript.options.wasm":                  [ None,  True,  True,  True,  True ],
            }
            config = {
                "browser.security_level.security_slider": level,
                "browser.security_level.noscript_inited": False,
            }
            for key, values in defaults.items():
                config[key] = values[level]
            return config

    @staticmethod
    def get_binary_path():
        if sys.platform == "darwin":
            path = Path("/Applications/Tor Browser.app/Contents/MacOS/firefox")
            if path.exists():
                return path
            raise RuntimeError("Tor Browser.app not found in /Applications")
        try:
            return Path(subprocess.check_output(["which", "start-tor-browser"]).decode().strip())
        except subprocess.CalledProcessError:
            raise RuntimeError("'start-tor-browser' not found in $PATH")

    @staticmethod
    def get_profiles_path():
        if sys.platform == "darwin":
            return Path.home() / "Library" / "Application Support" / "TorBrowser-Data" / "Browser"
        return Path(os.path.dirname(TorBrowser.get_binary_path())).joinpath("TorBrowser/Data/Browser/")

    def __init__(self, override_tbb_path="", override_profiles_path="", additional_configs:dict={}, allowed_addons=[], security_level=4):
        if override_tbb_path == "":
            override_tbb_path = TorBrowser.get_binary_path()
        if override_profiles_path == "":
            override_profiles_path = TorBrowser.get_profiles_path()
        additional_configs = additional_configs.copy()
        additional_configs["network.proxy.allow_hijacking_localhost"] = False
        if security_level != TorBrowser.SecurityLevel.Standard:
            additional_configs.update(TorBrowser.SecurityLevel._get_config(security_level))
        super().__init__(override_tbb_path, override_profiles_path, additional_configs)
        if len(allowed_addons) > 0:
            with open(self.profile_path.joinpath("extension-preferences.json"), "r") as file:
                prefs = json.load(file)
            for addon in allowed_addons:
                prefs[addon] = {
                    "permissions": ["internal:privateBrowsingAllowed"],
                    "origins": [],
                    "data_collection": []
                }
            with open(self.profile_path.joinpath("extension-preferences.json"), "w") as file:
                json.dump(prefs, file)

class FenixBrowser(Browser):
    """Firefox for Android on a rooted emulator (a google_apis image, where
    `adb root` works) so its profile and preferences can be seeded before the
    first start. The host test servers are reached through `adb reverse`, the
    debugger socket through `adb forward`."""
    package = "org.mozilla.firefox"  # the release channel id; nightly is org.mozilla.fenix
    device_tmp = "/data/local/tmp/webcat"

    def __init__(self, additional_configs={}):
        self.host = "127.0.0.1"
        self.profile_path = Path(tempfile.mkdtemp())
        configs = {
            "devtools.debugger.prompt-connection": False,
            "devtools.chrome.enabled": True,
            # Fenix blocks window.open() from the console. The desktop profile
            # sets this too.
            "dom.disable_open_during_load": False,
            **additional_configs,
        }
        with open(self.profile_path / "user.js", "w") as f:
            for key, value in configs.items():
                f.write(f"user_pref({json.dumps(key)}, {json.dumps(value)});\n")

    def adb(self, *args):
        p = subprocess.run(["adb", *args], capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"adb {' '.join(args)}: {p.stderr.strip() or p.stdout.strip()}")
        return p.stdout

    @staticmethod
    def shared_prefs(prefs):
        """An Android SharedPreferences file, where Fenix keeps its settings."""
        root = ET.Element("map")
        for name, value in prefs.items():
            tag = {bool: "boolean", int: "int"}[type(value)]
            ET.SubElement(root, tag, name=name, value=str(value).lower())
        return ET.tostring(root, encoding="unicode", xml_declaration=True)

    def start(self, headless=False, start="about:blank", flags=None, port=6000):
        self.port = port
        self.adb("root")
        self.adb("wait-for-device")
        self.adb("shell", "pm", "clear", self.package)
        # Fenix only starts the debugger server when its own setting is on,
        # and shows onboarding until marked done
        prefs = self.profile_path / "shared_prefs"
        prefs.mkdir(exist_ok=True)
        (prefs / "fenix_preferences.xml").write_text(self.shared_prefs({
            "pref_key_remote_debugging": True,
            "pref_key_telemetry": False,
        }))
        (prefs / "fenix.onboarding.xml").write_text(self.shared_prefs({
            "fenix.onboarding.last_version": 1,
        }))
        mozilla = self.profile_path / "files" / "mozilla"
        (mozilla / "webcat.default").mkdir(parents=True, exist_ok=True)
        (mozilla / "profiles.ini").write_text(
            "[General]\nStartWithLastProfile=1\n\n"
            "[Profile0]\nName=default\nIsRelative=1\nPath=webcat.default\nDefault=1\n")
        for name in ("user.js", "cert_override.txt"):
            if (self.profile_path / name).exists():
                os.replace(self.profile_path / name, mozilla / "webcat.default" / name)
        self.adb("shell", "rm", "-rf", self.device_tmp)
        self.adb("push", str(self.profile_path), self.device_tmp)
        # files must end up owned and SELinux-labelled as the app's own
        data = f"/data/data/{self.package}"
        self.adb("shell", f"cp -r {self.device_tmp}/. {data} && chown -R $(stat -c %U:%G {data}) {data} && restorecon -RD {data}")
        self.adb("reverse", "tcp:8443", "tcp:8443")
        self.adb("reverse", "tcp:1234", "tcp:1234")
        self.adb("forward", f"tcp:{port}", f"localabstract:{self.package}/firefox-debugger-socket")
        self.adb("shell", "am", "start", "-W", "-a", "android.intent.action.VIEW", "-d", start,
                 "-n", f"{self.package}/org.mozilla.fenix.IntentReceiverActivity")
        logging.info("Fenix started.")
        deadline = monotonic() + 180
        try:
            # Gecko opens the debugger socket well after the activity shows
            while f"{self.package}/firefox-debugger-socket" not in self.adb("shell", "cat", "/proc/net/unix"):
                if monotonic() > deadline:
                    raise RuntimeError("debugger socket did not open within 180s")
                sleep(1)
            self.client = RDPClient(timeout_sec=20)
            self.client.connect(self.host, self.port)
            self.root = RootActor(self.client)
            while True:
                try:
                    if self.current_tab() and self.execute("true") is True:
                        break
                except Exception as e:
                    logging.info(f"tab not ready: {e!r}")
                if monotonic() > deadline:
                    raise RuntimeError("browser tab not responsive within 180s")
                sleep(1)
        except Exception:
            self.destroy()
            raise
        logging.info("RDP connection established.")

    def current_tab(self):
        # Fenix reports no tab as selected; it shows the newest one
        tabs = self.root.list_tabs() or []
        return next((t for t in tabs if t.get("selected")), tabs[-1] if tabs else None)

    def destroy(self):
        try:
            self.client.disconnect()
        except Exception:
            pass
        self.adb("shell", "am", "force-stop", self.package)
        for args in (("forward", "--remove", f"tcp:{self.port}"),
                     ("reverse", "--remove", "tcp:8443"), ("reverse", "--remove", "tcp:1234")):
            try:
                self.adb(*args)
            except RuntimeError:
                pass  # never set up when start failed early

    def install_extension(self, path):
        device_path = f"{self.device_tmp}/{os.path.basename(path)}"
        self.adb("push", path, device_path)
        return super().install_extension(device_path)

class Hook:
    type = "text/plain"
    delay = None
    headers = {}
    status = 200
    def __init__(self, data, type=None, base64=False, delay=None, headers={}, status=None):
        if isinstance(data, Hook):
            self.data = data.data
            self.type = data.type
            self.delay = data.delay
            self.headers = data.headers
            self.status = data.status
        elif base64:
            self.data = b64decode(data)
        else:
            self.data = data
        if type is not None:
            self.type = type
        if delay is not None:
            self.delay = delay
        if status is not None:
            self.status = status
        self.headers = self.headers | headers

class Server:
    class MultiThreadedServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True

    _served = threading.Condition()
    _counts: dict[str,int] = {}

    def __init__(self, root=".", headers={}, hooks={}, ssl_cert=None, ssl_key=None):
        self.root = os.path.abspath(root)
        self.headers = headers.copy()
        self.hooks = hooks.copy()
        self.ssl_cert = ssl_cert
        self.ssl_key = ssl_key
        if self.ssl_cert and self.ssl_key:
            self.port = 8443
        else:
            self.port = 8080

    def start(self):
        root, headers, hooks, served, counts = self.root, self.headers, self.hooks, self._served, self._counts

        class Handler(http.server.SimpleHTTPRequestHandler):
            def translate_path(self, path):
                return os.path.join(root, path.lstrip("/").split("?", 1)[0])

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                if path in hooks:
                    hook = hooks[path]
                    if type(hook) is bytes:
                        self.send_response(200)
                        self.send_header("Content-Type", "text/plain")
                        self.end_headers(hook)
                        self.wfile.write(hook)
                    else:
                        self.send_response(hook.status)
                        self.send_header("Content-Type", hook.type)
                        self.end_headers(hook.data, hook.headers, hook.delay)
                        self.wfile.write(hook.data)

                else:
                    super().do_GET()
                
                with served:
                    counts[path] = counts.get(path, 0) + 1
                    served.notify_all()

            def end_headers(self, data=None, override={}, delay=None):
                h = {} if data is None else {"Content-Length": f"{len(data)}"}
                h.update(headers)
                h.update(override)
                for k, v in h.items(): self.send_header(k, v)
                if delay is not None:
                    sleep(delay)
                super().end_headers()

            def log_message(self, *a): pass  # suppress logs

        self.httpd = Server.MultiThreadedServer(("127.0.0.1", self.port), Handler)
        if self.ssl_cert and self.ssl_key:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.ssl_cert, self.ssl_key)
            self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join()

    def url(self, hostname="127.0.0.1"):
        scheme = "https" if self.ssl_cert else "http"
        return f"{scheme}://{hostname}:{self.port}"
    
    class _Wait:
        def __init__(self, server, paths):
            self.server = server
            self.paths = paths
            self.timeout = False

        def __enter__(self):
            lock = threading.Lock()
            lock.acquire()
            self.thread = threading.Thread(target=self._wait, args=(lock,))
            self.thread.start()
            lock.acquire()

        def __exit__(self, exc_type, exc, tb):
            self.thread.join()
            if self.timeout:
                raise RuntimeError(f"timeout waiting for '{"', '".join(self.counts.keys())}'")
            sleep(0.5) # minimal sleep to allow the browser to process the last response

        def _wait(self, lock):
            with self.server._served:
                lock.release()
                self.counts = {}
                for path in self.paths:
                    self.counts[path] = self.server._counts.get(path, 0)
                while True:
                    if not self.server._served.wait(15):
                        self.timeout = True
                        break
                    for path, count in list(self.counts.items()):
                        if self.server._counts.get(path, 0) > count:
                            del self.counts[path]
                    if len(self.counts) == 0:
                        break
    
    def wait_for(self, paths):
        return Server._Wait(self, paths)

def generate_ssl_cert(output_dir, dnsnames=[]):
    """Generate a self-signed certificate for 127.0.0.1."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    names = [x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
    names.extend(map(lambda name: x509.DNSName(name), dnsnames))
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(output_dir, "cert.pem")
    key_path = os.path.join(output_dir, "key.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
    return cert_path, key_path

class UpdateServer:
    @staticmethod
    def canonicalize(host: str):
        parts = host.split(".")
        parts.reverse()
        return f"canonical/.{".".join(parts)}"
    
    def __init__(us):
        us._reschedule_in = None
        us._reschedule_once = False
        us._update_served = threading.Condition()
        us._update_count = 0
        us._hosts = {}

    def start(us):
        class Handler(http.server.SimpleHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/list.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    leaves = []
                    for host, hash in us._hosts.items():
                        leaves.append([UpdateServer.canonicalize(host), f"0A{len(hash):x}{hash}"])
                    list = {
                        "leaves": leaves,
                        "proof": {
                            "app_hash": "00"*32,
                            "canonical_root_hash": "00"*32,
                        }
                    }
                    self.wfile.write(json.dumps(list).encode())
                    with us._update_served:
                        us._update_count += 1
                        us._update_served.notify_all()
                elif self.path == "/block.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    now = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
                    block = {
                        "signed_header": {
                            "header": {
                                "chain_id": "webcat-test-02",
                                "height": "0",
                                "app_hash": "",
                                "last_block_id": {
                                    "hash": "00"*32,
                                    "parts": {
                                        "hash": "00"*32,
                                        "total": 1,
                                    },
                                },
                                "last_commit_hash": "00"*32,
                                "data_hash": "00"*32,
                                "validators_hash": "00"*32,
                                "next_validators_hash": "00"*32,
                                "consensus_hash": "00"*32,
                                "app_hash": "00"*32,
                                "last_results_hash": "00"*32,
                                "evidence_hash": "00"*32,
                                "proposer_address": "00"*20,
                                "time": now,
                            },
                            "commit": {
                                "height": "0",
                                "round": 0,
                                "block_id": {
                                    "hash": "00"*32,
                                    "parts": {
                                        "hash": "00"*32,
                                        "total": 1,
                                    }
                                },
                                "signatures": [
                                    {
                                        # BLOCK_ID_FLAG_COMMIT; the test build mocks
                                        # verifyCommit, but importCommit still requires
                                        # a well-formed signature entry.
                                        "block_id_flag": 2,
                                        "validator_address": "00"*20,
                                        "timestamp": now,
                                        "signature": "AA"*43+"==",
                                    },
                                ],
                            },
                        },
                    }
                    if us._reschedule_in:
                        block["__WEBCAT_TEST_SCHEDULE_UPDATE__"] = us._reschedule_in
                        if us._reschedule_once:
                            us._reschedule_in = None
                    self.wfile.write(json.dumps(block).encode())
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *a): pass  # suppress logs

        us.httpd = socketserver.TCPServer(("127.0.0.1", 1234), Handler, False)
        us.httpd.allow_reuse_address = True
        us.httpd.server_bind()
        us.httpd.server_activate()
        us.thread = threading.Thread(target=us.httpd.serve_forever, daemon=True)
        us.thread.start()

    def stop(us):
        us.httpd.shutdown()
        us.httpd.server_close()
        us.thread.join()

    def set(us, host, hash):
        us._hosts[host] = hash

    def reschedule(us, time_in_seconds: float, once=False):
        us._reschedule_in = time_in_seconds
        us._reschedule_once = once

    def update_count(us):
        """Fetch count so far; pass to wait_for_update() as `since`."""
        with us._update_served:
            return us._update_count

    def wait_for_update(us, since=0, timeout=60, settle=1.0):
        """Block until list.json has been served more than `since` times.
        Snapshot `since` before installing the extension, so a fetch
        landing early is still counted. `settle` then gives the extension
        time to finish applying the update: a page load overlapping that
        tail can wedge response filtering and freeze the page mid-load."""
        deadline = monotonic() + timeout
        with us._update_served:
            while us._update_count <= since:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise RuntimeError(f"no update fetch within {timeout}s")
                us._update_served.wait(remaining)
        sleep(settle)
