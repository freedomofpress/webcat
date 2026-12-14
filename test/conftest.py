import os
import tempfile
import pytest
import json
import canonicaljson
import hashlib
import logging

from helpers import Browser, UpdateServer, Server, TorBrowser, AndroidBrowser, generate_ssl_cert
from sigsum import BundleGenerator
from pytest_benchmark.fixture import BenchmarkFixture

logging.getLogger("geckordp").setLevel(logging.CRITICAL)
logging.getLogger("psutil").setLevel(logging.CRITICAL)
logging.getLogger().setLevel(logging.WARNING)

_firefox_skips = {
    "corrupted_serviceworker_test-in_frame": "ServiceWorkers disabled in frames",
    "corrupted_sharedworker_test-in_frame": "SharedWorkers of cross-site frames are cancelled",
}

_tbb_skips = {
    "corrupted_serviceworker_test": "ServiceWorkers not supported in Tor Browser",
    "basic_test-in_frame": "SharedWorkers in frames not supported in Tor Browser",
    "corrupted_wasm_test-in_frame": "SharedWorkers in frames not supported in Tor Browser",
    "corrupted_wasm_fetch_test-in_frame": "SharedWorkers in frames not supported in Tor Browser",
    "corrupted_wasm_worker_test-in_frame": "SharedWorkers in frames not supported in Tor Browser",
    "corrupted_sharedworker_test-in_frame": "SharedWorkers in frames not supported in Tor Browser",
    "corrupted_wasm_audioworklet_test-in_frame": "SharedWorkers in frames not supported in Tor Browser",
    "corrupted_wasm_inline_test-in_frame": "SharedWorkers in frames not supported in Tor Browser",
    "corrupted_wasm_frame_test-in_frame": "SharedWorkers in frames not supported in Tor Browser",
}
_tbb_safer_skips = {
    "basic_test": "WebAssembly not available at this security level",
    "corrupted_wasm_test": "WebAssembly not available at this security level",
    "corrupted_wasm_fetch_test": "WebAssembly not available at this security level",
    "corrupted_wasm_worker_test": "WebAssembly not available at this security level",
    "corrupted_wasm_audioworklet_test": "WebAssembly not available at this security level",
    "corrupted_wasm_inline_test": "WebAssembly not available at this security level",
    "corrupted_wasm_frame_test": "WebAssembly not available at this security level",
}
_tbb_safest_skips = {
    "in_frame": "JavaScript fully disabled at this security level",
    "navigation_race": "JavaScript fully disabled at this security level",
    "no_wasm_test": "JavaScript fully disabled at this security level",
    "corrupted_js_test": "JavaScript fully disabled at this security level",
    "corrupted_worker_test": "JavaScript fully disabled at this security level",
    "corrupted_sharedworker_test": "JavaScript fully disabled at this security level",
    "corrupted_audioworklet_test": "JavaScript fully disabled at this security level",
    "corrupted_js_with_induced_error_test": "JavaScript fully disabled at this security level",
    "non_enrolled_loads_enrolled_subresource_test": "JavaScript fully disabled at this security level",
    "corrupted_js_with_cache_eviction_test": "JavaScript fully disabled at this security level",
}
_android_skips = {
    # The opener loads a same-origin page that WEBCAT cancels while the popup's
    # document is still pending. Fenix records the cancelled response's missing
    # Origin-Agent-Cluster header as the origin's keying, so the popup is blocked
    # with ERR_WEBCAT_FRAME_ISOLATION_OAC_UNAVAILABLE rather than the file mismatch.
    "corrupted_js_with_induced_error_test": "Fenix denies the popup an origin-keyed agent cluster",
}
_browser_skips = {
    "firefox": _firefox_skips,
    "android": {**_firefox_skips, **_android_skips},
    "tbb": {**_firefox_skips, **_tbb_skips},
    "tbb_safer": {**_tbb_skips, **_tbb_safer_skips},
    "tbb_safest": {**_tbb_skips, **_tbb_safer_skips, **_tbb_safest_skips},
}

def pytest_collection_modifyitems(items):
    for item in items:
        if not hasattr(item, "callspec"):
            continue
        browser_id = item.callspec.params.get("browser")
        skips = _browser_skips.get(browser_id, {})
        test_case = item.callspec.id.removesuffix(f"-{browser_id}")
        for pattern, reason in skips.items():
            if pattern in test_case:
                item.add_marker(pytest.mark.skip(reason=reason))

def pytest_addoption(parser):
    parser.addoption(
        "--addon", action="store", default=None,
        help="Path to the webcat test addon zip file"
    )
    parser.addoption(
        "--headless", action="store_true",
        help="Run the browser in headless mode"
    )
    parser.addoption(
        "--iterations", type=int, default=20,
        help="Number of iterations per test"
    )
    parser.addoption(
        "--base-addon", action="store", default=None,
        help="live.py: zip built from the base commit, compared against --addon"
    )

@pytest.fixture(scope="session")
def addon_path(request):
    raw_path = request.config.getoption("--addon")
    if not raw_path:
        pytest.exit("Error: --addon argument is required.")
    abs_path = os.path.abspath(raw_path)
    if not os.path.exists(abs_path):
        pytest.exit(f"Error: Addon path does not exist: {abs_path}")
    return abs_path

@pytest.fixture(scope="session")
def dnsnames():
    return [
        "site1.localhost",
        "site2.localhost",
    ]

@pytest.fixture(scope="session")
def non_enrolled_dnsnames():
    return [
        "nonenrolled.localhost",
        # same-site with site1.localhost / nonenrolled.localhost, see
        # test_same_site_frame_isolation
        "frame.site1.localhost",
        "frame.nonenrolled.localhost",
    ]

@pytest.fixture(scope="session")
def ssl_cert(dnsnames, non_enrolled_dnsnames):
    tmpdir = tempfile.mkdtemp()
    cert_path, key_path = generate_ssl_cert(tmpdir, dnsnames + non_enrolled_dnsnames)
    return cert_path, key_path

@pytest.fixture(scope="session")
def config_path():
    return None

@pytest.fixture(scope="session")
def bundle_path():
    return None

@pytest.fixture(scope="function")
def update_server(bundle_path, root, dnsnames):
    us = UpdateServer()
    us.start()
    with open(bundle_path if bundle_path is not None else f'{root}/.well-known/webcat/bundle.json') as bundle:
        enrollment = json.load(bundle)["enrollment"]
        canonical_enrollment = canonicaljson.encode_canonical_json(enrollment)
        enrollment_hash = hashlib.sha256(canonical_enrollment).hexdigest()
        us.set("127.0.0.1", enrollment_hash)
        for name in dnsnames:
            us.set(name, enrollment_hash)
    yield us
    us.stop()

@pytest.fixture(scope="session")
def bundle_generator():
    g = BundleGenerator()
    yield g
    g.close()

# Session-scoped so signing (a sigsum network round trip) happens once. A
# function-scoped dependency here would tear this down after every test.
@pytest.fixture(scope="session")
def root(request, bundle_generator, config_path, bundle_path):
    bundle_generator.sign(request.param, config_path, bundle_path)
    return request.param

@pytest.fixture(scope="function")
def server(root, headers, hooks, ssl_cert):
    cert_path, key_path = ssl_cert
    s = Server(
        root=root,
        headers=headers or {},
        hooks=hooks or {},
        ssl_cert=cert_path,
        ssl_key=key_path,
    )
    s.start()
    yield s
    s.stop()

@pytest.fixture(scope="function")
def browser(request, ssl_cert, server, dnsnames, non_enrolled_dnsnames):
    cert_path, _ = ssl_cert
    if request.param == "firefox":
        b = Browser()
    elif request.param == "android":
        b = AndroidBrowser()
    elif request.param == "tbb":
        b = TorBrowser(allowed_addons=["webcat@freedom.press"])
    elif request.param == "tbb_safer":
        b = TorBrowser(allowed_addons=["webcat@freedom.press"], security_level=TorBrowser.SecurityLevel.Safer)
    elif request.param == "tbb_safest":
        b = TorBrowser(allowed_addons=["webcat@freedom.press"], security_level=TorBrowser.SecurityLevel.Safest)
    else:
        raise RuntimeError(f'unrecognized browser \'{request.param}\'')
    b.trust_cert(cert_path, server.port, dnsnames + non_enrolled_dnsnames)
    b.start(request.config.getoption("--headless"))
    yield b
    b.destroy()

class ExternallyTimedBenchmarkFixture(BenchmarkFixture):
    def _make_runner(self, function_to_benchmark, args, kwargs):
        def runner(loops_range):
            start, end, result = function_to_benchmark(loops_range, *args, **kwargs)
            return end - start, result

        return runner

@pytest.fixture
def benchmark(request):
    bs = request.config._benchmarksession
    node = request.node
    fixture = ExternallyTimedBenchmarkFixture(
        node,
        add_stats=bs.benchmarks.append,
        logger=bs.logger,
        warner=request.node.warn,
        disabled=bs.disabled,
        **dict(bs.options,
               warmup=False,
               min_rounds=123),
    )
    yield fixture
    fixture._cleanup()
