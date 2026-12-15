# webcat integration tests

## Prerequisites

- Python 3
- Firefox
- Tor Browser (optional, for Tor tests)

### Linux

Install Firefox via your package manager. For Tor Browser, ensure `start-tor-browser` is in your `$PATH`.

### macOS

Install Firefox normally. For Tor Browser, install it to `/Applications/Tor Browser.app`.

## Running tests

```bash
make test
```

`make test` also builds `libext/`, a minimal extension that consumes the
`npm pack` output of `extension/` with relocated asset paths. Point `--addon`
at `../dist/webcat-lib-test.zip` to run the suite against the library build
instead of the bundled extension.

### Headless mode

Run without a visible browser window:

```bash
HEADLESS=1 make test
```

### Selecting a browser

Use `-k` to select desktop Firefox (`firefox`), Firefox for Android (`fenix`), or Tor Browser (`tbb`).

```bash
# Desktop Firefox only
cd test && .venv/bin/pytest -v . --addon ../dist/webcat-extension-test.zip -k firefox

# Tor only
cd test && .venv/bin/pytest -v . --addon ../dist/webcat-extension-test.zip -k tbb
```

### Fenix (Firefox for Android)

The `fenix` cases drive Firefox for Android over adb on the one running
emulator, which must accept `adb root` (a `google_apis` image, not
`google_apis_playstore`) so the harness can seed the profile. Mozilla publishes
the release APK at
`https://firefox-ci-tc.services.mozilla.com/api/index/v1/task/gecko.v2.mozilla-release.latest.mobile.fenix-release/artifacts/public/build/target.<abi>.apk`.
Install it with `adb install`, then:

```bash
cd test && .venv/bin/pytest -v . --addon ../dist/webcat-extension-test.zip -k fenix
```

### Running a specific test

```bash
cd test && .venv/bin/pytest -v . --addon ../dist/webcat-extension-test.zip -k "test_webcat and firefox"
```

### Extra pytest arguments

Pass additional arguments via `TESTARGS`:

```bash
make test TESTARGS="--addon ../dist/webcat-extension-test.zip -k firefox --headless"
```

### Live sites

`live.py` loads every domain in the list bundled in the head zip with two
production extension zips and fails if any site differs. CI
runs it with the base and head builds of a pull request.

```bash
.venv/bin/pytest -s live.py --base-addon ../dist/base.zip --addon ../dist/webcat-extension.zip --headless
```
