#!/usr/bin/env python3
"""
Captures the screenshots embedded in the user docs with a production
extension zip. Not run by `make test`:

    python screenshots.py --addon ../dist/webcat-extension.zip --out ../dist/docs-assets
"""
import argparse
import os
from pathlib import Path

from live import start, verdict

# file name -> (domain, expected verdict, javascript run on the page before the capture)
SHOTS = {
    "extension-success": ("test.demo.webcat.tech", "ok", ""),
    "extension-enrollment-error": ("enrollment-error.demo.webcat.tech", "ERR_WEBCAT_ENROLLMENT_MISMATCH", "document.getElementById('advancedButton').click()"),
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--addon", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, (domain, expected, prepare) in SHOTS.items():
        browser = start(os.path.abspath(args.addon), headless=True, port=6000)
        try:
            result = verdict(browser, domain)
            print(f"{domain}: {result}")
            assert result == expected, f"{domain} gave {result}, expected {expected}"
            if prepare:
                browser.execute(prepare)
            browser.screenshot(out / f"{name}.png")
        finally:
            browser.destroy()


if __name__ == "__main__":
    main()
