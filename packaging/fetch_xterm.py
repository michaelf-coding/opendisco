#!/usr/bin/env python3
"""Fetch xterm.js (the terminal emulator in the app's Terminal tab) into the app's resources.

It's bundled rather than loaded from the web because the app is used on networks with no
internet. Each package comes from the npm registry over HTTPS and is checked against both
the committed SHA-512 below and the registry's sha512 integrity before anything is extracted.

    python3 packaging/fetch_xterm.py
"""
import base64
import hashlib
import io
import json
import sys
import tarfile
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "src" / "opendisco" / "resources" / "xterm"
# package, version, {file in the package: name in DEST}
PACKAGES = [
    ("@xterm/xterm", "5.5.0", {"lib/xterm.js": "xterm.js", "css/xterm.css": "xterm.css",
                               "LICENSE": "LICENSE"}),
    ("@xterm/addon-fit", "0.10.0", {"lib/addon-fit.js": "addon-fit.js"}),
]
EXPECTED_SHA512 = {
    ("@xterm/xterm", "5.5.0"):
        "sha512-hqJHYaQb5OptNunnyAnkHyM8aCjZ1MEIDTQu1iIbbTD/xops91NB5yq1ZK/dC2JDbVWtF23zUtl9JE2NqwT87A==",
    ("@xterm/addon-fit", "0.10.0"):
        "sha512-UFYkDm4HUahf2lnEyHvio51TNGiLK66mqP2JoATy7hRZeXaGMRDr00JiSF7m63vR5WKATF605yEggJKsw0JpMQ==",
}


def get(url: str) -> bytes:
    if urllib.parse.urlsplit(url).scheme != "https":
        sys.exit(f"error: refusing non-https URL {url!r}")
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


def main() -> int:
    DEST.mkdir(parents=True, exist_ok=True)
    for name, version, files in PACKAGES:
        expected = EXPECTED_SHA512.get((name, version))
        if not expected or not expected.startswith("sha512-"):
            sys.exit(f"error: no committed sha512 for {name}@{version}")
        meta = json.loads(get(f"https://registry.npmjs.org/{name}/{version}"))
        integrity = meta["dist"]["integrity"]
        if integrity != expected:
            sys.exit(f"error: {name}@{version} registry integrity doesn't match the committed sha512")
        algo, _, digest = expected.partition("-")
        tarball_url = meta["dist"]["tarball"]
        if urllib.parse.urlsplit(tarball_url).scheme != "https":
            sys.exit(f"error: {name}@{version} tarball URL must be https")
        tarball = get(tarball_url)
        if algo != "sha512" or not digest or hashlib.sha512(tarball).digest() != base64.b64decode(digest, validate=True):
            sys.exit(f"error: {name}@{version} doesn't match its committed sha512; not using it")
        with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as tar:
            for inner, out in files.items():
                data = tar.extractfile(f"package/{inner}").read()
                (DEST / out).write_bytes(data)
                print(f"{name}@{version} {inner} -> {out} ({len(data)} bytes)")
    (DEST / "VERSIONS").write_text("".join(f"{n} {v}\n" for n, v, _ in PACKAGES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
