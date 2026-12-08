#!/usr/bin/env python3
"""Sign a release: write SHA256SUMS over every file in a folder, and SHA256SUMS.sig, the Ed25519
signature of SHA256SUMS's exact bytes with OpenDisco's release key (docs/UPDATES.md).

    OPENDISCO_RELEASE_SIGNING_KEY=... python3 packaging/sign_release.py --tag vX.Y.Z FOLDER
    python3 packaging/sign_release.py --verify FOLDER      # check a signed folder, no key needed

- RELEASE.json (written when --tag is passed): release manifest (format, version, tag, signed_at),
  validated against OpenDisco-<version>-* installers and hashed inside SHA256SUMS.
- SHA256SUMS: one "<sha256 hex>  <file name>" line per file (sha256sum's format), sorted by name,
  over every file in FOLDER except SHA256SUMS and SHA256SUMS.sig. update-key must be among them.
- SHA256SUMS.sig: the raw 64-byte signature, base64 on one line.
- The private key (OPENDISCO_RELEASE_SIGNING_KEY) is a PKCS#8 PEM Ed25519 key (openssl genpkey
  -algorithm ed25519); a 32-byte seed in base64 on one line works too. It must belong to the public key committed in
  src/opendisco/resources/release-signing.pub, and the signature is checked with that key (and
  OpenDisco's own verifier) before the script ends. Signing needs the cryptography package.

Nothing secret is printed: only file names, the public key's fingerprint and the update key's
last 4 characters.
"""
from __future__ import annotations

import argparse
import base64
import binascii
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from opendisco import signing, updatekey  # noqa: E402

SUMS, SIGNATURE, MANIFEST = "SHA256SUMS", "SHA256SUMS.sig", "RELEASE.json"


def files(folder: Path) -> list:
    found = sorted(p for p in folder.iterdir() if p.is_file() and p.name not in (SUMS, SIGNATURE))
    for p in found:
        if p.name.startswith(".") or any(c in p.name for c in "\n\r\\") or " " in p.name:
            sys.exit(f"error: {p.name!r} can't go in SHA256SUMS: no hidden files, spaces or line breaks")
    names = [p.name for p in found]
    if updatekey.NAME not in names:
        sys.exit(f"error: {folder} has no {updatekey.NAME}")
    if not updatekey.valid((folder / updatekey.NAME).read_text(encoding="ascii").strip()):
        sys.exit(f"error: {updatekey.NAME} isn't an update key")
    return found


_ASSET_PLATFORM_RE = re.compile(
    r"^(?:macos|windows|linux|android|ios|ubuntu|debian|fedora|rhel|centos|rocky|alma|opensuse|arch|[a-z]+-\d)(?:[.-]|$)"
)
_PRERELEASE_SEG_RE = re.compile(r"^(?:rc|alpha|beta|pre|dev|a|b|preview|nightly|snapshot)(?:[.\d-]|$)", re.I)


def _asset_matches_version(name: str, version: str) -> bool:
    prefix = f"OpenDisco-{version}-"
    if not name.startswith(prefix):
        return False
    tail = name[len(prefix):]
    if not tail or _PRERELEASE_SEG_RE.match(tail):
        return False
    return bool(_ASSET_PLATFORM_RE.match(tail))


def _check_release_versions(folder: Path, version: str | None = None) -> None:
    app_files = sorted(p.name for p in folder.iterdir() if p.is_file() and p.name.startswith("OpenDisco-"))
    if version is not None:
        for name in app_files:
            if not _asset_matches_version(name, version):
                sys.exit(f"error: {name} doesn't match release version {version} (expected OpenDisco-{version}-*)")
        return
    versions = set()
    for name in app_files:
        m = (re.match(
            r"^OpenDisco-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)*?)-"
            r"(?:macos|windows|linux|android|ios|ubuntu|debian|fedora|rhel|centos|rocky|alma|opensuse|arch|[a-z]+-\d)",
            name,
        ) or re.match(r"^OpenDisco-(\d+\.\d+\.\d+)-", name))
        if m:
            versions.add(m.group(1))
    if len(versions) > 1:
        sys.exit(f"error: {folder} mixes OpenDisco versions: {', '.join(sorted(versions))}")


def _validate_manifest(folder: Path, listed: dict, expected_tag: str | None = None) -> None:
    try:
        meta = json.loads((folder / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as e:
        sys.exit(f"error: {MANIFEST} can't be read: {e}")
    if not isinstance(meta, dict) or type(meta.get("format")) is not int or meta.get("format") != 1:
        sys.exit(f"error: {MANIFEST} must be a JSON object with format == 1")
    version = meta.get("version")
    tag = meta.get("tag")
    if not isinstance(version, str) or not version.strip() or not isinstance(tag, str) or not tag.strip():
        sys.exit(f"error: {MANIFEST} is missing a non-empty version or tag")
    if tag.lstrip("v") != version:
        sys.exit(f"error: {MANIFEST} tag {tag!r} doesn't match version {version!r}")
    if expected_tag is not None and (tag != expected_tag or version != expected_tag.lstrip("v")):
        sys.exit(f"error: {MANIFEST} describes {tag!r} ({version!r}), not {expected_tag!r}")
    for name in sorted(listed):
        if name.startswith("OpenDisco-") and not _asset_matches_version(name, version):
            sys.exit(f"error: {name} doesn't match {MANIFEST} version {version}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def private_key(text: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    text = text.strip()
    if text.startswith("-----BEGIN"):
        key = serialization.load_pem_private_key(text.encode("ascii"), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            sys.exit("error: the signing key isn't an Ed25519 key")
        return key
    try:
        seed = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        seed = b""
    if len(seed) != 32:
        sys.exit("error: the signing key isn't a base64 32-byte Ed25519 seed or a PEM")
    return Ed25519PrivateKey.from_private_bytes(seed)


def verify(folder: Path, tag: str | None = None) -> None:
    public = signing.public_key()
    sums = (folder / SUMS).read_bytes()
    signature = base64.b64decode((folder / SIGNATURE).read_text(encoding="ascii").strip(), validate=True)
    if not (signing.verify_pure(public, sums, signature) and signing.verify(public, sums, signature)):
        sys.exit(f"error: {SIGNATURE} doesn't verify with release-signing.pub ({signing.fingerprint(public)})")
    listed = {}
    for line in sums.decode("utf-8").splitlines():
        digest, name = line.split("  ", 1)
        listed[name] = digest
    present = {p.name for p in files(folder)}
    if set(listed) != present:
        sys.exit(f"error: SHA256SUMS lists {sorted(set(listed) ^ present)} differently from the folder")
    for name, digest in listed.items():
        if sha256(folder / name) != digest:
            sys.exit(f"error: {name} doesn't match SHA256SUMS")
    if MANIFEST in listed:
        _validate_manifest(folder, listed, expected_tag=tag)
    elif tag is not None:
        version = tag.lstrip("v")
        for name in sorted(listed):
            if name.startswith("OpenDisco-") and not _asset_matches_version(name, version):
                sys.exit(f"error: {name} doesn't match tag {tag} (expected OpenDisco-{version}-*)")
    print(f"{SUMS} verifies with the release key {signing.fingerprint(public)}: {len(listed)} files")


def main() -> int:
    parser = argparse.ArgumentParser(description="Write and sign a release's SHA256SUMS.")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--verify", action="store_true", help="only check a folder that's signed already")
    parser.add_argument("--tag", help="release tag (e.g. v2.0.1); writes RELEASE.json before hashing")
    args = parser.parse_args()
    folder = args.folder.resolve()
    tag = None
    version = None
    if args.tag is not None:
        tag = args.tag.strip()
        version = tag.lstrip("v")
        if not tag or not version or "/" in tag or "\\" in tag or any(c.isspace() for c in tag):
            sys.exit(f"error: invalid release tag {args.tag!r}")
    if args.verify:
        verify(folder, tag=tag)
        return 0
    secret = os.environ.get("OPENDISCO_RELEASE_SIGNING_KEY", "")
    if not secret.strip():
        sys.exit("error: OPENDISCO_RELEASE_SIGNING_KEY is empty")
    from cryptography.hazmat.primitives import serialization
    key = private_key(secret)
    del secret
    public = signing.public_key()
    mine = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if mine != public:
        sys.exit(f"error: the signing key belongs to {signing.fingerprint(mine)}, not to the committed "
                 f"release-signing.pub ({signing.fingerprint(public)})")
    if tag is not None:
        _check_release_versions(folder, version)
        manifest = {
            "format": 1,
            "version": version,
            "tag": tag,
            "signed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        (folder / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    else:
        _check_release_versions(folder)
    listed = files(folder)
    sums = "".join(f"{sha256(p)}  {p.name}\n" for p in listed).encode("utf-8")
    (folder / SUMS).write_bytes(sums)
    (folder / SIGNATURE).write_text(base64.b64encode(key.sign(sums)).decode("ascii") + "\n", encoding="ascii")
    hint = (folder / updatekey.NAME).read_text(encoding="ascii").strip()[-4:]
    print(f"Signed {SUMS} over {len(listed)} files (update key …{hint}):")
    for p in listed:
        print(f"  {p.name}")
    verify(folder, tag=tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())
