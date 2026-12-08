#!/usr/bin/env python3
"""The release workflow's side of a Forgejo draft release (.forgejo/workflows/release.yml).

    python3 packaging/forgejo_release.py download TAG FOLDER   # the draft's files into FOLDER
    python3 packaging/forgejo_release.py upload TAG FOLDER      # update-key, SHA256SUMS(.sig) onto it
    python3 packaging/forgejo_release.py check TAG              # stops unless TAG has a draft release
    python3 packaging/forgejo_release.py upload-files TAG FOLDER  # every file in FOLDER onto the draft
    python3 packaging/forgejo_release.py missing TAG            # which installers the draft lacks

All but "missing" refuse a release that's published already: signing happens on the draft, before
anyone can download it. Uploading replaces same-named files an earlier run left. upload-files is
the build workflows' (build-linux.yml, build-android.yml); "missing" only reports, it never fails.

FORGEJO_TOKEN (the job's token), FORGEJO_SERVER (https://git.nekohosting.moe) and FORGEJO_REPO
(michaelf-coding/opendisco) say where. The tokens are only ever sent to that server.

Downloading a draft's files needs OPENDISCO_RELEASE_READ_TOKEN as well: Forgejo serves a draft's
files only to an account that can write releases, and the job's token doesn't count on those
download links (it does on the API, which lists the files but can't send them). That token is
used for those downloads only; finding the draft, uploading and deleting use the job's token.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

SIGNED = ("update-key", "RELEASE.json", "SHA256SUMS", "SHA256SUMS.sig")


def expected(version: str) -> dict:
    """The installers a release carries (docs/UPDATES.md), by file name -> where it's built."""
    v = f"OpenDisco-{version}"
    return {
        f"{v}-macos-universal.dmg": "Mac",
        f"{v}-windows-x64-setup.exe": "Mac (Windows in Parallels)",
        f"{v}-ubuntu-24.04-amd64.deb": "CI: Build Linux",
        f"{v}-fedora-44-x86_64.rpm": "CI: Build Linux",
        f"{v}-linux.tar.gz": "CI: Build Linux",
        f"{v}-linux-x86_64.AppImage": "CI: Build Linux",
        f"{v}-ubuntu-24.04-arm64.deb": "CI: Build Linux (arm64 job, once the CI host runs arm64 containers)",
        f"{v}-fedora-44-aarch64.rpm": "CI: Build Linux (arm64 job, once the CI host runs arm64 containers)",
        f"{v}-android.apk": "CI: Build Android",
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"refusing to follow a redirect ({code})", headers, fp)


def api(method: str, path: str, data=None, content_type: str = "application/json",
        content_length: int | None = None):
    server = os.environ["FORGEJO_SERVER"].rstrip("/")
    if not server.startswith("https://"):
        sys.exit("error: FORGEJO_SERVER must be https")
    headers = {"Authorization": f"token {os.environ['FORGEJO_TOKEN']}", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = content_type
    if content_length is not None:
        headers["Content-Length"] = str(content_length)
    request = urllib.request.Request(f"{server}/api/v1/repos/{os.environ['FORGEJO_REPO']}{path}",
                                     data=data, method=method, headers=headers)
    with urllib.request.build_opener(_NoRedirect).open(request, timeout=120) as r:
        body = r.read()
    return json.loads(body) if body else None


def draft(tag: str) -> dict:
    page = 1
    while True:
        releases = api("GET", f"/releases?draft=true&limit=50&page={page}")
        if not releases:
            break
        for release in releases:
            if release.get("tag_name") == tag:
                if not release.get("draft"):
                    sys.exit(f"error: {tag} is published already: sign it as a draft, before publishing")
                return release
        page += 1
    sys.exit(f"error: no draft release for {tag}")


class _MultipartFile:
    """Stream a multipart/form-data upload from disk without buffering the whole file in RAM."""

    def __init__(self, head: bytes, path: Path, tail: bytes):
        self._head = head
        self._tail = tail
        self._file = open(path, "rb")
        self._size = len(head) + path.stat().st_size + len(tail)
        self._stage = 0  # 0: head, 1: file, 2: tail, 3: eof
        self._offset = 0

    def __len__(self) -> int:
        return self._size

    def read(self, size: int = -1) -> bytes:
        if size == 0 or self._stage == 3:
            return b""
        out = bytearray()
        remaining = size
        while self._stage < 3:
            if self._stage == 0:
                chunk = (self._head[self._offset:] if remaining < 0
                         else self._head[self._offset:self._offset + remaining])
                self._offset += len(chunk)
                if self._offset >= len(self._head):
                    self._stage = 1
                    self._offset = 0
            elif self._stage == 1:
                chunk = self._file.read(remaining)
                if not chunk:
                    self._stage = 2
                    self._offset = 0
                    continue
            else:
                chunk = (self._tail[self._offset:] if remaining < 0
                         else self._tail[self._offset:self._offset + remaining])
                self._offset += len(chunk)
                if self._offset >= len(self._tail):
                    self._stage = 3
            out.extend(chunk)
            if remaining > 0:
                remaining -= len(chunk)
                if remaining <= 0:
                    break
        return bytes(out)

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> _MultipartFile:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def download(tag: str, folder: Path) -> None:
    read_token = os.environ.get("OPENDISCO_RELEASE_READ_TOKEN", "").strip()
    if not read_token:
        sys.exit("error: the repository secret OPENDISCO_RELEASE_READ_TOKEN isn't set: Forgejo serves a draft's "
                 "files only to an account that can write releases (see docs/UPDATES.md)")
    opener = urllib.request.build_opener(_NoRedirect)  # the token never follows a redirect elsewhere
    release = draft(tag)
    folder.mkdir(parents=True, exist_ok=True)
    server = urllib.parse.urlsplit(os.environ["FORGEJO_SERVER"]).hostname
    names = []
    for asset in release.get("assets") or []:
        name = asset["name"]
        if name in SIGNED:
            continue  # an earlier run's: written afresh
        if "/" in name or "\\" in name or name.startswith("."):
            sys.exit(f"error: the release has a file named {name!r}")
        url = asset["browser_download_url"]
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname != server:
            sys.exit(f"error: {name} must be https on {server}")
        request = urllib.request.Request(url, headers={"Authorization": f"token {read_token}"})
        try:
            r = opener.open(request, timeout=600)
        except urllib.error.HTTPError as e:
            sys.exit(f"error: downloading {name} failed: HTTP {e.code}"
                     + (": does OPENDISCO_RELEASE_READ_TOKEN belong to an account that can write releases, "
                        "with read:repository?" if e.code in (401, 403, 404) else ""))
        with r, open(folder / name, "wb") as f:
            while chunk := r.read(1 << 20):
                f.write(chunk)
        if (folder / name).stat().st_size != asset.get("size", -1):
            sys.exit(f"error: {name} came down at the wrong size")
        names.append(name)
    if not names:
        sys.exit(f"error: the draft for {tag} has no files: upload the installers first")
    print(f"{tag}: {len(names)} files")
    for name in sorted(names):
        print(f"  {name}")


def _put(release: dict, name: str, path: Path) -> None:
    """Upload path as the release's file name, replacing a same-named file."""
    for asset in release.get("assets") or []:
        if asset["name"] == name:
            api("DELETE", f"/releases/{release['id']}/assets/{asset['id']}")
    boundary = uuid.uuid4().hex
    head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"{name}\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    with _MultipartFile(head, path, tail) as body:
        api("POST", f"/releases/{release['id']}/assets?name={urllib.parse.quote(name)}", body,
            f"multipart/form-data; boundary={boundary}", content_length=len(body))
    print(f"Uploaded {name} ({path.stat().st_size / 1e6:.1f} MB)")


def upload(tag: str, folder: Path) -> None:
    release = draft(tag)
    for name in SIGNED:
        _put(release, name, folder / name)


def upload_files(tag: str, folder: Path) -> None:
    """Every file in folder onto the draft (a build workflow's packages), replacing same-named ones.
    The signed files aren't a build's: the Release workflow writes them, after the builds."""
    files = sorted(p for p in folder.iterdir() if p.is_file())
    for p in files:
        if p.name in SIGNED or p.name.startswith(".") or "/" in p.name or "\\" in p.name:
            sys.exit(f"error: {p.name!r} isn't a build's file")
    if not files:
        sys.exit(f"error: {folder} has nothing to upload")
    release = draft(tag)
    for p in files:
        _put(release, p.name, p)


def check(tag: str) -> None:
    release = draft(tag)
    print(f"{tag}: draft release {release['id']}, {len(release.get('assets') or [])} files so far")


def missing(tag: str) -> None:
    """Which installers the release lacks, and where each is built. Only reports."""
    release = None
    page = 1
    while release is None:
        releases = api("GET", f"/releases?draft=true&limit=50&page={page}")
        if not releases:
            break
        release = next((r for r in releases if r.get("tag_name") == tag), None)
        page += 1
    if release is None:
        print(f"{tag}: no release")
        return
    have = {a["name"] for a in release.get("assets") or []}
    lacking = {name: where for name, where in expected(tag.lstrip("v")).items() if name not in have}
    if not lacking:
        print(f"{tag}: every installer is on the release")
    for name, where in lacking.items():
        print(f"::warning::{tag} has no {name} (built by: {where})")


def main() -> int:
    commands = {"download": download, "upload": upload, "upload-files": upload_files}
    if len(sys.argv) == 3 and sys.argv[1] in ("check", "missing"):
        (check if sys.argv[1] == "check" else missing)(sys.argv[2])
        return 0
    if len(sys.argv) != 4 or sys.argv[1] not in commands:
        sys.exit(__doc__)
    commands[sys.argv[1]](sys.argv[2], Path(sys.argv[3]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
