"""Shared pure-stdlib leaf helpers for OpenDisco.

Kept free of imports from core, records, health, linkhealth, ethlink, vulns,
or devicetools so every module in the package can import from here without
circular dependencies.
"""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

from opendisco.i18n import _

IS_WINDOWS = sys.platform.startswith("win")
IS_APPLE = sys.platform in ("darwin", "ios")  # macOS and iOS: the same BSD socket options

ICMP_KINDS = {3: "Destination unreachable", 11: "Time to live exceeded"}

_MAC_RE = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_VERSION_RE = re.compile(r"v?(\d{1,9}(?:\.\d{1,9})*)(?:-hotfix\.?(\d{1,9}))?")
_ELAPSED_RE = re.compile(r"\s+\d+(?:\.\d+)?\s*s\s*$")


def platform_name() -> str:
    if sys.platform == "ios" or getattr(sys.implementation, "_multiarch", "").endswith(("iphoneos", "iphonesimulator")):
        return "ios"
    if sys.platform == "android" or hasattr(sys, "getandroidapilevel"):
        return "android"
    if sys.platform == "darwin":
        return "macos"
    return "windows" if IS_WINDOWS else "linux"


def norm_mac(mac: str) -> str:
    return ":".join(p.zfill(2) for p in re.split(r"[:-]", mac.strip())).lower()


def valid_mac(mac: str | None) -> bool:
    """Whether it's a MAC address (in any case, with : or -): what a device says it is can be
    anything, and a MAC names files, folders and host keys."""
    return bool(mac) and _MAC_RE.fullmatch(norm_mac(mac)) is not None


def device_macs(d) -> list[str]:
    """Deduplicated, normalized valid MAC addresses of a device (primary first, then other_macs).
    Duck-type-safe for minimal test stubs that only define .mac."""
    if d is None:
        return []
    raw = []
    primary = getattr(d, "mac", None)
    if primary:
        raw.append(primary)
    others = getattr(d, "other_macs", None) or ()
    raw.extend(sorted(others))
    out: list[str] = []
    seen: set[str] = set()
    for m in raw:
        if isinstance(m, str) and valid_mac(m):
            nm = norm_mac(m)
            if nm not in seen:
                seen.add(nm)
                out.append(nm)
    return out


def ones_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def icmp_checksum(data: bytes) -> int:
    return ~ones_sum(data) & 0xFFFF


def quoted_echo(data: bytes):
    """(ident, sequence number, the address it went to) of the echo an ICMP error quotes, data
    being the error from its ICMP header on; None when it doesn't quote an echo whole."""
    inner = data[8:]  # the quoted packet: its IP header, then the first 8 bytes of the echo
    head = (inner[0] & 0x0F) * 4 if inner else 0
    if head < 20 or len(inner) < head + 8 or inner[head] != 8:
        return None
    ident, seq = struct.unpack("!HH", inner[head + 4:head + 8])
    return ident, seq, socket.inet_ntoa(inner[16:20])


def usable_ip(ip: str) -> bool:
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return not (a.is_unspecified or a.is_loopback or a.is_link_local or a.is_multicast
                or ip.endswith(".255") or ip.endswith(".0"))


def find_tool(name: str) -> str | None:
    """A program's path, looking in the sbin folders too: Debian and openSUSE leave them out of
    an ordinary user's PATH, though tcpdump, ip and iw live there on some releases."""
    return shutil.which(name) or (None if IS_WINDOWS else shutil.which(name, path="/usr/sbin:/sbin:/usr/local/sbin"))


def shown(text: str, english: bool = False, **values) -> str:
    """A text marked with N_(), filled in with values like tr(): in the app's language, or with english
    as written, for what stays English (the CSV export's vocabularies, the Packets tab)."""
    template = text if english else _(text)
    try:
        return template.format(**values) if values else template
    except (KeyError, IndexError, ValueError):  # a translation's placeholders don't match: English, then
        return text.format(**values)


def safe_filename(name: str | None, fallback: str = "device", *, limit: int | None = None,
                  ascii_only: bool = False, sep: str = "_") -> str:
    """Sanitize an arbitrary label into a single safe filename component."""
    pattern = r"[^A-Za-z0-9._-]+" if ascii_only else r"[^\w.-]+"
    cleaned = re.sub(pattern, sep, str(name or "")).strip("._-")
    if limit is not None:
        cleaned = cleaned[:limit].strip("._-")
    return cleaned or fallback


def strip_elapsed(text: str) -> str:
    """Remove a trailing elapsed-seconds suffix such as ' 12s' without eating trailing 's' from words."""
    return _ELAPSED_RE.sub("", str(text or ""))


def fmt_ms(value: float) -> str:
    return f"{value:.1f}" if value < 10 else f"{value:.0f}"


def parse_version_parts(text, *, drop_build4: bool = False) -> tuple[list[int], int] | None:
    """Parse a firmware version string into ([major, minor, ...], hotfix) or None.
    When drop_build4 is True, a 4th numeric part of 4+ digits is treated as a build number and dropped."""
    m = _VERSION_RE.match(str(text or "").strip())
    if not m:
        return None
    nums: list[int] = []
    for part in m.group(1).split("."):
        if len(nums) == 4 or (drop_build4 and len(nums) == 3 and len(part) > 3):
            break
        nums.append(int(part))
    return nums, int(m.group(2) or 0)


def atomic_write_bytes(path, data: bytes, mode: int | None = None) -> None:
    """Atomically write bytes to path using a unique temp file in the same directory."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        if mode is not None and not IS_WINDOWS:
            os.chmod(tmp_name, mode)
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_text(path, text: str, encoding: str = "utf-8", mode: int | None = None,
                      newline: str | None = None) -> None:
    """Atomically write text to path using a unique temp file in the same directory."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as f:
            f.write(text)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        if mode is not None and not IS_WINDOWS:
            os.chmod(tmp_name, mode)
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_zip(path, fill_fn, *, compression: int = zipfile.ZIP_DEFLATED, allowZip64: bool = True):
    """Atomically write a .zip archive via a unique temp file in the same directory.
    Calls fill_fn(z) with the open ZipFile and returns its result."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            with zipfile.ZipFile(f, "w", compression, allowZip64=allowZip64) as z:
                result = fill_fn(z)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return result


def no_password_autofill(widget):
    """A password box macOS leaves alone: without this, clicking into one opens the Passwords
    app's AutoFill pop-up over the box (the app's passwords are a device's, which that app doesn't
    have), and it hides the dots being typed. A "one-time-code" content type with automatic
    completion off keeps it away. Apple's advice, a "new-password" type, didn't: measured on
    macOS 27, the pop-up still opened over the first password box of the Add saved login window
    every time. Elsewhere it changes nothing. Gives the widget."""
    native = getattr(getattr(widget, "_impl", None), "native", None)
    if native is not None and hasattr(native, "setAutomaticTextCompletionEnabled_"):  # (AppKit's NSTextField)
        try:
            native.setAutomaticTextCompletionEnabled_(False)
            native.setContentType_("one-time-code")  # (NSTextContentTypeOneTimeCode)
        except Exception:  # (an older macOS without these)
            pass
    return widget
