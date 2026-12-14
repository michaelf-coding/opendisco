"""Optional post-scan credential audit for authorized Ubiquiti devices.

This is internal defensive diagnostic tooling for networks the operator
administers. It identifies Ubiquiti gear that still accepts factory-default
credentials so technicians can secure it, and optionally verifies user-selected
saved logins.

Hard limits:
- Only runs when explicitly enabled by the operator (never in passive --listen
  or --demo mode).
- Only devices identified as Ubiquiti are considered.
- Bounded per-device attempts: up to MAX_ATTEMPTS (4) family-appropriate factory
  pairs plus up to MAX_EXTRA_LOGINS (2) user-selected saved logins, stopping
  immediately on the first success. Each pair reaches a device at most once per
  check, and a hard cap of MAX_FACTORY_PER_DEVICE (5) factory logins per device
  MAC holds over a whole scan (all addresses, protocols and rounds).
- Factory logins are NEVER saved to the OS credential store; non-factory saved
  credentials are only stored through the OS credential store (credstore) and
  never written to known_hosts.
- Pure-stdlib non-redirecting HTTPS/HTTP verification runs only when SSH is not
  open/reachable (or no SSH backend is available) and only after a strict
  Ubiquiti platform fingerprint matches.
"""

from __future__ import annotations

from concurrent.futures import CancelledError, ThreadPoolExecutor
from dataclasses import dataclass, field, replace
import http.client
import ipaddress
import json
from pathlib import Path
import re
import secrets
import threading
import time
import urllib.parse

from opendisco import core, sshcommon, terms, vulns

# devicetools imports sshrun on non-mobile platforms; keep it resilient if sshrun is absent.
try:
    from opendisco import devicetools
except ImportError:
    devicetools = None

# credstore is omitted from mobile/iOS bundles; keep it optional so import never fails.
try:
    from opendisco import credstore
except ImportError:
    credstore = None


def _select_ssh_backend():
    """Choose the available SSH backend matching devicetools (sshrun -> phonessh -> None)."""
    if core.platform_name() in ("ios", "android"):
        try:
            from opendisco import phonessh
            if getattr(phonessh, "available", lambda: True)():
                return phonessh
        except Exception:
            pass
        return None
    try:
        from opendisco import sshrun as _sshrun
        if getattr(_sshrun, "available", lambda: True)():
            return _sshrun
    except Exception:
        pass
    try:
        from opendisco import phonessh as _phonessh
        if getattr(_phonessh, "available", lambda: True)():
            return _phonessh
    except Exception:
        pass
    return None


sshrun = _select_ssh_backend()

FACTORY_PAIRS: list[tuple[str, str]] = [
    ("ubnt", "ubnt"),
    ("ui", "ui"),
    ("root", "ubnt"),
    ("root", "ui"),
]
_FACTORY_SET = frozenset(FACTORY_PAIRS)
if devicetools is not None:
    assert all(pair in devicetools.FACTORY_LOGINS for pair in FACTORY_PAIRS)

MAX_ATTEMPTS = 4
MAX_EXTRA_LOGINS = 2
# Hard cap on logins the user didn't enter (factory pairs) sent to one device, by its MAC, over a
# whole scan: every address, SSH and the web fallback, every alias/VLAN round and the final
# phase. The ledger lives on the scan's opts (opts.cred_ledger), so each scan or Recheck starts
# a fresh one; the checked set keeps a device from being tried again in later scans.
MAX_FACTORY_PER_DEVICE = 5
_LEDGER_LOCK = threading.Lock()
INTER_ATTEMPT_DELAY = 0.35
HTTP_TIMEOUT = 5.0
HTTP_READ_LIMIT = 65536
SSH_CMD_TIMEOUT = 8.0
SSH_CONNECT_TIMEOUT = 5.0

_GATEWAY_MODEL_RE = re.compile(r"^(?:USG|UXG|UGW|UDM|UCG|UDR|UNVR|UCK|UX)")
_FORM_USER_RE = re.compile(r"""name\s*=\s*["']username["']""", re.IGNORECASE)
_FORM_PASS_RE = re.compile(r"""name\s*=\s*["']password["']""", re.IGNORECASE)

# Host keys the probe learns are filed here, apart from the app's own known_hosts (the user
# asked to keep them apart, #52): a background scan never pins a key into the file the user's
# own SSH sessions trust. It holds host keys only, never passwords.
PROBE_KNOWN_HOSTS = vulns.default_data_dir() / "probe_known_hosts"


@dataclass(frozen=True)
class ProbeResult:
    """Structured outcome of probing a single device."""

    status: str
    user: str = ""
    password: str = field(default="", repr=False)
    port: int = 0
    proto: str = ""
    is_factory: bool = False
    saved_cred: tuple[str, str, int] | None = None
    attempts: int = 0  # logins actually sent to the device, over every IP and protocol

    def __bool__(self) -> bool:
        return self.status == "hit"


def ssh_backend_available() -> bool:
    """True when an SSH backend (sshrun, phonessh, or a patched test/demo stub) is usable."""
    if sshrun is None:
        return False
    avail = getattr(sshrun, "available", None)
    if callable(avail):
        try:
            return bool(avail())
        except Exception:
            return False
    return True


def has_saved_login(mac: str) -> bool:
    """True if the OS credential store already holds a login for this MAC."""
    if not mac or credstore is None:
        return False
    try:
        if not credstore.available():
            return False
        return credstore.load(core.norm_mac(mac)) is not None
    except Exception:
        return False


def load_saved_logins(entries, store=None) -> list[tuple[str, str]]:
    """Resolve saved-login entries to (user, password) pairs off the UI thread."""
    if not entries:
        return []
    st = credstore if store is None else store
    if st is None:
        return []
    try:
        if not st.available():
            return []
    except Exception:
        return []
    from opendisco import savedlogins

    out: list[tuple[str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_id = entry.get("id")
        user = (entry.get("user") or "").strip()
        if not isinstance(entry_id, str) or not savedlogins.ID.fullmatch(entry_id) or not user:
            continue
        valid_user = getattr(sshcommon, "valid_user", None)
        if callable(valid_user) and not valid_user(user):
            continue
        try:
            pw = savedlogins.password(entry, store=st)
        except Exception:
            pw = None
        if pw is not None:
            pair = (user, pw)
            if pair not in out:
                out.append(pair)
    return out


def _device_macs(d) -> list[str]:
    """Return deduplicated normalized valid MACs for d (primary first, then sorted other_macs)."""
    fn = getattr(core, "device_macs", None)
    if callable(fn):
        return list(fn(d))
    macs: list[str] = []
    primary = getattr(d, "mac", None)
    if primary and core.valid_mac(primary):
        macs.append(core.norm_mac(primary))
    for extra in sorted(getattr(d, "other_macs", ()) or ()):
        if extra and core.valid_mac(extra):
            nm = core.norm_mac(extra)
            if nm not in macs:
                macs.append(nm)
    return macs


def _is_factory_pair(user: str, password: str) -> bool:
    if devicetools is not None:
        return (user, password) in devicetools.FACTORY_LOGINS
    return (user, password) in _FACTORY_SET


def _is_factory_login(login) -> bool:
    if devicetools is not None:
        return devicetools.is_factory(login)
    return (login.user, login.password) in _FACTORY_SET


def _note_login(d, login) -> bool:
    if devicetools is not None:
        return devicetools.note_login(d, login)
    is_fact = _is_factory_login(login)
    pair = (login.user, login.password)
    lock = getattr(core, "FACTORY_LOGINS_LOCK", None)
    macs = _device_macs(d)

    def _apply() -> bool:
        found = core.FACTORY_LOGINS_FOUND
        if is_fact:
            prev = getattr(d, "factory_login", None)
            try:
                d.factory_login = pair
            except AttributeError:
                pass
            if not macs:
                return prev != pair
            primary = macs[0]
            known = found.get(primary)
            found[primary] = [login.user, login.password]
            removed_dup = False
            for extra in macs[1:]:
                if found.pop(extra, None) is not None:
                    removed_dup = True
            return known != found[primary] or removed_dup
        changed = False
        for m in macs:
            known = found.get(m)
            if known and known[0] == login.user:
                changed = True
                break
        if changed:
            for m in macs:
                found.pop(m, None)
        prev = getattr(d, "factory_login", None)
        if prev and prev[0] == login.user:
            try:
                d.factory_login = None
            except AttributeError:
                pass
            changed = True
        return changed

    if lock is not None:
        with lock:
            return _apply()
    return _apply()


def is_ubiquiti(d) -> bool:
    """True when d is identified as Ubiquiti gear via OUI, discovery, console, or family."""
    if getattr(d, "vendor", "") == "Ubiquiti":
        return True
    if getattr(d, "ubnt_packets", 0) or getattr(d, "console", False):
        return True
    if "ubnt" in (getattr(d, "via", ()) or ()):
        return True
    for m in _device_macs(d):
        if core.is_ubnt_mac(m):
            return True
    if devicetools is not None:
        try:
            if devicetools.family(d) or devicetools._kind(d):
                return True
        except Exception:
            pass
    return False


_is_ubnt = is_ubiquiti


def factory_pairs_for(d) -> list[tuple[str, str]]:
    """Return ordered Ubiquiti factory credential pairs appropriate for device d's family."""
    fam = ""
    kind = ""
    if devicetools is not None:
        try:
            fam = devicetools.family(d)
        except Exception:
            fam = ""
        try:
            kind = devicetools._kind(d)
        except Exception:
            kind = ""
    codes = [
        c.strip().upper()
        for c in (getattr(d, "model_code", ""), getattr(d, "fw_platform", ""))
        if isinstance(c, str) and c.strip()
    ]
    if fam == "unifi-os" or getattr(d, "console", False) or any(_GATEWAY_MODEL_RE.match(c) for c in codes):
        return [("ubnt", "ubnt"), ("ui", "ui"), ("root", "ubnt"), ("root", "ui")]
    if fam == "unifi":
        return [("ubnt", "ubnt"), ("ui", "ui")]
    if kind in ("airos", "edgeos", "isp", "edgeswitch"):
        return [("ubnt", "ubnt")]
    return [("ubnt", "ubnt"), ("ui", "ui")]


def _host_key_alias(mac: str | None, ip: str) -> str:
    fn = getattr(sshcommon, "host_key_alias", None)
    if callable(fn):
        return fn(mac, ip)
    norm = (mac or "").strip().lower()
    if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", norm):
        return "ubnt-" + norm.replace(":", "")
    return ip


def _device_factory_login(d) -> tuple[str, str] | None:
    fn = getattr(core, "device_factory_login", None)
    if callable(fn):
        return fn(d)
    lock = getattr(core, "FACTORY_LOGINS_LOCK", None)
    pairs = getattr(core, "FACTORY_LOGIN_PAIRS", devicetools.FACTORY_LOGINS if devicetools is not None else _FACTORY_SET)
    macs = _device_macs(d)

    def _lookup() -> tuple[str, str] | None:
        for m in macs:
            val = core.FACTORY_LOGINS_FOUND.get(m)
            if isinstance(val, (list, tuple)) and len(val) == 2:
                pair = (val[0], val[1])
                if pair in pairs:
                    return pair
        fl = getattr(d, "factory_login", None)
        if isinstance(fl, (list, tuple)) and len(fl) == 2:
            pair = (fl[0], fl[1])
            if pair in pairs:
                return pair
        return None

    if lock is not None:
        with lock:
            return _lookup()
    return _lookup()


def _forget_factory_login(d) -> None:
    if devicetools is not None:
        devicetools.forget_factory_login(d)
    else:
        lock = getattr(core, "FACTORY_LOGINS_LOCK", None)
        macs = _device_macs(d)

        def _clear() -> None:
            for m in macs:
                core.FACTORY_LOGINS_FOUND.pop(m, None)

        if lock is not None:
            with lock:
                _clear()
        else:
            _clear()
    if getattr(d, "factory_login", None) is not None:
        try:
            d.factory_login = None
        except AttributeError:
            pass


# The default-login check sends logins only to addresses in private networks (RFC 1918), shared
# address space (RFC 6598, carrier-grade NAT) and link-local: where an operator's own gear sits.
# A public address is never tried, whatever was scanned.
PROBE_NETS = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                      "100.64.0.0/10", "169.254.0.0/16"))


def _probeable_ip(ip: str) -> bool:
    if not isinstance(ip, str) or not ip:
        return False
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if not any(addr in net for net in PROBE_NETS):
        return False
    if core._usable_ip(ip):
        return True
    return addr.is_link_local and not (ip.endswith(".0") or ip.endswith(".255"))


def _candidate_ips(d) -> list[str]:
    """Order usable candidate IPs: (0) LAN/routable, (1) 169.254.*, (2) airMAX Wi-Fi IP last."""
    raw = list(getattr(d, "ips", ()) or ())
    if not raw and getattr(d, "ip", ""):
        raw = [d.ip]
    seen: set[str] = set()
    tier0: list[str] = []
    tier1: list[str] = []
    tier2_confirmed: list[str] = []
    tier2_fallback: list[str] = []
    airmax_addr = getattr(core, "AIRMAX_WIFI_IP", "192.168.172.1")

    for ip in raw:
        if not isinstance(ip, str) or ip in seen or not _probeable_ip(ip):
            continue
        seen.add(ip)
        is_confirmed_airmax = False
        try:
            is_confirmed_airmax = bool(core._airmax_wifi_ip(d, ip))
        except Exception:
            is_confirmed_airmax = False
        if is_confirmed_airmax:
            tier2_confirmed.append(ip)
        elif ip == airmax_addr:
            tier2_fallback.append(ip)
        elif ip.startswith("169.254."):
            tier1.append(ip)
        else:
            tier0.append(ip)

    if tier0:
        return tier0 + tier1 + tier2_fallback
    return tier1 + tier2_fallback + tier2_confirmed


def _tcp_probe_port(ip: str, port: int, timeout: float = 1.5) -> tuple[str | None, str]:
    """Identify the TCP service on ip:port (module-level so demo.Demo can patch it)."""
    return core.identify_service(ip, port, timeout=timeout)


def _find_ssh_port(d, ip: str, opts=None, stop: threading.Event | None = None, via: tuple = ()) -> int | None:
    """Return the SSH port for d on ip, performing a targeted TCP banner check if ports weren't scanned."""
    said = d.said_port("ssh") if hasattr(d, "said_port") else None
    services = getattr(d, "services", None) or {}
    found = sorted((p for p, k in services.items() if k == "ssh"), key=lambda p: p != said)
    if found:
        return found[0]
    if isinstance(said, int) and 0 < said < 65536 and services.get(said) in (None, "ssh"):
        return said
    if via:
        # Routed devices behind SSH hops aren't directly TCP-reachable from this host.
        for p in (*(getattr(opts, "ssh_ports", ()) or ()), 22):
            if isinstance(p, int) and 0 < p < 65536:
                return p
        return 22
    primary_ip = getattr(d, "ip", "") or ((getattr(d, "ips", None) or [""])[0])
    needs_probe = (getattr(d, "ports", None) is None) or (ip != primary_ip)
    if needs_probe:
        raw_ports = [said, *(getattr(opts, "ssh_ports", ()) or ()), 22]
        ports: list[int] = []
        for p in raw_ports:
            if isinstance(p, int) and 0 < p < 65536 and p not in ports:
                ports.append(p)
        for port in ports:
            if stop and stop.is_set():
                return None
            try:
                kind, _detail = _tcp_probe_port(ip, port, timeout=1.5)
            except Exception:
                kind = None
            if kind == "ssh":
                return port
    return None


def _find_web_port(d, ip: str, opts=None, stop: threading.Event | None = None) -> tuple[int, bool] | None:
    """Return (port, use_tls) for d's web UI on ip, or None if no web service is found."""
    services = getattr(d, "services", None) or {}
    said_https = d.said_port("https") if hasattr(d, "said_port") else None
    said_http = d.said_port("http") if hasattr(d, "said_port") else None

    https_ports = sorted((p for p, k in services.items() if k == "https"), key=lambda p: p != said_https)
    if https_ports:
        return https_ports[0], True
    http_ports = sorted((p for p, k in services.items() if k == "http"), key=lambda p: p != said_http)
    if http_ports:
        return http_ports[0], False

    if isinstance(said_https, int) and 0 < said_https < 65536 and services.get(said_https) in (None, "https"):
        return said_https, True

    primary_ip = getattr(d, "ip", "") or ((getattr(d, "ips", None) or [""])[0])
    needs_probe = (getattr(d, "ports", None) is None) or (ip != primary_ip)

    if needs_probe:
        # Prefer HTTPS (443 + configured ports) before falling back to plain HTTP (which often only redirects).
        https_candidates: list[int] = []
        for p in (443, *(getattr(opts, "https_ports", ()) or ())):
            if isinstance(p, int) and 0 < p < 65536 and p not in https_candidates:
                https_candidates.append(p)
        for port in https_candidates:
            if stop and stop.is_set():
                return None
            try:
                kind, _detail = _tcp_probe_port(ip, port, timeout=1.5)
            except Exception:
                kind = None
            if kind == "https":
                return port, True
            if kind == "http":
                return port, False

    if isinstance(said_http, int) and 0 < said_http < 65536 and services.get(said_http) in (None, "http"):
        return said_http, False

    if needs_probe:
        if stop and stop.is_set():
            return None
        try:
            kind, _detail = _tcp_probe_port(ip, 80, timeout=1.5)
        except Exception:
            kind = None
        if kind == "https":
            return 80, True
        if kind == "http":
            return 80, False
    return None


def _build_candidates(d, factory: bool, extra_logins: list,
                      existing_factory: tuple[str, str] | None,
                      include_extras: bool) -> tuple[list[tuple[str, str]], set[tuple[str, str]]]:
    """Build ordered (user, password) candidates and the set of factory pairs included."""
    candidates: list[tuple[str, str]] = []
    factory_set: set[tuple[str, str]] = set()
    valid_user = getattr(sshcommon, "valid_user", None)

    if factory:
        pairs = list(factory_pairs_for(d))
        if existing_factory is not None:
            pairs = [existing_factory] + [p for p in pairs if p != existing_factory]
        for pair in pairs:
            if len(candidates) >= MAX_ATTEMPTS:
                break
            if pair not in candidates:
                candidates.append(pair)
                factory_set.add(pair)

    if include_extras:
        added_extra = 0
        for pair in (extra_logins or []):
            if added_extra >= MAX_EXTRA_LOGINS:
                break
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                continue
            user, password = pair[0], pair[1]
            if not isinstance(user, str) or not user or password is None:
                continue
            if callable(valid_user) and not valid_user(user):
                continue
            norm = (user, str(password))
            if norm not in candidates:
                candidates.append(norm)
                added_extra += 1

    return candidates, factory_set


def _wait_between(stop: threading.Event | None, delay: float = INTER_ATTEMPT_DELAY) -> bool:
    """Interruptible inter-attempt delay. Returns True if cancelled during wait."""
    if stop is not None:
        return stop.wait(delay)
    time.sleep(delay)
    return False


def _run_ssh(login, command: str, timeout: float = SSH_CMD_TIMEOUT,
             connect_timeout: float = SSH_CONNECT_TIMEOUT, stop: threading.Event | None = None):
    """Invoke sshrun.run with connect_timeout, gracefully handling test stubs without that kwarg."""
    try:
        return sshrun.run(login, command, timeout=timeout, connect_timeout=connect_timeout, stop=stop)
    except TypeError as exc:
        if "connect_timeout" not in str(exc):
            raise
        return sshrun.run(login, command, timeout=timeout, stop=stop)


def _make_login(ip: str, port: int, user: str, password: str,
                alias: str, known_hosts: Path, via: tuple = ()):
    ctor = getattr(sshrun, "Login", sshcommon.Login) if sshrun is not None else sshcommon.Login
    login = (ctor(ip, port, user, password, alias, known_hosts, via=via) if via
             else ctor(ip, port, user, password, alias, known_hosts))
    try:
        login.probe = True  # the check's own login budget (sshcommon.LIMITS), apart from the user's
    except AttributeError:
        pass
    return login


def _is_ssh_error(exc: Exception) -> bool:
    if isinstance(exc, sshcommon.SSHError):
        return True
    backend_err = getattr(sshrun, "SSHError", None)
    return isinstance(backend_err, type) and issubclass(backend_err, BaseException) and isinstance(exc, backend_err)


# ---------------------------------------------------------------------------
# Pure-stdlib, non-redirecting, strictly-fingerprinted HTTPS/HTTP verification
# ---------------------------------------------------------------------------

def _valid_http_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_multicast)


def _valid_cookie_val(val: str) -> bool:
    v = (val or "").strip().strip('"')
    return bool(v) and v.lower() not in ("deleted", "none", "null", "false")


def _extract_cookies(headers: list[tuple[str, str]]) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for k, v in headers:
        if k.lower() != "set-cookie":
            continue
        first = v.split(";", 1)[0].strip()
        if "=" in first:
            name, val = first.split("=", 1)
            name = name.strip()
            if name:
                cookies[name] = val.strip()
    return cookies


def _merge_cookies(base: dict[str, str], updates: dict[str, str]) -> dict[str, str]:
    merged = {k: v for k, v in (base or {}).items() if _valid_cookie_val(v)}
    for k, v in (updates or {}).items():
        if _valid_cookie_val(v):
            merged[k] = v
        else:
            merged.pop(k, None)
    return merged


def _cookie_header(cookies: dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in cookies.items() if _valid_cookie_val(v))


def _header_value(headers: list[tuple[str, str]], name: str) -> str:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return ""


def _parse_json_dict(body: bytes) -> dict | None:
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _is_login_redirect(location: str) -> bool:
    if not location:
        return False
    parsed = urllib.parse.urlparse(location)
    path = (parsed.path or "").lower()
    query = (parsed.query or "").lower()
    if any(tok in path for tok in ("/login", "login.cgi", "login.html", "signin")):
        return True
    if any(tok in query for tok in ("error=", "failed=", "invalid=", "auth=")):
        return True
    return False


def _same_host_https_redirect(ip: str, location: str) -> int | None:
    """Return target HTTPS port iff location is an explicit same-IP https:// redirect (SSRF-safe)."""
    if not location:
        return None
    try:
        parsed = urllib.parse.urlparse(location)
        raw_port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "https":
        return None
    host = parsed.hostname
    if host not in (None, "", ip):
        return None
    port = 443 if raw_port is None else raw_port
    if not (1 <= port <= 65535):
        return None
    return port


def _encode_multipart(fields: dict[str, str]) -> tuple[str, bytes]:
    """Build an RFC 7578 multipart/form-data payload (used by Ubiquiti airOS 5/6 /login.cgi)."""
    boundary = f"----OpenDiscoForm{secrets.token_hex(12)}"
    chunks: list[bytes] = []
    for name, value in fields.items():
        chunks.append(f"--{boundary}\r\n".encode("ascii"))
        chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode("ascii"))
        chunks.append(value.encode("utf-8"))
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("ascii"))
    return f"multipart/form-data; boundary={boundary}", b"".join(chunks)


def _is_airos_status_json(data: dict) -> bool:
    return (
        any(k in data for k in ("host", "interfaces", "wireless"))
        and not data.get("error")
        and data.get("authenticated") is not False
        and data.get("success") is not False
    )


def _is_edgeos_sysinfo_json(data: dict) -> bool:
    return data.get("success") is True and not data.get("error")


def _endpoint_is_public(ctx: dict, ip: str, port: int, use_tls: bool, path: str, validator) -> bool:
    """Return True if path returns an authenticated-looking JSON response WITHOUT credentials."""
    cache = ctx.setdefault("_public_endpoints", {})
    if path in cache:
        return bool(cache[path])
    try:
        u_status, _uh, u_body = _http_request(ip, port, use_tls, "GET", path, {"Accept": "application/json"})
    except (OSError, http.client.HTTPException):
        return False
    u_data = _parse_json_dict(u_body) if u_status == 200 else None
    is_public = bool(u_data is not None and validator(u_data))
    cache[path] = is_public
    return is_public


def _http_request(ip: str, port: int, use_tls: bool, method: str, path: str,
                  headers: dict[str, str] | None = None, body: bytes | None = None,
                  timeout: float = HTTP_TIMEOUT) -> tuple[int, list[tuple[str, str]], bytes]:
    """Execute one raw stdlib HTTP/HTTPS request with zero redirect following and bounded read."""
    req_headers = {"Connection": "close", "User-Agent": "OpenDisco"}
    if headers:
        req_headers.update(headers)
    if use_tls:
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            ip, port, timeout=timeout, context=core._insecure_ctx()
        )
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw_headers = list(resp.getheaders())
        data = resp.read(HTTP_READ_LIMIT)
        return resp.status, raw_headers, data
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _detect_http_profile(d, ip: str, port: int, use_tls: bool,
                         stop: threading.Event | None, recheck: bool) -> tuple[str, dict] | None:
    """Strictly fingerprint a Ubiquiti web interface before any credential is sent.

    Returns (profile_name, context_dict) or None if no Ubiquiti profile matches.
    Raises OSError / http.client.HTTPException on transport failures.
    """
    if stop and stop.is_set():
        return ("cancelled", {})

    # 1. UniFi OS Console (/api/system JSON fingerprint)
    sys_status, sys_hdrs, sys_body = _http_request(ip, port, use_tls, "GET", "/api/system")
    sys_ct = _header_value(sys_hdrs, "content-type").lower()
    sys_data = _parse_json_dict(sys_body) if "json" in sys_ct or sys_body.lstrip().startswith(b"{") else None
    if sys_status == 200 and sys_data is not None and any(
        k in sys_data for k in ("hardware", "ucoreVersion", "isSetup")
    ):
        if sys_data.get("isSetup") is False and not recheck:
            return None
        csrf = _header_value(sys_hdrs, "x-csrf-token")
        cookies = _merge_cookies({}, _extract_cookies(sys_hdrs))
        if not csrf:
            if stop and stop.is_set():
                return ("cancelled", {})
            try:
                _st, r_hdrs, _rb = _http_request(ip, port, use_tls, "GET", "/")
                csrf = _header_value(r_hdrs, "x-csrf-token") or csrf
                cookies = _merge_cookies(cookies, _extract_cookies(r_hdrs))
            except (OSError, http.client.HTTPException):
                pass
        return ("unifi-os", {"csrf": csrf, "cookies": cookies})

    if stop and stop.is_set():
        return ("cancelled", {})

    # Fetch root page once for HTTP->HTTPS same-host check, EdgeOS, airOS 8, and console CSRF inspection
    root_status, root_hdrs, root_body = _http_request(ip, port, use_tls, "GET", "/")
    if not use_tls and root_status in (301, 302, 307, 308):
        target_https = _same_host_https_redirect(ip, _header_value(root_hdrs, "location"))
        if target_https is not None:
            return ("https_redirect", {"port": target_https})

    root_cookies = _merge_cookies({}, _extract_cookies(root_hdrs))
    root_csrf_token = _header_value(root_hdrs, "x-csrf-token")
    root_csrf_id = _header_value(root_hdrs, "x-csrf-id")
    root_html = root_body.decode("latin-1", errors="replace")

    # UniFi OS fallback if device was already confirmed as a console and root returned CSRF token
    if getattr(d, "console", False) and (root_csrf_token or (sys_status in (401, 403) and sys_data is not None)):
        return ("unifi-os", {"csrf": root_csrf_token, "cookies": root_cookies})

    # 2. EdgeOS Web UI (PHPSESSID or beaker.session.id + EdgeOS login form)
    if (
        root_status == 200
        and (
            _valid_cookie_val(root_cookies.get("PHPSESSID", ""))
            or _valid_cookie_val(root_cookies.get("beaker.session.id", ""))
        )
        and "edgeos" in root_html.lower()
        and _FORM_USER_RE.search(root_html)
        and _FORM_PASS_RE.search(root_html)
    ):
        return ("edgeos", {"cookies": root_cookies})

    if stop and stop.is_set():
        return ("cancelled", {})

    # 3. airOS 8 / Wave / UISP / LTU / airFiber (/api/auth)
    airos8_cookie = any(
        k.startswith("AIROS_") and k != "AIROS_SESSIONID" and _valid_cookie_val(v)
        for k, v in root_cookies.items()
    )
    auth_status, auth_hdrs, auth_body = _http_request(ip, port, use_tls, "GET", "/api/auth")
    auth_cookies = _merge_cookies({}, _extract_cookies(auth_hdrs))
    auth_ct = _header_value(auth_hdrs, "content-type").lower()
    auth_csrf = _header_value(auth_hdrs, "x-csrf-id") or root_csrf_id
    auth_has_airos8_cookie = any(
        k.startswith("AIROS_") and k != "AIROS_SESSIONID" and _valid_cookie_val(v)
        for k, v in auth_cookies.items()
    )
    auth_server = (_header_value(auth_hdrs, "server") + " " + _header_value(root_hdrs, "server")).lower()
    auth_html = auth_body.decode("latin-1", errors="replace")
    auth_is_login_html = bool("html" in auth_ct and _FORM_PASS_RE.search(auth_html))
    auth_marker = (
        airos8_cookie
        or auth_has_airos8_cookie
        or bool(auth_csrf)
        or "json" in auth_ct
        or any(tok in auth_server for tok in ("ubnt", "airos", "uisp", "wave"))
    )
    strong_root_airos8 = airos8_cookie or bool(root_csrf_id)
    if (strong_root_airos8 and auth_status in (200, 400, 401, 403, 404, 405)) or (
        auth_status in (200, 400, 401, 403, 405)
        and auth_marker
        and not auth_is_login_html
        and not (auth_status == 200 and "html" in auth_ct and not (airos8_cookie or auth_csrf))
    ):
        merged = _merge_cookies(root_cookies, auth_cookies)
        return ("airos8", {"csrf": auth_csrf, "cookies": merged})

    if stop and stop.is_set():
        return ("cancelled", {})

    # 4. Legacy airOS 5/6 (/login.cgi with AIROS_SESSIONID + login form, multipart by default)
    login_status, login_hdrs, login_body = _http_request(ip, port, use_tls, "GET", "/login.cgi")
    login_cookies = _merge_cookies({}, _extract_cookies(login_hdrs))
    login_html = login_body.decode("latin-1", errors="replace")
    if (
        login_status == 200
        and (
            _valid_cookie_val(login_cookies.get("AIROS_SESSIONID", ""))
            or _valid_cookie_val(root_cookies.get("AIROS_SESSIONID", ""))
        )
        and _FORM_USER_RE.search(login_html)
        and _FORM_PASS_RE.search(login_html)
    ):
        merged = _merge_cookies(root_cookies, login_cookies)
        form_match = re.search(r"<form\b[^>]*>", login_html, re.I)
        if form_match and "enctype" in form_match.group(0).lower():
            use_multipart = "multipart/form-data" in form_match.group(0).lower()
        else:
            lower_html = login_html.lower()
            use_multipart = ("multipart/form-data" in lower_html) or (
                "application/x-www-form-urlencoded" not in lower_html
            )
        return ("airos5", {"cookies": merged, "multipart": use_multipart})

    return None


def _try_http_unifi_os(ip: str, port: int, use_tls: bool, user: str, password: str,
                       ctx: dict) -> str:
    """Attempt one UniFi OS /api/auth/login check. Returns 'hit' | 'auth' | 'error'."""
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    csrf = ctx.get("csrf") or ""
    if csrf:
        headers["X-CSRF-Token"] = csrf
    cookies = dict(ctx.get("cookies") or {})
    if cookies:
        headers["Cookie"] = _cookie_header(cookies)
    payload = json.dumps({"username": user, "password": password, "remember": False}).encode("utf-8")
    status, resp_hdrs, resp_body = _http_request(ip, port, use_tls, "POST", "/api/auth/login", headers, payload)
    resp_cookies = _extract_cookies(resp_hdrs)
    if any(_valid_cookie_val(v) for v in resp_cookies.values()):
        ctx["cookies"] = _merge_cookies(cookies, resp_cookies)
    new_csrf = _header_value(resp_hdrs, "x-csrf-token") or csrf
    if new_csrf:
        ctx["csrf"] = new_csrf
    ct = _header_value(resp_hdrs, "content-type").lower()
    data = _parse_json_dict(resp_body) if "json" in ct else None

    if status == 200 and data is not None:
        code_val = str(data.get("code") or "").upper()
        has_error = bool(
            data.get("error")
            or data.get("success") is False
            or data.get("authenticated") is False
            or any(tok in code_val for tok in ("AUTH", "UNAUTH", "FORBID", "INVALID", "FAIL", "ERROR"))
        )
        tok = resp_cookies.get("TOKEN", "")
        has_valid_token = _valid_cookie_val(tok)
        has_unique_id = isinstance(data.get("unique_id"), str) and bool(data["unique_id"].strip())
        has_roles = isinstance(data.get("roles"), list) and len(data["roles"]) > 0
        has_user_claim = data.get("username") == user and (
            has_valid_token
            or any(k in data for k in ("id", "isOwner", "isSuperAdmin", "permissions", "ssoId", "full_name"))
        )
        if not has_error and (has_unique_id or has_roles or has_valid_token or has_user_claim):
            # Best-effort logout to avoid lingering sessions
            logout_cookies = _merge_cookies(cookies, resp_cookies)
            logout_hdrs: dict[str, str] = {}
            if logout_cookies:
                logout_hdrs["Cookie"] = _cookie_header(logout_cookies)
            if new_csrf:
                logout_hdrs["X-CSRF-Token"] = new_csrf
            try:
                _http_request(ip, port, use_tls, "POST", "/api/auth/logout", logout_hdrs, b"")
            except (OSError, http.client.HTTPException):
                pass
            return "hit"
        return "error"

    if status == 401 and (data is not None or "json" in ct):
        return "auth"
    if status == 403 and (data is not None or "json" in ct):
        if data is None:
            return "error"
        detail = " ".join(
            str(data.get(k) or "") for k in ("code", "message", "error")
        ).upper()
        if any(tok in detail for tok in ("CSRF", "LIMIT", "LOCK", "RATE", "TOO_MANY", "TOO MANY", "THROTTLE", "FORBIDDEN")):
            return "error"
        if any(tok in detail for tok in ("INVALID", "CREDENTIAL", "PASSWORD", "UNAUTHORIZED", "AUTHENTICATION_FAILED")):
            return "auth"
        return "error"
    return "error"


def _try_http_airos8(ip: str, port: int, use_tls: bool, user: str, password: str,
                     ctx: dict) -> str:
    """Attempt one airOS 8 / Wave / UISP /api/auth check + authenticated /status.cgi verification."""
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    csrf = ctx.get("csrf") or ""
    if csrf:
        headers["X-CSRF-ID"] = csrf
    cookies = dict(ctx.get("cookies") or {})
    if cookies:
        headers["Cookie"] = _cookie_header(cookies)
    payload = json.dumps({"username": user, "password": password}).encode("utf-8")
    status, resp_hdrs, resp_body = _http_request(ip, port, use_tls, "POST", "/api/auth", headers, payload)
    resp_cookies = _extract_cookies(resp_hdrs)
    verify_cookies = _merge_cookies(cookies, resp_cookies)
    if any(_valid_cookie_val(v) for v in resp_cookies.values()):
        ctx["cookies"] = verify_cookies
    auth_token = _header_value(resp_hdrs, "x-auth-token").strip()
    new_csrf = _header_value(resp_hdrs, "x-csrf-id") or csrf
    if new_csrf:
        ctx["csrf"] = new_csrf
    resp_ct = _header_value(resp_hdrs, "content-type").lower()
    resp_text = resp_body.decode("latin-1", errors="replace")
    resp_json = _parse_json_dict(resp_body)

    if status == 401:
        return "auth"
    if status == 403:
        return "error"

    if status == 200:
        if "html" in resp_ct or _FORM_PASS_RE.search(resp_text):
            return "auth"
        if resp_json is not None and (
            resp_json.get("error")
            or resp_json.get("success") is False
            or resp_json.get("authenticated") is False
        ):
            return "auth"

        has_airos_cookie = any(
            k.startswith("AIROS_") and _valid_cookie_val(v)
            for k, v in verify_cookies.items()
        )
        if not (auth_token or has_airos_cookie):
            return "error"

        v_hdrs: dict[str, str] = {"Accept": "application/json"}
        if verify_cookies:
            v_hdrs["Cookie"] = _cookie_header(verify_cookies)
        if auth_token:
            v_hdrs["X-Auth-Token"] = auth_token
        if new_csrf:
            v_hdrs["X-CSRF-ID"] = new_csrf

        status_paths = ("/api/status", "/status.cgi") if auth_token else ("/status.cgi", "/api/status")
        auth_reject_count = 0
        saw_non_auth_err = False
        for spath in status_paths:
            v_status, _vh, v_body = _http_request(ip, port, use_tls, "GET", spath, v_hdrs)
            if v_status in (404, 405):
                continue
            v_data = _parse_json_dict(v_body) if v_status == 200 else None
            if v_data is not None and _is_airos_status_json(v_data):
                # Defeat unauthenticated-endpoint false positives: confirm spath requires auth.
                if _endpoint_is_public(ctx, ip, port, use_tls, spath, _is_airos_status_json):
                    return "error"
                try:
                    if spath == "/api/status":
                        _http_request(ip, port, use_tls, "DELETE", "/api/auth", v_hdrs)
                    else:
                        _http_request(ip, port, use_tls, "POST", "/logout.cgi", v_hdrs, b"")
                except (OSError, http.client.HTTPException):
                    pass
                return "hit"
            if v_status in (302, 303, 401, 403) or (
                v_status == 200 and _FORM_PASS_RE.search(v_body.decode("latin-1", errors="replace"))
            ):
                auth_reject_count += 1
                continue
            saw_non_auth_err = True
        if auth_token:
            if auth_reject_count == len(status_paths) and not saw_non_auth_err:
                return "auth"
            return "error"
        if auth_reject_count > 0 and not saw_non_auth_err:
            return "auth"
        return "error"

    return "error"


def _try_http_airos5(ip: str, port: int, use_tls: bool, user: str, password: str,
                     ctx: dict) -> str:
    """Attempt one legacy airOS 5/6 /login.cgi check (multipart by default) + /status.cgi verification."""
    cookies = dict(ctx.get("cookies") or {})
    fields = {"username": user, "password": password, "uri": "/status.cgi"}
    if ctx.get("multipart", True):
        ctype, body = _encode_multipart(fields)
    else:
        ctype = "application/x-www-form-urlencoded"
        body = urllib.parse.urlencode(fields).encode("ascii")
    headers = {"Content-Type": ctype}
    if cookies:
        headers["Cookie"] = _cookie_header(cookies)
    status, resp_hdrs, resp_body = _http_request(ip, port, use_tls, "POST", "/login.cgi", headers, body)
    resp_cookies = _extract_cookies(resp_hdrs)
    merged_cookies = _merge_cookies(cookies, resp_cookies)
    if _valid_cookie_val(resp_cookies.get("AIROS_SESSIONID", "")):
        ctx["cookies"] = merged_cookies

    if status in (401, 403):
        return "auth"
    if status in (302, 303) and _is_login_redirect(_header_value(resp_hdrs, "location")):
        return "auth"
    if status == 200:
        html = resp_body.decode("latin-1", errors="replace")
        if _FORM_PASS_RE.search(html):
            return "auth"
    if status in (200, 302, 303):
        v_hdrs = {"Cookie": _cookie_header(merged_cookies)} if merged_cookies else {}
        v_status, _vh, v_body = _http_request(ip, port, use_tls, "GET", "/status.cgi", v_hdrs)
        v_data = _parse_json_dict(v_body) if v_status == 200 else None
        if v_data is not None and _is_airos_status_json(v_data):
            if _endpoint_is_public(ctx, ip, port, use_tls, "/status.cgi", _is_airos_status_json):
                return "error"
            try:
                _http_request(ip, port, use_tls, "GET", "/logout.cgi", v_hdrs)
            except (OSError, http.client.HTTPException):
                pass
            return "hit"
        if v_status in (302, 303, 401, 403) or (
            v_status == 200 and _FORM_PASS_RE.search(v_body.decode("latin-1", errors="replace"))
        ):
            return "auth"
    return "error"


def _try_http_edgeos(ip: str, port: int, use_tls: bool, user: str, password: str,
                     ctx: dict) -> str:
    """Attempt one EdgeOS web UI POST / check + /api/edge/get.json?data=sys_info verification."""
    cookies = dict(ctx.get("cookies") or {})
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if cookies:
        headers["Cookie"] = _cookie_header(cookies)
    body = urllib.parse.urlencode({"username": user, "password": password}).encode("ascii")
    status, resp_hdrs, resp_body = _http_request(ip, port, use_tls, "POST", "/", headers, body)
    resp_cookies = _extract_cookies(resp_hdrs)
    merged_cookies = _merge_cookies(cookies, resp_cookies)
    if any(_valid_cookie_val(v) for v in resp_cookies.values()):
        ctx["cookies"] = merged_cookies

    if status in (401, 403):
        return "auth"
    if status in (302, 303) and _is_login_redirect(_header_value(resp_hdrs, "location")):
        return "auth"
    if status == 200:
        html = resp_body.decode("latin-1", errors="replace")
        if _FORM_PASS_RE.search(html):
            return "auth"
    if status in (302, 303):
        v_hdrs = {"Accept": "application/json"}
        if merged_cookies:
            v_hdrs["Cookie"] = _cookie_header(merged_cookies)
        sysinfo_path = "/api/edge/get.json?data=sys_info"
        v_status, _vh, v_body = _http_request(ip, port, use_tls, "GET", sysinfo_path, v_hdrs)
        v_data = _parse_json_dict(v_body) if v_status == 200 else None
        if v_data is not None and _is_edgeos_sysinfo_json(v_data):
            if _endpoint_is_public(ctx, ip, port, use_tls, sysinfo_path, _is_edgeos_sysinfo_json):
                return "error"
            try:
                _http_request(ip, port, use_tls, "GET", "/logout", v_hdrs)
            except (OSError, http.client.HTTPException):
                pass
            return "hit"
        if (
            v_status in (302, 303, 401, 403)
            or (v_data is not None and v_data.get("success") is False)
            or (v_status == 200 and _FORM_PASS_RE.search(v_body.decode("latin-1", errors="replace")))
        ):
            return "auth"
    return "error"


_HTTP_PROFILE_HANDLERS = {
    "unifi-os": _try_http_unifi_os,
    "airos8": _try_http_airos8,
    "airos5": _try_http_airos5,
    "edgeos": _try_http_edgeos,
}


def _probe_http_login(d, ip: str, candidates: list[tuple[str, str]],
                      port: int | None = None, use_tls: bool | None = None,
                      opts=None, log=None, stop: threading.Event | None = None,
                      recheck: bool = False,
                      auth_rejected: set[tuple[str, str]] | None = None) -> ProbeResult | None:
    """Defensive pure-stdlib non-redirecting HTTPS/HTTP probe for fingerprinted Ubiquiti web UIs.

    Module-level so demo.Demo can patch it cleanly. Returns:
    - ProbeResult('hit' | 'rejected' | 'unreachable' | 'error' | 'cancelled') if a Ubiquiti
      web profile was matched and probed;
    - None if no web port was found or no Ubiquiti web UI fingerprint matched (zero POSTs sent).
    """
    if stop and stop.is_set():
        return ProbeResult("cancelled")
    if not _valid_http_ip(ip) or not candidates:
        return None

    if port is None or use_tls is None:
        web = _find_web_port(d, ip, opts, stop)
        if not web:
            return None
        port, use_tls = web
    proto = "https" if use_tls else "http"

    try:
        detected = _detect_http_profile(d, ip, port, use_tls, stop, recheck)
        if detected is not None and detected[0] == "https_redirect" and not use_tls:
            port = int(detected[1]["port"])
            use_tls = True
            proto = "https"
            detected = _detect_http_profile(d, ip, port, use_tls, stop, recheck)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        if log:
            log(f"  {ip}:{port}: {proto} probe failed ({type(exc).__name__})")
        return ProbeResult("unreachable", port=port, proto=proto)

    if detected is None:
        return None
    profile, ctx = detected
    if profile == "cancelled":
        return ProbeResult("cancelled")
    if profile not in _HTTP_PROFILE_HANDLERS:
        return None

    # UniFi OS Web UI (/api/auth/login) does not accept Linux SSH root accounts.
    http_candidates = [c for c in candidates if c[0] != "root"] if profile == "unifi-os" else list(candidates)
    if not http_candidates:
        return None

    handler = _HTTP_PROFILE_HANDLERS[profile]
    rejected_local: set[tuple[str, str]] = auth_rejected if auth_rejected is not None else set()
    had_err = False
    had_transport = False

    for i, (user, password) in enumerate(http_candidates):
        if stop and stop.is_set():
            return ProbeResult("cancelled")
        if log:
            log(f"  {ip}:{port} ({proto}/{profile}): trying {user} (attempt {i + 1}/{len(http_candidates)})")
        try:
            outcome = handler(ip, port, use_tls, user, password, ctx)
        except (OSError, http.client.HTTPException) as exc:
            had_transport = True
            if log:
                log(f"  {ip}:{port}: {proto} attempt with {user} failed ({type(exc).__name__})")
            break
        except Exception as exc:
            had_err = True
            if log:
                log(f"  {ip}:{port}: {proto} attempt with {user} failed ({type(exc).__name__})")
            break

        if outcome == "hit":
            is_fact = _is_factory_pair(user, password)
            return ProbeResult("hit", user=user, password=password, port=port, proto=proto, is_factory=is_fact)
        if outcome == "auth":
            rejected_local.add((user, password))
        else:
            had_err = True
            break

        if i + 1 < len(http_candidates):
            if _wait_between(stop):
                return ProbeResult("cancelled")

    if had_transport:
        return ProbeResult("unreachable", port=port, proto=proto)
    if had_err:
        return ProbeResult("error", port=port, proto=proto)
    if rejected_local:
        return ProbeResult("rejected", port=port, proto=proto)
    return ProbeResult("error", port=port, proto=proto)


# ---------------------------------------------------------------------------
# Per-device and concurrent inventory probing
# ---------------------------------------------------------------------------

def _record_hit(d, ip: str, port: int, proto: str, user: str, password: str,
                mac: str, alias: str, kh_path: Path, via: tuple, save: bool,
                existing_factory: tuple[str, str] | None,
                auth_rejected: set[tuple[str, str]], log=None) -> ProbeResult:
    """Update factory-login tracking and optional OS keyring on a verified login hit."""
    login = _make_login(ip, port, user, password, alias, kh_path, via=via)
    is_fact = _is_factory_login(login)

    if not is_fact and existing_factory is not None and existing_factory in auth_rejected:
        _forget_factory_login(d)

    _note_login(d, login)
    if not mac and is_fact and getattr(d, "factory_login", None) != (user, password):
        try:
            d.factory_login = (user, password)
        except AttributeError:
            pass

    saved_cred: tuple[str, str, int] | None = None
    if save and not is_fact and mac and proto == "ssh" and credstore is not None:
        try:
            avail = bool(credstore.available())
        except Exception:
            avail = False
        if avail:
            try:
                ok = bool(credstore.save(mac, user, password))
            except Exception as exc:
                ok = False
                if log:
                    log(f"  {ip}: could not save credentials ({exc})")
            else:
                if ok:
                    saved_cred = (mac, user, port)
                    if log:
                        log(f"  {ip}: saved credentials for {mac}")
                elif log:
                    log(f"  {ip}: could not save credentials for {mac} (credential store refused)")
    elif log and not save and not is_fact:
        log(f"  {ip}: login succeeded but credential saving is disabled")

    if log:
        log(f"  {ip}: login succeeded with {user} ({proto})")
    return ProbeResult(
        "hit",
        user=user,
        password=password,
        port=port,
        proto=proto,
        is_factory=is_fact,
        saved_cred=saved_cred,
    )


def probe_device(d, factory: bool, extra_logins: list, save: bool,
                 log=None, stop: threading.Event | None = None, recheck: bool = False,
                 known_hosts: Path | str | None = None, via: tuple = (), opts=None) -> ProbeResult:
    """Check one device; every login pair is sent to it at most once, whatever its IPs and
    protocols. The result's ``attempts`` counts the pairs sent."""
    sent: set[tuple[str, str]] = set()
    res = _probe_device(d, factory, extra_logins, save, log=log, stop=stop, recheck=recheck,
                        known_hosts=known_hosts, via=via, opts=opts, sent=sent)
    return replace(res, attempts=len(sent)) if sent else res


def _ledger(opts) -> dict:
    """The scan's count of factory logins sent, by device (shared by its rounds and workers)."""
    with _LEDGER_LOCK:
        ledger = getattr(opts, "cred_ledger", None) if opts is not None else None
        if not isinstance(ledger, dict):
            ledger = {}
            if opts is not None:
                try:
                    opts.cred_ledger = ledger
                except AttributeError:
                    pass
        return ledger


def _ledger_key(d) -> str:
    raw = getattr(d, "mac", None)
    if raw and core.valid_mac(raw):
        return core.norm_mac(raw)
    return "key:" + str(getattr(d, "key", None) or (getattr(d, "ips", None) or [""])[0])


def _take_factory(ledger: dict, key: str, n: int = 1) -> int:
    """Reserve up to n factory logins for this device; returns how many may be sent."""
    with _LEDGER_LOCK:
        used = ledger.get(key, 0)
        take = max(0, min(n, MAX_FACTORY_PER_DEVICE - used))
        ledger[key] = used + take
        return take


def _give_back(ledger: dict, key: str, n: int) -> None:
    with _LEDGER_LOCK:
        ledger[key] = max(0, ledger.get(key, 0) - n)


def _probe_device(d, factory: bool, extra_logins: list, save: bool,
                  log=None, stop: threading.Event | None = None, recheck: bool = False,
                  known_hosts: Path | str | None = None, via: tuple = (), opts=None,
                  sent: set | None = None) -> ProbeResult:
    """Verify factory defaults and/or user-selected saved logins on one Ubiquiti device.

    Invariants:
    - Never clears an existing FACTORY-LOGIN warning unless factory=True AND the exact
      previously recorded factory pair received an explicit authentication rejection.
    - Never saves factory logins to the OS credential store.
    - Preserves factory checks even when a device already has a saved login in credstore.
    - Works with Deep checks OFF (targeted TCP port check without mutating d.ports).
    - Supports multi-IP fallback, MAC-less Ubiquiti devices, and HTTPS-only Ubiquiti gear.
    """
    if stop and stop.is_set():
        return ProbeResult("cancelled")
    if not is_ubiquiti(d):
        return ProbeResult("skipped_not_ubnt")

    ips = _candidate_ips(d)
    if not ips:
        return ProbeResult("skipped_no_ip")

    raw_mac = getattr(d, "mac", None)
    mac = core.norm_mac(raw_mac) if raw_mac and core.valid_mac(raw_mac) else ""

    # Never skip factory-default checks solely because has_saved_login(mac) is True.
    include_extras = bool(recheck or not (mac and has_saved_login(mac)))
    existing_factory = _device_factory_login(d)
    candidates, factory_set = _build_candidates(d, factory, extra_logins, existing_factory, include_extras)
    if not candidates:
        return ProbeResult("skipped_no_port")

    if sent is None:
        sent = set()
    ledger, lkey = _ledger(opts), _ledger_key(d)
    kh_raw = known_hosts or PROBE_KNOWN_HOSTS
    kh_path = Path(kh_raw)
    via_tuple = tuple(via or ())

    ssh_ok = ssh_backend_available()
    auth_rejected: set[tuple[str, str]] = set()
    any_port_found = False
    had_transport_err = False
    had_other_err = False
    factory_aborted = False
    last_ip = ips[0]

    for ip in ips:
        if stop and stop.is_set():
            return ProbeResult("cancelled")
        last_ip = ip
        alias = _host_key_alias(mac or None, ip)

        ssh_answered_definitively = False
        ssh_key_or_other_err = False
        ssh_port: int | None = None

        if ssh_ok:
            ssh_port = _find_ssh_port(d, ip, opts, stop, via=via_tuple)
            if stop and stop.is_set():
                return ProbeResult("cancelled")

        if ssh_ok and ssh_port:
            any_port_found = True
            terms.private(kh_path.parent)
            try:
                kh_path.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass

            ip_transport_err = False
            ip_other_err = False
            ip_factory_aborted = False

            for i, (user, password) in enumerate(candidates):
                if stop and stop.is_set():
                    return ProbeResult("cancelled")
                if (user, password) in sent:
                    continue  # already sent to this device on another IP: never twice
                if _is_factory_pair(user, password) and not _take_factory(ledger, lkey):
                    if log:
                        log(f"  {ip}: {MAX_FACTORY_PER_DEVICE} factory logins already sent this scan; no more")
                    continue
                sent.add((user, password))
                if log:
                    log(f"  {ip}:{ssh_port}: trying {user} (attempt {i + 1}/{len(candidates)})")
                login = _make_login(ip, ssh_port, user, password, alias, kh_path, via=via_tuple)
                try:
                    result = _run_ssh(
                        login, "true",
                        timeout=SSH_CMD_TIMEOUT,
                        connect_timeout=SSH_CONNECT_TIMEOUT,
                        stop=stop,
                    )
                except Exception as exc:
                    if _is_ssh_error(exc):
                        kind = getattr(exc, "kind", "other")
                        if kind == "cancelled":
                            return ProbeResult("cancelled")
                        if kind == "limited":  # refused before anything was sent (sshcommon.LIMITS)
                            sent.discard((user, password))
                            if _is_factory_pair(user, password):
                                _give_back(ledger, lkey, 1)
                            if log:
                                log(f"  {ip}: {exc}")
                            return ProbeResult("skipped_limited")
                        if kind == "auth":
                            auth_rejected.add((user, password))
                            if log:
                                log(f"  {ip}: attempt with {user} rejected (auth)")
                        elif kind in ("refused", "unreachable", "timeout"):
                            if kind != "timeout":
                                sent.discard((user, password))  # never connected: nothing was sent
                                if _is_factory_pair(user, password):
                                    _give_back(ledger, lkey, 1)
                            ip_transport_err = True
                            if any(p not in auth_rejected for p in factory_set):
                                ip_factory_aborted = True
                            if log:
                                log(f"  {ip}: attempt with {user} failed ({kind})")
                            break
                        else:
                            # key / algorithms / forwarding / other: never clear FACTORY-LOGIN
                            ip_other_err = True
                            ssh_key_or_other_err = True
                            if any(p not in auth_rejected for p in factory_set):
                                ip_factory_aborted = True
                            if log:
                                log(f"  {ip}: attempt with {user} failed ({kind})")
                            break
                    else:
                        ip_other_err = True
                        ssh_key_or_other_err = True
                        if any(p not in auth_rejected for p in factory_set):
                            ip_factory_aborted = True
                        if log:
                            log(f"  {ip}: attempt with {user} failed ({type(exc).__name__})")
                        break
                else:
                    # Any non-255 exit code without SSHError proves SSH auth succeeded
                    # (handles EdgeSwitch and restricted non-POSIX CLIs where "true" exits 1/127).
                    if result is not None and result.code is not None and result.code != 255:
                        return _record_hit(
                            d, ip, ssh_port, "ssh", user, password,
                            mac, alias, kh_path, via_tuple, save,
                            existing_factory, auth_rejected, log=log,
                        )
                    ip_other_err = True
                    ssh_key_or_other_err = True
                    if any(p not in auth_rejected for p in factory_set):
                        ip_factory_aborted = True
                    if log:
                        log(f"  {ip}: attempt with {user} failed (ssh exit 255)")
                    break

                if i + 1 < len(candidates):
                    if _wait_between(stop):
                        return ProbeResult("cancelled")

            if not ip_transport_err and not ip_other_err:
                ssh_answered_definitively = True
                factory_aborted = False
                had_transport_err = False
                had_other_err = False
                break

            if ip_transport_err:
                had_transport_err = True
            if ip_other_err:
                had_other_err = True
            if ip_factory_aborted:
                factory_aborted = True

        # Fallback to strictly-fingerprinted stdlib HTTPS/HTTP probe only when SSH did not
        # answer definitively and was not blocked by a host-key / algorithm error.
        if not ssh_answered_definitively and not ssh_key_or_other_err and not via_tuple:
            if stop and stop.is_set():
                return ProbeResult("cancelled")
            http_rejected: set[tuple[str, str]] = set()
            # Only factory pairs over the web fallback: the user's own saved logins go over SSH
            # alone, never over plain HTTP or unverified HTTPS. A pair already sent is not resent.
            http_pairs = [c for c in candidates if _is_factory_pair(*c) and c not in sent]
            # The same login-failure limit as SSH (sshcommon.LIMITS, the check's budget)
            limit_login = sshcommon.Login(ip, 22, "", "", alias, kh_path, probe=True)
            try:
                sshcommon.check_login_allowed(limit_login)
            except sshcommon.SSHError as e:
                if log:
                    log(f"  {ip}: {e}")
                http_pairs = []
            taken = _take_factory(ledger, lkey, len(http_pairs)) if http_pairs else 0
            http_pairs = http_pairs[:taken]
            http_res = None
            if http_pairs:
                http_res = _probe_http_login(
                    d, ip, http_pairs,
                    opts=opts, log=log, stop=stop, recheck=recheck,
                    auth_rejected=http_rejected,
                )
                if http_res is not None:  # None: no fingerprinted web login, nothing was sent
                    sent.update(http_pairs)
                    for _pair in http_rejected:
                        sshcommon.note_login_failed(limit_login)
                else:
                    _give_back(ledger, lkey, len(http_pairs))
            if http_res is not None:
                any_port_found = True
                if http_res.status == "cancelled":
                    return ProbeResult("cancelled")
                if http_res.status == "hit":
                    if not had_transport_err and not had_other_err:
                        auth_rejected.update(http_rejected)
                    return _record_hit(
                        d, ip, http_res.port, http_res.proto, http_res.user, http_res.password,
                        mac, alias, kh_path, via_tuple, save,
                        existing_factory, auth_rejected, log=log,
                    )
                if http_res.status == "rejected":
                    if not had_transport_err and not had_other_err:
                        if http_rejected:
                            auth_rejected.update(http_rejected)
                        elif not auth_rejected:
                            auth_rejected.update(http_pairs)
                        factory_aborted = False
                        break
                elif http_res.status == "unreachable":
                    had_transport_err = True
                    if any(p not in auth_rejected for p in factory_set):
                        factory_aborted = True
                else:
                    had_other_err = True
                    if any(p not in auth_rejected for p in factory_set):
                        factory_aborted = True

    if stop and stop.is_set():
        return ProbeResult("cancelled")

    # Post-loop clearing invariant: clear FACTORY-LOGIN ONLY when factory probing ran and
    # the exact previously recorded factory pair received an explicit auth rejection.
    if factory and existing_factory is not None and existing_factory in auth_rejected:
        _forget_factory_login(d)
        if log:
            log(f"  {last_ip}: factory login no longer works — cleared the warning")

    if auth_rejected and not factory_aborted and not had_other_err and not had_transport_err:
        return ProbeResult("rejected")
    if had_other_err:
        return ProbeResult("error")
    if had_transport_err:
        return ProbeResult("unreachable")
    if not any_port_found:
        return ProbeResult("skipped_no_backend" if not ssh_ok else "skipped_no_port")
    return ProbeResult("error")


def _matches_target(d, targets) -> bool:
    if isinstance(targets, (list, tuple)):
        if any(t is d for t in targets):
            return True
    key = getattr(d, "key", None)
    if key is not None and key in targets:
        return True
    for m in _device_macs(d):
        if m in targets:
            return True
    return False


def _should_bypass_checked(d) -> bool:
    info = getattr(d, "info", None) or {}
    if info.get("is_default") is True:
        return True
    if core.FALLBACK_IP in (getattr(d, "ips", ()) or ()):
        return True
    if _device_factory_login(d) is not None:
        return True
    return False


def _ip_changed(d, attempts_log) -> bool:
    """Whether a device checked before now answers at another address than it did then (the
    one reason, besides signs of a factory reset, to check a known MAC again)."""
    if not isinstance(attempts_log, dict):
        return False
    rec = attempts_log.get(core.norm_mac(d.mac))
    ip = getattr(d, "ip", None) or ""
    return isinstance(rec, dict) and bool(rec.get("ip")) and bool(ip) and rec["ip"] != ip


def _snapshot_inventory(inv) -> list:
    snap = getattr(inv, "snapshot_devices", None)
    if callable(snap):
        return list(snap())
    lock = getattr(inv, "lock", None)
    if lock is not None:
        with lock:
            return list(inv.devices.values())
    return list(inv.devices.values())


def probe_inventory(inv, opts, log=None, stop: threading.Event | None = None,
                    on_progress=None, checked: set | None = None, targets: set | None = None,
                    device_filter=None, via_map: dict | None = None,
                    on_saved=None, stats: dict | None = None) -> int:
    """Concurrently run the optional credential check across inventory devices.

    Returns the number of devices that accepted a login. Thread-safely updates
    ``checked`` (only on definitive 'hit' or 'rejected' outcomes), optional
    ``opts.probe_saved_logins``, ``on_saved``, ``on_progress``, and ``stats``.
    """
    factory = bool(getattr(opts, "check_default_login", False))
    extras = list(getattr(opts, "selected_logins", None) or [])
    save = bool(getattr(opts, "save_device_credentials", True))
    known_hosts = None  # the probe keeps its own known_hosts (PROBE_KNOWN_HOSTS), never the app's
    probe_saved = getattr(opts, "probe_saved_logins", None)

    base_probed = 0
    base_hits = 0
    base_saved = 0
    if stats is not None:
        stats.setdefault("probed", 0)
        stats.setdefault("hits", 0)
        stats.setdefault("saved", 0)
        base_probed = int(stats["probed"])
        base_hits = int(stats["hits"])
        base_saved = int(stats["saved"])

    if not factory and not extras:
        return 0

    if not ssh_backend_available() and log:
        log("SSH backend unavailable; will use HTTPS/HTTP verification for supported Ubiquiti devices.")

    checked = checked if checked is not None else set()
    # MAC -> {"ip": address when last checked, "attempts": logins sent to it so far}: kept with
    # the settings by the app, so a checked device isn't checked again after a restart either.
    attempts_log = getattr(opts, "cred_attempts", None)
    recheck = targets is not None
    all_devices = _snapshot_inventory(inv)

    if recheck:
        devices = [d for d in all_devices if _matches_target(d, targets)]
    else:
        devices = [
            d for d in all_devices
            if _should_bypass_checked(d)
            or not (getattr(d, "mac", None) and core.valid_mac(d.mac) and core.norm_mac(d.mac) in checked)
            or _ip_changed(d, attempts_log)
        ]

    if device_filter is not None:
        if callable(device_filter):
            devices = [d for d in devices if device_filter(d)]
        else:
            devices = [d for d in devices if _matches_target(d, device_filter)]

    total = len(devices)
    if total == 0:
        return 0

    state_lock = threading.Lock()
    callback_lock = threading.Lock()
    hits = 0
    probed_count = 0
    saved_count = 0
    done = 0

    def _via_for(d) -> tuple:
        if not via_map:
            return ()
        key = getattr(d, "key", None)
        if key in via_map:
            return tuple(via_map[key] or ())
        for nm in _device_macs(d):
            if nm in via_map:
                return tuple(via_map[nm] or ())
        return ()

    def _run_one(d) -> None:
        nonlocal hits, probed_count, saved_count, done
        if stop and stop.is_set():
            return
        res = probe_device(
            d, factory, extras, save,
            log=log, stop=stop, recheck=recheck,
            known_hosts=known_hosts, via=_via_for(d), opts=opts,
        )
        with state_lock:
            # Checked once a login was actually sent, whatever came of it, so a device that
            # dropped the connection part way is not tried again in the next round or scan
            # (Recheck credentials does that). One that was never reached stays unchecked.
            if res.status in ("hit", "rejected") or res.attempts:
                mac = getattr(d, "mac", None)
                if mac and core.valid_mac(mac):
                    nm = core.norm_mac(mac)
                    checked.add(nm)
                    if isinstance(attempts_log, dict):
                        prev = attempts_log.get(nm) if isinstance(attempts_log.get(nm), dict) else {}
                        attempts_log[nm] = {
                            "ip": getattr(d, "ip", None) or prev.get("ip", ""),
                            "attempts": int(prev.get("attempts", 0) or 0) + int(res.attempts or 0),
                        }
            if res.status in ("hit", "rejected"):
                probed_count += 1
                if stats is not None and isinstance(stats.get("probed_keys"), set):
                    key = getattr(d, "key", None)
                    if key is not None:
                        stats["probed_keys"].add(key)
            if res.status == "hit":
                hits += 1
            if res.saved_cred is not None and res.proto == "ssh":
                saved_count += 1
                s_mac, s_user, s_port = res.saved_cred
                if isinstance(probe_saved, dict):
                    probe_saved[s_mac] = {"user": s_user, "port": s_port}
            if stats is not None:
                stats["probed"] = base_probed + probed_count
                stats["hits"] = base_hits + hits
                stats["saved"] = base_saved + saved_count

        with callback_lock:
            done += 1
            done_now = done
            if res.saved_cred is not None and res.proto == "ssh" and on_saved is not None:
                s_mac, s_user, s_port = res.saved_cred
                try:
                    on_saved(s_mac, s_user, s_port)
                except Exception:
                    pass
            if on_progress is not None:
                try:
                    on_progress(d, bool(res), done_now, total)
                except Exception:
                    pass

    max_workers = min(6, max(1, total))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = []
        for d in devices:
            if stop and stop.is_set():
                break
            futures.append(pool.submit(_run_one, d))
        for idx, fut in enumerate(futures):
            if stop and stop.is_set():
                for pending in futures[idx:]:
                    pending.cancel()
            try:
                fut.result()
            except CancelledError:
                continue
            except Exception as exc:
                if log:
                    log(f"Default/saved login check worker error: {exc}")

    if log and hits:
        log(f"Default/saved login check: {hits} device(s) accepted a credential.")
    return hits
