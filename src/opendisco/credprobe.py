"""The default-login check: flags Ubiquiti gear that still takes its factory login, so
technicians can secure it, on networks the operator administers.

Hard limits (constants here and in sshcommon.LIMITS, not settings):
- Runs only when the operator turns it on (never in passive --listen or --demo mode).
- Only devices identified as Ubiquiti, and only at private (RFC 1918), shared (RFC 6598) and
  link-local addresses (PROBE_NETS): never a public address.
- One factory login per device: ubnt/ubnt (MAX_ATTEMPTS, MAX_FACTORY_PER_DEVICE), over SSH
  only, sent at most once per device MAC over a whole scan (every address and round). A device
  is checked once, and again only when its address changes or it looks reset.
- A saved login is sent only to a device the user picked (its own Recheck credentials), at
  most MAX_EXTRA_LOGINS of them, never to every device a scan finds.
- Rejected logins count against the check's own budget in sshcommon.LIMITS (per device, kept
  across restarts), apart from the user's.
- Factory logins are never saved to the OS credential store; other logins only through the
  credential store (credstore), never in known_hosts.
"""

from __future__ import annotations

from concurrent.futures import CancelledError, ThreadPoolExecutor
from dataclasses import dataclass, field, replace
import ipaddress
from pathlib import Path
import re
import threading
import time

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

MAX_ATTEMPTS = 1  # factory logins tried on a device in one check
MAX_EXTRA_LOGINS = 2
# Hard cap on logins the user didn't enter (factory pairs) sent to one device, by its MAC, over a
# whole scan: every address, every alias/VLAN round and the final phase. The ledger lives on the scan's opts (opts.cred_ledger), so each scan or Recheck starts
# a fresh one; the checked set keeps a device from being tried again in later scans.
MAX_FACTORY_PER_DEVICE = 1
_LEDGER_LOCK = threading.Lock()
INTER_ATTEMPT_DELAY = 0.35
SSH_CMD_TIMEOUT = 8.0
SSH_CONNECT_TIMEOUT = 5.0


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
    """The factory login the check sends to d: one, Ubiquiti's ubnt/ubnt, whatever its family.
    (FACTORY_PAIRS stays the set a login that worked is recognised as factory by.)"""
    return [("ubnt", "ubnt")]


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
    - Supports multi-IP fallback and MAC-less Ubiquiti devices (SSH only).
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
                            if any(p not in auth_rejected for p in factory_set):
                                ip_factory_aborted = True
                            if log:
                                log(f"  {ip}: attempt with {user} failed ({kind})")
                            break
                    else:
                        ip_other_err = True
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
                    if any(p not in auth_rejected for p in factory_set):
                        ip_factory_aborted = True
                    if log:
                        log(f"  {ip}: attempt with {user} failed (ssh exit 255)")
                    break

                if i + 1 < len(candidates):
                    if _wait_between(stop):
                        return ProbeResult("cancelled")

            if not ip_transport_err and not ip_other_err:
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
    # A saved login goes only to a device the user picked by hand (its own Recheck credentials),
    # never to every device a scan or Recheck all finds.
    if not (getattr(opts, "hand_picked", False) and targets is not None and len(targets) == 1):
        extras = []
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

    if not ssh_backend_available():
        if log:
            log("Default-login check: no SSH client available, so nothing was checked.")
        return 0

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
