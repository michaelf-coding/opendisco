"""Optional post-scan credential probing for authorized Ubiquiti devices.

This is internal diagnostic tooling for networks the operator administers.
It attempts at most 3 known factory or saved logins per device, stops on
first success, and only runs when the user explicitly enables the feature.

Hard limits:
- Maximum 3 login attempts per device.
- Factory pairs are tried only when the device has no saved login for its MAC.
- Stops immediately on first success.
- Only devices already identified as Ubiquiti are considered.
"""

from __future__ import annotations

import time
import threading

from opendisco import core, credstore, devicetools

# Prefer the real sshrun; fall back to phonessh on mobile / AppImage if needed.
try:
    from opendisco import sshrun
    if not getattr(sshrun, "available", lambda: True)():
        from opendisco import phonessh as sshrun
except Exception:
    from opendisco import phonessh as sshrun

FACTORY_PAIRS = list(devicetools.FACTORY_LOGINS)[:3]  # ubnt/ubnt, ui/ui, root/ubnt


def has_saved_login(mac: str) -> bool:
    """True if the credential store already has a login for this MAC."""
    if not mac or not credstore.available():
        return False
    try:
        return bool(credstore.load(core.norm_mac(mac)))
    except Exception:
        return False


def _ssh_port(d) -> int | None:
    """Return the SSH port the device answered on, if any."""
    for port, kind in (d.services or {}).items():
        if kind == "ssh":
            return port
    # Fall back to the common reported port if services haven't been probed yet
    reported = d.said_port("ssh") if hasattr(d, "said_port") else None
    if reported:
        return reported
    return 22 if d.ip else None


def probe_device(d, factory: bool, extra_logins: list, save: bool,
                 log=None, stop: threading.Event | None = None) -> bool:
    """Attempt up to 3 credentials on one device.

    Returns True if a login succeeded.
    On success the existing note_login path is used so diagnose() will flag
    FACTORY-LOGIN, and (if save=True) the credentials are stored against the MAC.
    """
    if stop and stop.is_set():
        return False
    if not d.mac or not d.ip:
        return False
    # Only Ubiquiti devices
    if not (core.is_ubnt_mac(d.mac) or "ubnt" in (getattr(d, "via", set()) or set())):
        return False

    mac = core.norm_mac(d.mac)
    if has_saved_login(mac):
        if log:
            log(f"  {d.ip}: already has a saved login for {mac}, skipping factory check")
        return False

    candidates: list[tuple[str, str]] = []
    if factory:
        candidates.extend(FACTORY_PAIRS)
    for pair in (extra_logins or []):
        if len(candidates) >= 3:
            break
        if pair not in candidates:
            candidates.append(pair)
    candidates = candidates[:3]
    if not candidates:
        return False

    port = _ssh_port(d)
    if not port:
        return False

    for i, (user, password) in enumerate(candidates):
        if stop and stop.is_set():
            return False
        if log:
            log(f"  {d.ip}:{port}: trying {user} (attempt {i + 1}/3)")
        try:
            from pathlib import Path
            known = Path.home() / ".opendisco" / "known_hosts"
            known.parent.mkdir(parents=True, exist_ok=True)
            login = sshrun.Login(
                d.ip, port, user, password,
                core.norm_mac(d.mac) or d.ip,
                known,
            )
            # Short command; SSHError is raised on auth or connection failure
            result = sshrun.run(login, "true", timeout=8, stop=stop)
            if result and result.code == 0:
                devicetools.note_login(d, login)
                if save and credstore.available():
                    try:
                        credstore.save(mac, user, password)
                    except Exception:
                        pass
                if log:
                    log(f"  {d.ip}: login succeeded with {user}")
                return True
        except Exception as exc:
            if log:
                log(f"  {d.ip}: attempt with {user} failed ({type(exc).__name__})")
        time.sleep(0.35)
    return False


def probe_inventory(inv, opts, log=None, stop: threading.Event | None = None) -> int:
    """Run the optional probe phase. Returns the number of devices that accepted a login."""
    factory = getattr(opts, "check_default_login", False)
    extras = getattr(opts, "selected_logins", None) or []
    save = getattr(opts, "save_device_credentials", True)
    if not factory and not extras:
        return 0

    hits = 0
    for d in list(inv.devices.values()):
        if stop and stop.is_set():
            break
        if probe_device(d, factory, extras, save, log, stop):
            hits += 1
    if log and hits:
        log(f"Default/saved login check: {hits} device(s) accepted a credential.")
    return hits
