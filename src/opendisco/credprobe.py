"""Optional post-scan credential probing for authorized Ubiquiti devices.

This is internal diagnostic tooling for networks the operator administers.
It only runs when the user explicitly enables the feature, stops on the first
success, and keeps to a hard cap of three login attempts per device.

Hard limits:
- At most 3 login attempts per device: the one factory default (ubnt/ubnt)
  plus up to two of the user's own saved logins.
- Each device is checked once; a device already checked this run (or on an
  earlier scan, when the caller passes its ``checked`` set) is skipped, unless
  the caller forces a recheck with ``targets``.
- Stops immediately on the first success.
- Only devices identified as Ubiquiti (OUI or discovery) are considered.
- Passwords are only ever saved through the OS credential store (credstore),
  which is encrypted; they are never written to the probe's known_hosts file,
  which holds host keys alone.
"""

from __future__ import annotations

import time
import threading
from pathlib import Path

from opendisco import core, credstore, devicetools

# Prefer the real sshrun; fall back to phonessh on mobile / AppImage if needed.
try:
    from opendisco import sshrun
    if not getattr(sshrun, "available", lambda: True)():
        from opendisco import phonessh as sshrun
except Exception:
    from opendisco import phonessh as sshrun

# The single factory default to try: ubnt/ubnt. devicetools.FACTORY_LOGINS holds
# the full set the device tools recognise; the automatic probe only tries this
# one so a scan makes at most one factory attempt per device.
FACTORY_PAIRS = [("ubnt", "ubnt")]
assert all(pair in devicetools.FACTORY_LOGINS for pair in FACTORY_PAIRS)

MAX_ATTEMPTS = 3  # one factory default + up to two of the user's own saved logins

# Host keys the probe learns are filed here, separate from the app's own
# known_hosts (the user asked to keep them apart). It holds host keys only —
# never passwords.
PROBE_KNOWN_HOSTS = Path.home() / ".opendisco" / "known_hosts"


def has_saved_login(mac: str) -> bool:
    """True if the credential store already has a login for this MAC."""
    if not mac or not credstore.available():
        return False
    try:
        return bool(credstore.load(core.norm_mac(mac)))
    except Exception:
        return False


def _ssh_port(d) -> int | None:
    """The SSH port this device is actually known to answer on, or None.

    SSH is only probed when it was found open — either in the scanned services
    or reported by the device. It is never assumed on port 22: if SSH wasn't
    found open we don't touch it, and nothing here reports it as open.
    """
    for port, kind in (d.services or {}).items():
        if kind == "ssh":
            return port
    reported = d.said_port("ssh") if hasattr(d, "said_port") else None
    return reported or None


def _is_ubnt(d) -> bool:
    return bool(core.is_ubnt_mac(d.mac) or "ubnt" in (getattr(d, "via", set()) or set()))


def _candidates(factory: bool, extra_logins: list) -> list:
    """The ordered login attempts: the factory default first (when enabled),
    then the user's own saved logins, capped at MAX_ATTEMPTS total."""
    candidates: list[tuple[str, str]] = []
    if factory:
        candidates.extend(FACTORY_PAIRS)
    for pair in (extra_logins or []):
        if len(candidates) >= MAX_ATTEMPTS:
            break
        if pair not in candidates and pair[0] and pair[1]:
            candidates.append(pair)
    return candidates[:MAX_ATTEMPTS]


def probe_device(d, factory: bool, extra_logins: list, save: bool,
                 log=None, stop: threading.Event | None = None, recheck: bool = False) -> bool:
    """Attempt the factory default and/or saved logins on one device.

    Hard limits (authorized internal diagnostic):
    - At most MAX_ATTEMPTS attempts total (ubnt/ubnt + up to two saved logins).
    - Only Ubiquiti devices with an IP and SSH found open.
    - Stops immediately on the first success.

    A device that already has a saved login for its MAC is skipped, except on a
    recheck (``recheck=True``), when it is tried again so a changed password is
    noticed. When the factory default is tried and no longer works, a stale
    FACTORY-LOGIN flag for the device is cleared (the warning goes away once the
    login has been changed from the default).

    On success, note_login is called (so diagnose flags FACTORY-LOGIN) and, when
    save is True, the credentials are stored against the MAC in the encrypted
    credential store.
    """
    if stop and stop.is_set():
        return False
    if not d.mac or not d.ip or not _is_ubnt(d):
        return False

    mac = core.norm_mac(d.mac)
    if not recheck and has_saved_login(mac):
        if log:
            log(f"  {d.ip}: already has a saved login for {mac}, skipping")
        return False

    candidates = _candidates(factory, extra_logins)
    if not candidates:
        return False

    port = _ssh_port(d)
    if not port:  # SSH not found open: leave the device alone
        return False

    had_factory_flag = bool(d.mac and core.FACTORY_LOGINS_FOUND.get(mac))
    for i, (user, password) in enumerate(candidates):
        if stop and stop.is_set():
            return False
        if log:
            log(f"  {d.ip}:{port}: trying {user} (attempt {i + 1}/{len(candidates)})")
        try:
            PROBE_KNOWN_HOSTS.parent.mkdir(parents=True, exist_ok=True)
            login = sshrun.Login(d.ip, port, user, password, mac or d.ip, PROBE_KNOWN_HOSTS)
            # sshrun.run returns a Result; code 0 means the login worked.
            result = sshrun.run(login, "true", timeout=8, stop=stop)
            if result and result.code == 0:
                devicetools.note_login(d, login)
                if save and credstore.available():
                    try:
                        credstore.save(mac, user, password)
                        if log:
                            log(f"  {d.ip}: saved credentials for {mac}")
                    except Exception as e:
                        if log:
                            log(f"  {d.ip}: could not save credentials ({e})")
                elif log and not save:
                    log(f"  {d.ip}: login succeeded but credential saving is disabled")
                if log:
                    log(f"  {d.ip}: login succeeded with {user}")
                return True
        except Exception as exc:
            if log:
                log(f"  {d.ip}: attempt with {user} failed ({type(exc).__name__})")
        time.sleep(0.35)

    # The factory default was tried and didn't work: a device that used to carry
    # the FACTORY-LOGIN warning has had its login changed, so clear the warning.
    if factory and had_factory_flag:
        devicetools.forget_factory_login(d)
        if log:
            log(f"  {d.ip}: factory login no longer works — cleared the warning")
    return False


def probe_inventory(inv, opts, log=None, stop: threading.Event | None = None,
                    on_progress=None, checked: set | None = None, targets: set | None = None) -> int:
    """Run the optional probe phase. Returns the number of devices that accepted a login.

    ``checked`` is a set of normalised MACs already checked; devices in it are
    skipped and each newly checked device's MAC is added to it, so a scan checks
    every device at most once and the caller can persist the set across scans.

    ``targets`` is a set of normalised MACs to recheck. When given, only those
    devices are probed, the ``checked`` skip is bypassed, and a device with a
    saved login is tried again so a changed password is noticed.

    on_progress(device, success, done, total) is called after each device so the
    GUI can refresh live.
    """
    factory = getattr(opts, "check_default_login", False)
    extras = getattr(opts, "selected_logins", None) or []
    save = getattr(opts, "save_device_credentials", True)
    if not factory and not extras:
        return 0

    checked = checked if checked is not None else set()
    hits = 0
    if targets is not None:
        devices = [d for d in inv.devices.values()
                   if d.mac and core.norm_mac(d.mac) in targets]
    else:
        devices = [d for d in inv.devices.values()
                   if not (d.mac and core.norm_mac(d.mac) in checked)]

    for i, d in enumerate(devices):
        if stop and stop.is_set():
            break
        success = probe_device(d, factory, extras, save, log, stop, recheck=targets is not None)
        if d.mac:
            checked.add(core.norm_mac(d.mac))
        if success:
            hits += 1
        if on_progress:
            try:
                on_progress(d, success, i + 1, len(devices))
            except Exception:
                pass
    if log and hits:
        log(f"Default/saved login check: {hits} device(s) accepted a credential.")
    return hits
