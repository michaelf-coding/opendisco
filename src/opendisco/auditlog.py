"""The activity log: a local record, kept in the app's data folder beside known_hosts, of the logins
the app tries and the changes it makes to devices, so an operator can see afterwards who was logged
in to what and what was changed. One JSON object per line (activity.log); never a password.

    record(login, event, **fields)   a line: when, what, the device's address and port, the user
    audited(action)                  a device change (write a config, change a login, install
                                     firmware, restart) logged as it starts and as it ends
    log_path(folder)                 where the log is

Logins that worked are logged once per device and user every LOGIN_QUIET seconds (a tool runs
many commands, each its own login); rejected and refused ones every time. The log is cut to its
newest half once it passes MAX_BYTES. Standard library only.
"""
from __future__ import annotations

import functools
import json
import os
import threading
import time
from pathlib import Path

FILE = "activity.log"
MAX_BYTES = 2_000_000
LOGIN_QUIET = 10 * 60
_LOCK = threading.Lock()
_LAST_OK: dict = {}  # (log, alias, ip, port, user) -> when a working login was last logged


def log_path(folder) -> Path:
    return Path(folder) / FILE


def _path_for(login) -> Path | None:
    known_hosts = getattr(login, "known_hosts", None)
    if not known_hosts:
        return None
    try:
        return log_path(Path(known_hosts).parent)
    except TypeError:
        return None


def _trim(path: Path) -> None:
    """Keep the newest half of a log past MAX_BYTES (whole lines)."""
    try:
        if path.stat().st_size <= MAX_BYTES:
            return
        data = path.read_bytes()
    except OSError:
        return
    keep = data[len(data) - MAX_BYTES // 2:]
    keep = keep[keep.find(b"\n") + 1:]
    tmp = path.with_name(f".{path.name}.part")
    try:
        tmp.write_bytes(keep)
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


def write(path: Path | None, entry: dict) -> None:
    """Append one line to the log at path (nothing when path is None or can't be written)."""
    if path is None:
        return
    line = json.dumps(entry, ensure_ascii=False, sort_keys=False) + "\n"
    with _LOCK:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as f:
                f.write(line)
        except OSError:
            return
        _trim(path)


def record(login, event: str, **fields) -> None:
    """Log event for login's device: its address, port and user, never its password. Fields whose
    value is None are left out."""
    path = _path_for(login)
    if path is None:
        return
    now = time.time()
    if event == "login worked":
        key = (str(path), getattr(login, "alias", ""), login.ip, getattr(login, "port", 22), login.user)
        with _LOCK:
            if now - _LAST_OK.get(key, 0) < LOGIN_QUIET:
                return
            _LAST_OK[key] = now
    entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now)), "event": event,
             "device": login.ip, "port": getattr(login, "port", 22), "user": login.user}
    entry.update({k: v for k, v in fields.items() if v is not None})
    write(path, entry)


def _login_of(args, kwargs):
    if "login" in kwargs:
        return kwargs["login"]
    for a in args:
        if hasattr(a, "known_hosts") and hasattr(a, "ip") and hasattr(a, "user"):
            return a
    return None


def audited(action: str):
    """Log a device change as it starts and how it ended: "done", or the error's kind and text.
    Wraps a function that takes a login (an sshcommon.Login) among its arguments."""
    def wrap(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            login = _login_of(args, kwargs)
            what = "change login" if kwargs.get("new_login") is not None else action
            if login is not None:
                record(login, "change started", action=what)
            try:
                result = fn(*args, **kwargs)
            except BaseException as e:
                if login is not None:
                    record(login, "change ended", action=what, outcome="failed",
                           error=type(e).__name__ if isinstance(e, (KeyboardInterrupt, SystemExit)) else
                           (getattr(e, "kind", "") or type(e).__name__), detail=str(e)[:300] or None)
                raise
            if login is not None:
                record(login, "change ended", action=what, outcome="done")
            return result
        return wrapper
    return wrap
