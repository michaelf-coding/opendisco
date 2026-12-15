"""The app's data folder, and bringing data over from where earlier versions kept it.

Windows keeps an app's files in %LOCALAPPDATA%\\<publisher>\\<app>. The publisher was "Unknown"
until 1.4.1, then "Nekobyte-Coding"; from 2.0.0 it's "Michael-Froehlke". macOS names the folder
after the app ID (earlier IDs ended .opendisco or .ubnt-discover), Linux after the app's name.

Bringing data over happens once, the first time a version with a new folder name opens (the app
or the command line, whichever comes first), and nothing is lost if it's cut short:
- the earlier folder is copied into a new folder beside the data folder, and every file of the
  copy is checked against the original, byte for byte;
- only then does each of its top-level files and folders go into the data folder, by a rename;
- a note in the data folder (MARKER) says it's done. Until then the earlier folder is the one
  that counts: if anything went wrong, that opening keeps using it (see move_old_data) and the
  next opening tries again.
The earlier folder is never changed or removed, so an earlier version still finds its data.
"""
from __future__ import annotations

import contextlib
import filecmp
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

# Windows: %LOCALAPPDATA%\<this>\OpenDisco. Toga would use the author's name ("Michael Froehlke").
WINDOWS_PUBLISHER = "Michael-Froehlke"
# Earlier names, by the parts of the data folder's path that changed: name now -> patterns.
LEGACY_FOLDERS = {"com.michaelfroehlke.opendisco": ("*.opendisco", "*.ubnt-discover"),
                  WINDOWS_PUBLISHER: ("Nekobyte-Coding", "Unknown"),
                  "OpenDisco": ("UBNT Discovery Reloaded", "UBNT Discover"),
                  "opendisco": ("ubnt-discover", "ubnt_discover")}
NOT_DATA = ("python",)  # the portable Linux version's Python environment, kept in the folder: not data
# Finder's and Explorer's own files (and macOS's "._" AppleDouble files): a folder holding only
# these isn't in use. Lower case: Windows' names (Thumbs.db, desktop.ini) vary in case.
OS_METADATA = (".ds_store", ".localized", "thumbs.db", "ehthumbs.db", "desktop.ini")
MARKER = ".moved.json"  # {"done": bool, "from": the earlier folder or None, "time": ...}
RECOVERED = "recovered"  # in MARKER: a skipped earlier folder was brought over later (_recover)
SETTINGS, NETWORKS = "settings.json", "networks.txt"  # the app's own (app.py)
# settings.json's lists of logins and hidden devices: one that's empty may have been emptied
# (savedlogins.KEY, app.py's "device_logins", "factory_logins", "hidden")
CLEARABLE = ("saved_logins", "device_logins", "factory_logins", "hidden")
DEFAULT_NETWORKS = Path(__file__).resolve().parent / "resources" / NETWORKS  # (core.DEFAULT_NETWORKS_FILE)
STAGING = ".copying-"  # <data folder's name><this>...: a copy being made beside the data folder
in_use = None  # the earlier folder, when move_old_data couldn't bring it over this time


def default_dir() -> Path:
    """The app's data folder, where Toga 0.5 puts it, for the command line to share the app's."""
    home = Path.home()
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "com.michaelfroehlke.opendisco" / "Data"
    if sys.platform.startswith("win"):
        local = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
        return local / WINDOWS_PUBLISHER / "OpenDisco" / "Data"
    return Path(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share") / "opendisco"


def earlier_folders(new: Path) -> list[Path]:
    """Every earlier spelling of the data folder's path that exists, current names first, so the
    newest data wins."""
    found = [Path(new.anchor)]
    for part in new.parts[1:]:
        found = [match for folder in found for pattern in (part, *LEGACY_FOLDERS.get(part, ()))
                 for match in ([folder / part] if pattern == part else sorted(folder.glob(pattern)))]
    return [p for p in found if p != new and p.is_dir()]


def _is_os_metadata(name: str) -> bool:
    """A file the system leaves in any folder it shows (Finder, Explorer): not the app's data."""
    return name.lower() in OS_METADATA or name.startswith("._")


def _has_data(folder: Path) -> bool:
    return folder.is_dir() and any(p.name not in (*NOT_DATA, MARKER) and not _is_os_metadata(p.name)
                                   for p in folder.iterdir())


def _files(folder: Path) -> dict[str, Path]:
    """The folder's files by their path inside it, leaving out NOT_DATA, MARKER and symlinks."""
    files = {}
    for path in folder.rglob("*"):
        rel = path.relative_to(folder)
        if rel.parts[0] in (*NOT_DATA, MARKER) or path.is_dir() or path.is_symlink():
            continue
        files[rel.as_posix()] = path
    return files


def _read(marker: Path) -> dict:
    try:
        state = json.loads(marker.read_text(encoding="utf-8"))
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(marker: Path, state: dict) -> None:
    """Written whole or not at all: a half-written note would read as no note."""
    payload = json.dumps({**state, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    fd, tmp_name = tempfile.mkstemp(prefix=".moved-", suffix=".part", dir=marker.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp_name, marker)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()


def _pid_alive(pid: int) -> bool:
    """Self-contained liveness check so datafolder stays a leaf module."""
    if pid <= 0:
        return False
    if sys.platform.startswith("win"):
        import ctypes
        kernel = ctypes.windll.kernel32
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        code = ctypes.c_ulong()
        ok = kernel.GetExitCodeProcess(handle, ctypes.byref(code))
        kernel.CloseHandle(handle)
        return bool(ok) and code.value == 259
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


@contextlib.contextmanager
def _move_lock(new: Path):
    """Cross-process lock beside `new` (outside `new` so `new` holds only data and MARKER)."""
    lock_path = new.parent / f".{new.name}.moving.lock"
    f = open(lock_path, "a+b")
    try:
        if sys.platform.startswith("win"):
            import msvcrt
            f.seek(0)
            if f.tell() == 0 and os.fstat(f.fileno()).st_size == 0:
                f.write(b"\0")
                f.flush()
                f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                try:
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                try:
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
    finally:
        f.close()


def _bring(old: Path, new: Path) -> None:
    """Copies old into new, checked file by file before anything in new changes. Raises OSError
    if the copy isn't complete and identical."""
    pid_pat = re.compile(rf"^{re.escape(new.name + STAGING)}(\d+)-")
    my_pid = os.getpid()
    for leftover in new.parent.glob(f"{new.name}{STAGING}*"):  # from an attempt that was cut short
        m = pid_pat.match(leftover.name)
        if m:
            other_pid = int(m.group(1))
            if other_pid != my_pid and _pid_alive(other_pid):
                continue  # another live process owns this staging folder
        shutil.rmtree(leftover, ignore_errors=True)
    staging = Path(tempfile.mkdtemp(prefix=f"{new.name}{STAGING}{my_pid}-", dir=new.parent))
    try:
        def _ignore(folder, names):
            cur = Path(folder)
            skip = [n for n in names if (cur / n).is_symlink()]
            if cur == old:
                skip.extend(n for n in names if n in (*NOT_DATA, MARKER))
            return skip

        shutil.copytree(old, staging, dirs_exist_ok=True, ignore=_ignore)
        wanted, copied = _files(old), _files(staging)
        missing = sorted(set(wanted) - set(copied))
        if missing:
            raise OSError(f"not copied: {', '.join(missing[:5])}")
        for rel, source in wanted.items():
            if not filecmp.cmp(source, copied[rel], shallow=False):
                raise OSError(f"copied wrong: {rel}")
        # Until MARKER says done, nothing else writes to new (the app and the command line use the
        # earlier folder), so what's there came from an earlier try at this: the copy replaces it.
        for item in staging.iterdir():
            if item.name == MARKER:
                continue
            target = new / item.name
            _remove(target)
            os.replace(item, target)
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _recover(new: Path, marker: Path) -> None:
    """2.0.0 to 2.1.0 took a new folder holding only Finder's or Explorer's files (.DS_Store) as
    in use, marked it done with nothing brought, and the app then started afresh in it. Brings
    the earlier folder's data over now, adding to what's here and never replacing it:
    - each file the new folder doesn't have, copied and checked byte for byte;
    - settings.json: each setting it doesn't have (the ones saved since stay as they are);
    - networks.txt, if the one here is still the bundled default.
    Then the note says so, and this isn't done again. Nothing found: the note stands (a first
    install). If it can't finish, the note stands too and the next opening tries again; the app
    uses the new folder either way, as it has since."""
    try:
        old = next((p for p in earlier_folders(new) if _has_data(p)), None)
        if old is None:
            return
        for rel, source in _files(old).items():
            if _is_os_metadata(Path(rel).name):
                continue
            target = new / rel
            if rel == SETTINGS:
                _merge_settings(source, target)
            elif target.exists() or target.is_symlink():
                if rel == NETWORKS and _same(target, DEFAULT_NETWORKS) and not _same(source, target):
                    _copy_checked(source, target)
            else:
                _copy_checked(source, target)
        _write(marker, {"done": True, "from": str(old), RECOVERED: True})
    except OSError:
        pass


def _same(a: Path, b: Path) -> bool:
    try:
        return filecmp.cmp(a, b, shallow=False)
    except OSError:
        return False


def _copy_checked(source: Path, target: Path) -> None:
    """source to target by way of a temporary file beside it, checked before it's renamed in."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".part", dir=target.parent)
    os.close(fd)
    try:
        shutil.copyfile(source, tmp_name)
        if not filecmp.cmp(source, tmp_name, shallow=False):
            raise OSError(f"copied wrong: {source}")
        os.replace(tmp_name, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def _merge_settings(source: Path, target: Path) -> None:
    """The earlier settings.json's settings that target doesn't have, added to it. One that's
    there but empty ({}, [], "") counts as not there, except for CLEARABLE: lists someone may
    have emptied on purpose, which must not come back."""
    try:
        earlier = json.loads(source.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, ValueError):
        return  # (damaged: nothing to bring)
    if not target.exists():
        _copy_checked(source, target)
        return
    try:
        here = json.loads(target.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, ValueError):
        return  # the app keeps a damaged one aside itself: left to it
    if not isinstance(earlier, dict) or not isinstance(here, dict):
        return
    added = {key: value for key, value in earlier.items()
             if (key not in here or (here[key] in ({}, [], "", None) and key not in CLEARABLE))
             and value not in ({}, [], "", None)}
    if not added:
        return
    payload = json.dumps({**here, **added}, indent=1)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".part", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        os.replace(tmp_name, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def move_old_data(new: Path) -> Path:
    """Brings an earlier folder's data into new the first time (see the module's notes) and
    returns the folder to use this time: new, or the earlier folder if bringing it over didn't
    finish (it's tried again next time)."""
    new = Path(new)
    marker = new / MARKER
    old = None
    try:
        new.mkdir(parents=True, exist_ok=True)
        with _move_lock(new):
            state = _read(marker)
            if state.get("done") and state.get("from") is None and not state.get(RECOVERED):
                _recover(new, marker)
                return new
            if state.get("done"):
                return new
            old = Path(state["from"]) if state.get("from") else None
            if old is None:
                if _has_data(new):  # in use already, as it's named now: nothing to bring
                    _write(marker, {"done": True, "from": None})
                    return new
                old = next((p for p in earlier_folders(new) if _has_data(p)), None)
                if old is None:  # a first install
                    _write(marker, {"done": True, "from": None})
                    return new
                _write(marker, {"done": False, "from": str(old)})
            if not old.is_dir():  # the earlier folder went away since: nothing left to bring
                _write(marker, {"done": True, "from": str(old)})
                return new
            _bring(old, new)
            _write(marker, {"done": True, "from": str(old)})
            return new
    except OSError:
        global in_use
        if old is None:  # (new couldn't even be made or read)
            try:
                old = next((p for p in earlier_folders(new) if _has_data(p)), None)
            except OSError:
                pass
        if old is not None and old.is_dir():
            in_use = old
            return old
        return new
