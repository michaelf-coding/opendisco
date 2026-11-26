"""The app's data folder, and bringing data over from where earlier versions kept it.

Windows keeps an app's files in %LOCALAPPDATA%\\<publisher>\\<app>. The publisher was "Unknown"
until 1.4.1, then "Nekobyte-Coding"; from 1.8.4 it's "Michael-Froehlke". macOS names the folder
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

import filecmp
import json
import os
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
MARKER = ".moved.json"  # {"done": bool, "from": the earlier folder or None, "time": ...}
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


def _has_data(folder: Path) -> bool:
    return folder.is_dir() and any(p.name not in (*NOT_DATA, MARKER) for p in folder.iterdir())


def _files(folder: Path) -> dict[str, Path]:
    """The folder's files by their path inside it, leaving out NOT_DATA and MARKER at the top."""
    files = {}
    for path in folder.rglob("*"):
        rel = path.relative_to(folder)
        if rel.parts[0] in (*NOT_DATA, MARKER) or path.is_dir():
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
    part = marker.with_name(marker.name + ".part")
    part.write_text(json.dumps({**state, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}),
                    encoding="utf-8")
    os.replace(part, marker)


def _remove(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()


def _bring(old: Path, new: Path) -> None:
    """Copies old into new, checked file by file before anything in new changes. Raises OSError
    if the copy isn't complete and identical."""
    for leftover in new.parent.glob(f"{new.name}{STAGING}*"):  # from an attempt that was cut short
        shutil.rmtree(leftover, ignore_errors=True)
    staging = Path(tempfile.mkdtemp(prefix=f"{new.name}{STAGING}", dir=new.parent))
    try:
        shutil.copytree(old, staging, dirs_exist_ok=True,
                        ignore=lambda folder, names: [n for n in names if n in NOT_DATA]
                        if Path(folder) == old else [])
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
            target = new / item.name
            _remove(target)
            os.replace(item, target)
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def move_old_data(new: Path) -> Path:
    """Brings an earlier folder's data into new the first time (see the module's notes) and
    returns the folder to use this time: new, or the earlier folder if bringing it over didn't
    finish (it's tried again next time)."""
    new = Path(new)
    marker = new / MARKER
    old = None
    try:
        new.mkdir(parents=True, exist_ok=True)
        state = _read(marker)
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
