"""What the device tools' windows have in common (devicegui.py builds them): the header's two
lines for a device, and the named steps a long job is shown as, with a mark for each.

Every tool window is one frame: a header (the device's status dot and name, and under it its
model and address), the tool's own content, and a footer with the status line on the left and
the buttons on the right. A job that runs for a while (a firmware update, a reboot, a config
upload, a login change) says what it's doing as it goes; where what it says tells one phase from
the next, the window also lists the phases by name, each marked done, in progress or still to
do. The names are only a view of what the tool reports: a report the list doesn't know leaves
the marks where they are, and the tool's own words always show in the status line and the log.

Nothing here needs a window, so the tests cover it without one:

    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import functools
import re

from opendisco import devicepage, i18n
from opendisco.i18n import N_, _

# -- the header ----------------------------------------------------------------------------


def header(d) -> tuple:
    """(name, line under it) for a tool window about a device: what the device page calls it, and
    its model and address ("Rocket Prism 5AC · 10.60.12.11"), without what isn't known (and
    without the model where it stands in for the name; the MAC where it has no address)."""
    name = devicepage.title(d)
    model = d.model if d.model != name else ""
    address = d.ip or d.mac or ""
    return name, " · ".join(part for part in (model, address if address != name else "") if part)


# -- a column of field labels ------------------------------------------------------------------
def label_width(texts, least: int = 80) -> int:
    """The width for the labels before a window's fields (Username, Password, Port), all the same
    so the fields line up: `least`, or what the longest of them needs to show whole, in whichever
    language it's in (about 7.5 px a letter, twice that for a Japanese one)."""
    return max(least, round(7.5 * max((i18n.width(text) for text in texts), default=0)) + 6)


# -- named steps -----------------------------------------------------------------------------
DONE, DOING, TODO, FAILED = "done", "doing", "todo", "failed"
MARKS = {DONE: "✓", DOING: "▸", TODO: "○", FAILED: "✗"}

# A job's steps, in order: (key, its name in the list, the reports that belong to it). The reports
# are the tools' own texts, as devicetools.py and devicegui.py word them (the tests check each is
# still there): a report is matched in the app's language, whatever fills its {values}, with or
# without the seconds some of them count at their end.
FIRMWARE = (
    ("download", N_("Download"), (N_("Downloading firmware {version} from Ubiquiti…"),
                                  N_("Downloaded and checked (SHA-256 {checksum}…)."))),
    ("copy", N_("Copy to the device"), (N_("Making room on the device…"), N_("Copying the firmware to {path}…"))),
    ("check", N_("Check the copy"), (N_("Checking the copy on the device…"),)),
    ("install", N_("Install"), (
        N_("Starting the installation. The device restarts on its own: don't unplug it."),
        N_("Starting the installation: EdgeOS writes the new image to its flash, which takes a few minutes. "
           "Don't unplug it."),
        N_("Installing: EdgeOS is writing the new image… {seconds:.0f}s"),
        N_("Installing: waiting for the device to restart…"),
        # (airOS restarts by itself to write the firmware: while the tool says Installing, Install isn't done)
        N_("Installing: the device is offline while it writes the firmware…"))),
    ("restart", N_("Restart"), (
        N_("EdgeOS added {image} as the image it boots; {backup} stays as the backup. Restarting it to run the new "
           "one…"),
        N_("EdgeOS added {image} as the image it boots. Restarting it to run the new one…"),
        N_("Restarting it…"), N_("Restarting… {seconds:.0f}s"),
        N_("Restarting: waiting for it to come back… {seconds:.0f}s"))),
)
REBOOT = (
    ("restart", N_("Restart"), (N_("Restarting it…"), N_("Restarting… {seconds:.0f}s"))),
    ("back", N_("Wait for it to come back"), (N_("Restarting: waiting for it to come back… {seconds:.0f}s"),)),
)
UPLOAD = (
    ("backup", N_("Keep its config as a backup"), (N_("Kept its current config as a backup ({date})."),)),
    ("copy", N_("Copy to the device"), (N_("Copying the config to the device…"),)),
    ("write", N_("Save or apply"), (
        N_("Applying it: the device restarts the services the change affects…"), N_("Saving it to flash…"),
        N_("Loading and committing it: EdgeOS restarts what the change affects…"),
        N_("Checking that EdgeOS reads it, then saving it as the boot config…"),
        N_("Connection lost while starting it ({error}). Reconnecting to find out what the device did…"),
        N_("Reconnecting to find out what the device did… {seconds:.0f}s"))),
)
NEW_LOGIN = (
    ("copy", N_("Copy to the device"), (N_("Copying the config to the device…"),
                                        N_("Copying the change to the device…"))),
    ("write", N_("Apply and save"), (N_("Applying it: the device restarts the services the change affects…"),
                                     N_("Committing and saving it…"))),
    ("login", N_("Log in with the new login"), (N_("Logging in with the new login…"),)),
)
# EdgeOS, to a new name: the old login is deleted afterwards, logged in as the new one (change_edgeos_login)
NEW_LOGIN_RENAMED = NEW_LOGIN + (
    ("delete", N_("Delete the old login"), (N_("Deleting the old login {old}, logged in as {new}…"),)),
)


def _matches(template: str, text: str) -> bool:
    """Whether a report is this text of the tools', in the app's language: the same words around
    whatever fills its {values}, with or without seconds counted at its end ("… 12s")."""
    return _pattern(_(template)).fullmatch(text.strip()) is not None


@functools.lru_cache(maxsize=256)
def _pattern(translated: str) -> re.Pattern:
    """A report's words as a pattern, made once for each text (reports come often during a job)."""
    parts = re.split(r"\{[^{}]*\}", translated)
    return re.compile(".*?".join(re.escape(part) for part in parts) + r"(?:\s*\d+\s*s)?", re.S)


def step_of(steps, text) -> str | None:
    """The key of the step a report belongs to, or None when the list doesn't know it."""
    if not text:
        return None
    for key, _name, reports in steps:
        if any(_matches(template, text) for template in reports):
            return key
    return None


def advance(steps, current, text) -> str | None:
    """The step a job is at after a report: the report's own step when that's further on than
    `current` (or the first one known), else `current`: the marks never go back, and a report the
    list doesn't know moves nothing."""
    found = step_of(steps, text)
    keys = [key for key, _name, _reports in steps]
    if found is None or (current in keys and keys.index(found) <= keys.index(current)):
        return current
    return found


def step_states(steps, current, finished: bool = False, failed: bool = False) -> list:
    """[(state, name)] for the list, names in the app's language: the steps before `current` done,
    `current` in progress, the rest still to do. Once the job is over (finished), every step is
    done; or, when it failed, the one it was at failed and the ones after it never ran. Nothing
    reported yet: all still to do (a job that failed before its first step marks none)."""
    keys = [key for key, _name, _reports in steps]
    at = keys.index(current) if current in keys else -1
    out = []
    for n, (_key, name, _reports) in enumerate(steps):
        if finished and not failed:
            state = DONE
        elif n < at:
            state = DONE
        elif n == at:
            state = FAILED if failed else DOING
        else:
            state = TODO
        out.append((state, _(name)))
    return out


def step_lines(steps, current, finished: bool = False, failed: bool = False) -> str:
    """The list as text, a line a step: its mark, then its name."""
    return "\n".join(f"{MARKS[state]} {name}" for state, name in step_states(steps, current, finished, failed))


def status_text(text: str, percent=None) -> str:
    """The footer's status line for a job: what it says it's doing, with how far along it is when
    the tool gives a percentage ("Copying the firmware to /tmp/fwupdate.bin… 46%")."""
    text = (text or "").strip()
    if percent is None or not text or not 0 <= percent < 100:
        return text
    return f"{text} {int(percent)}%"  # (not rounded: 99.7 isn't done)
