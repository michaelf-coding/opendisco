"""The desktops' Settings window in sections (app.py builds it): which sections there are, and
which of them each setting is in. Every thing Settings offers is listed here once, under the name
settings.json keeps it by where it has one, with what the platform must be able to do for it to
be offered at all. The window is made from this list, so a setting is in exactly one section.
Nothing here needs a window, so the tests cover it without one.

    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

from opendisco.i18n import N_

GENERAL, SCANNING, NETWORKS, LOGINS, UPDATES = "general", "scanning", "networks", "logins", "updates"
# (section, its name in the list on the left), in the list's order
SECTIONS = ((GENERAL, N_("General")), (SCANNING, N_("Scanning")), (NETWORKS, N_("Networks")),
            (LOGINS, N_("Saved logins")), (UPDATES, N_("Updates")))

# (what's offered, its section, the capability it needs or None), in the order a section shows them.
# A name is settings.json's key for it, but for the last four: the networks file's editor, the
# saved logins' list (which keeps "saved_logins" and "default_login"), and two lines of text.
ITEMS = (
    ("language", GENERAL, None),
    ("appearance", GENERAL, None),
    ("check_app_updates", GENERAL, "updates"),  # the checks made when opening
    ("check_cve_updates", GENERAL, None),
    ("nvd_notice", GENERAL, None),
    ("check_firmware", SCANNING, None),  # what a scan does
    ("keep_addresses", SCANNING, "aliases"),
    ("sweep_subnets", SCANNING, None),
    ("subnets_per_vlan", SCANNING, "aliases"),
    ("networks", NETWORKS, "aliases"),
    ("saved_logins", LOGINS, None),
    ("save_device_credentials", LOGINS, None),
    ("update_status", UPDATES, "updates"),
)


def section_of(name: str) -> str:
    """The section a setting is in. One this list doesn't know (a switch a later version adds
    before it's given a place) goes in General, so it's never left out of the window."""
    return next((section for item, section, _needs in ITEMS if item == name), GENERAL)


def offers(name: str, caps) -> bool:
    """Whether Settings offers this on a platform with these capabilities (core.capabilities, with
    the app's own "updates"): not a switch for what the platform doesn't do."""
    needs = next((needs for item, _section, needs in ITEMS if item == name), None)
    return needs is None or bool(caps.get(needs))


def offered(caps, more=()) -> list:
    """[(section, its name, [what it shows, in order])] for a platform: the sections that have
    something to show there, in the list's order. `more` names settings to place besides ITEMS'
    own (app.py passes its switches): one ITEMS doesn't know is added to its section's end."""
    names = [item for item, _section, _needs in ITEMS]
    names += [name for name in more if name not in names]
    found = []
    for section, title in SECTIONS:
        shown = [name for name in names if section_of(name) == section and offers(name, caps)]
        if shown:
            found.append((section, title, shown))
    return found
