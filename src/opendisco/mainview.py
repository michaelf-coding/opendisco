"""What the desktop main window's device list shows (app.py builds the window): which columns and
in which order, the filter buttons over the list and each device's status dot. Nothing here needs
a window, so the tests cover it without one.

    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import re

from opendisco import core, health, records
from opendisco.i18n import N_

# -- columns -----------------------------------------------------------------------------
# The list shows the name first (it carries the status dot), then the address, then the export's
# other columns in the export's order. The ones below start hidden (View > Columns… shows them);
# a column this list doesn't know, one a later version adds, shows (Ethernet, the link speed, did).
FIRST_COLUMNS = ("Name", "IP")
HIDDEN_COLUMNS = ("VLAN", "Vendor", "MAC", "HTTP", "HTTPS", "SSH", "Uptime", "Via")
FIXED_COLUMN = "name"  # always shown: the dot sits beside it
COLUMNS_KEY = "hidden_columns"  # settings.json: the accessors of the columns switched off


def column_order(columns) -> list:
    """The export's columns (their English headings) in the order the list shows them."""
    first = [c for c in FIRST_COLUMNS if c in columns]
    return first + [c for c in columns if c not in first]


def hidden_columns(saved, columns) -> set:
    """The accessors of the columns that don't show: the saved choice (settings.json's list)
    where there is one, else the ones that start hidden. Names that aren't columns are dropped,
    and the name's column always shows."""
    known = {c.lower() for c in columns}
    if isinstance(saved, list):
        hidden = {str(name) for name in saved}
    else:
        hidden = {c.lower() for c in HIDDEN_COLUMNS}
    return (hidden & known) - {FIXED_COLUMN}


def shown_columns(saved, columns) -> list:
    """The headings of the columns that show, in the list's order."""
    hidden = hidden_columns(saved, columns)
    return [c for c in column_order(columns) if c.lower() not in hidden]


# -- what the list's cells say -----------------------------------------------------------
def name_text(d, depth: int = 0) -> str:
    """The list's Name cell: the device's name, or for one that gave none its MAC, else its
    address, so a device heard only by its MAC (Sniff, Direct) is still a row that can be told
    from the next (the MAC column starts hidden). Found through another device, it's indented
    under it here, in the column that always shows; a note's mark follows the name."""
    text = d.name or d.mac or d.ip or ""
    if d.note:
        text = f"{text} {records.NOTE_MARK}".lstrip()
    return f"{'    ' * (depth - 1)}└ {text}" if depth else text


def firmware_text(d) -> str:
    """The list's Firmware cell: "8.7.11 ↑ 8.7.25" when a newer release is out, short enough to
    show whole beside the device pane; else the version, as health.firmware_cell has it. (Details,
    the exports, the search and the sorting keep their own longer forms.)"""
    newer = health.newer_firmware(d)  # (the same question health.firmware_cell asks)
    return f"{newer[0]} ↑ {newer[1]}" if newer else d.firmware


def cell_changed(old, new) -> bool:
    """Whether a row's cell is to be written again. A cell with a status dot is (icon, text): the
    dots are told apart by which one they are (there's one icon a level), never by asking Toga
    whether two icons are equal, which Toga's GTK icons before 0.5.7 can't answer (a device whose
    dot changed colour stopped the list being brought up to date there)."""
    if isinstance(old, tuple) and isinstance(new, tuple) and len(old) == len(new) == 2:
        return old[0] is not new[0] or old[1] != new[1]
    return type(old) is not type(new) or old != new


def status_text(text: str) -> str:
    """The list's Status cell beside a status dot: core's text without its leading red exclamation
    mark (core.ALERT, for a known CVE), which the red dot already says."""
    return text.removeprefix(f"{core.ALERT} ")


SEARCH_WIDTHS = (160, 460)  # the desktop bar's search box: its least and most widths


def search_room(spare: float, count_need: float, widths=SEARCH_WIDTHS) -> tuple:
    """The desktop bar's search box takes the room the bar has left (spare: the search box's
    width and its count's together), less what the count's words need, between its least and
    most widths. Gives the search box's width and the count's flex beside its flex of 1 (the
    count, right-aligned, takes what's left: none when it has no words and the box isn't at
    its most)."""
    least, most = widths
    width = min(max(spare - max(count_need, 0), least), most)
    if spare <= width:
        return width, 0
    return width, (spare - width) / width


def list_floors(need, least, width, name=None, name_least=0.0, whole=(), other_least=0.0) -> tuple:
    """The least width each column keeps in a list too narrow for what its columns hold, so every
    row can still be read: the name's column name_least (a name's worth of letters), the columns
    in `whole` (the address, the MAC) all they need, the others other_least (a few letters); none
    more than it needs, none less than its heading (`least`). Returns (floors, scrolls): the
    floors to fit the columns with, and whether even those are wider than the list, when they're
    used as they are and the list scrolls sideways rather than cut the columns further."""
    floors = []
    for i, (wanted, heading) in enumerate(zip(need, least)):
        if i in whole:
            floors.append(max(heading, wanted))
        else:
            floors.append(max(heading, min(wanted, name_least if i == name else other_least)))
    return floors, sum(floors) >= width


def fit_columns(need: list, least: list, width: float, keep=()) -> list:
    """Column widths for a table `width` wide, too narrow for what its columns hold (`need`): the
    widest columns give up width first, down to a common width, so addresses, MACs and the narrow
    columns stay whole as long as they can. The columns in `keep` (IP and MAC, by index) stay
    whole while the others can give up width instead: a common width under an address's or a
    MAC's (a small screen at 150%) cut them otherwise. None goes below its heading (`least`)
    unless even the headings don't fit, when they all shrink alike."""
    kept = sum(need[i] for i in keep)
    rest = [i for i in range(len(need)) if i not in keep]
    if keep and kept + sum(least[i] for i in rest) < width:
        sizes = list(need)
        for i, size in zip(rest, fit_columns([need[i] for i in rest], [least[i] for i in rest], width - kept)):
            sizes[i] = size
        return sizes
    if sum(least) >= width:
        return [w * width / sum(least) for w in least]
    low, high = 0.0, float(max(need))
    for _ in range(40):  # the common width, found by halving
        cap = (low + high) / 2
        if sum(max(head, min(n, cap)) for n, head in zip(need, least)) > width:
            high = cap
        else:
            low = cap
    return [max(head, min(n, low)) for n, head in zip(need, least)]


# The columns that stay whole longest when the list is too narrow for them all (fit_columns):
# what tells one device from another
WHOLE = ("Name", "IP", "MAC")


def column_widths(need, least, width, shares, titles, name_least, other_least) -> list:
    """The list's column widths for a table `width` wide, each platform measuring in its own way
    what the columns hold (`need`) and their headings (`least`). When everything fits, what's left
    over goes to the columns by their `shares` (none with a share: as when it doesn't fit). When
    it doesn't, every column keeps a readable width (list_floors: the name name_least, the
    address and the MAC whole, the others other_least) and the widest give up width first
    (fit_columns); if even that is wider than the table, the floors are used as they are and the
    list scrolls sideways before they're cut further. `titles`: the columns' English headings."""
    if sum(need) <= width and sum(shares):
        spare = width - sum(need)
        return [n + spare * share / sum(shares) for n, share in zip(need, shares)]
    whole = [i for i, title in enumerate(titles) if title in WHOLE]
    floors, scrolls = list_floors(need, least, width, titles.index("Name") if "Name" in titles else None,
                                  name_least, [i for i in whole if titles[i] != "Name"], other_least)
    return floors if scrolls else fit_columns(need, floors, width, whole)


def saved_sort(saved, accessors):
    """(column, descending) from settings.json's "sort" ([column, descending]) when that names one
    of the list's columns, else None: nothing saved, or anything else a hand edit left there."""
    if isinstance(saved, list) and len(saved) == 2 and isinstance(saved[0], str) and saved[0] in accessors:
        return saved[0], bool(saved[1])
    return None


# -- the status dot ----------------------------------------------------------------------
DOT_LEVELS = ("error", "warn", "note", "ok")  # red, amber, blue, green


def issue_level(issue) -> str:
    """How serious one finding is, for its colour: its own level, a level the app doesn't know
    taken as a warning, and known CVEs and factory logins as an error (they turn the dot red)."""
    level, tag = issue[0], issue[1]
    if tag in ("CVE", "FACTORY-LOGIN"):
        return "error"
    return level if level in core.LEVEL_ORDER else "warn"


def dot_level(d) -> str:
    """The colour of a device's dot, as the level it stands for: "error" (red) with an error or a
    known CVE, "warn" (amber) with warnings at most, "note" (blue) with notices only, "ok" (green)
    with no finding."""
    if d.cves:
        return "error"
    return max(("ok", *(issue_level(issue) for issue in d.issues)), key=core.LEVEL_ORDER.index)


# -- the filter buttons ------------------------------------------------------------------
ALL = "all"
# (name, what its button says): a text here, or the Status column's word for a finding (core's)
FILTERS = (("all", N_("All")), ("attention", N_("Needs attention")), ("cve", "CVE"),
           ("firmware", N_("Firmware updates")), ("factory", "FACTORY-LOGIN"))


def filter_title(name: str) -> str:
    """A filter button's text in English (the app shows it through _()); the findings' names are
    core's own, as the Status column says them."""
    text = dict(FILTERS)[name]
    return core.STATUS_LABELS.get(text, text)


def _wanted(devices, name: str) -> set:
    """The keys of the devices a filter keeps."""
    if name == "attention":  # a warning or an error, as the Site Report counts them
        return {d.key for d in records.needs_attention(devices)}
    if name == "cve":
        return {d.key for d in devices if d.cves}
    if name == "firmware":  # a newer release is out (health.py's check)
        return {d.key for d in devices if (d.health.get("firmware") or {}).get("newer")}
    if name == "factory":
        return {d.key for d in devices if any(issue[1] == "FACTORY-LOGIN" for issue in d.issues)}
    return {d.key for d in devices}


def filter_counts(devices, query: str = "") -> dict:
    """How many of these devices each filter finds, within the search: {name: count}. The rule is
    the list's own (filter_tree): the devices the filter keeps that also match the search. A
    device the list shows only because one found through it matches isn't counted: it's there
    to say where the other one is."""
    devices = list(devices)
    found = {d.key for d in devices if records.matches(d, query)}
    return {name: len(_wanted(devices, name) & found) for name, _title in FILTERS}


def filter_tree(devices, query: str = "", name: str = ALL) -> list:
    """[(device, depth)] as records.filter_tree gives it for the search, narrowed to the devices
    the filter keeps too. As there, a device that stays keeps the ones it was found through, so an
    indented row still sits under its parent."""
    devices = list(devices)
    if name == ALL or name not in dict(FILTERS):
        return records.filter_tree(devices, query)
    wanted = _wanted(devices, name)
    return records.filter_tree(devices, query, keep=lambda d: d.key in wanted)


# -- the panes' sizes --------------------------------------------------------------------
# settings.json: {"list": the left column's share of the width beside the device pane, "upper": the
# list's share of the left column's height over the drawer, "pane": shown, "drawer": shown}
LAYOUT_KEY = "layout"
LAYOUT = {"list": 0.70, "upper": 0.64, "pane": True, "drawer": True}
SHARE_LIMITS = (0.15, 0.85)  # a divider never starts so far over that a pane can't be seen


def layout(saved) -> dict:
    """The main window's remembered layout: the left column's share of the width beside the device
    pane, the list's share of that column's height over the drawer, and whether each shows. Anything
    missing or not a sensible value is as at first."""
    found = dict(LAYOUT)
    if isinstance(saved, dict):
        for key in ("list", "upper"):
            value = saved.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 1:
                found[key] = round(min(SHARE_LIMITS[1], max(SHARE_LIMITS[0], float(value))), 3)
        for key in ("pane", "drawer"):
            if isinstance(saved.get(key), bool):
                found[key] = saved[key]
    return found


def kept_share(saved: float, measured: float, length=None) -> float:
    """A divider's place to keep: the saved one while the divider is still where that put it,
    else where it is now. A window puts a divider a pixel or so off the share it was asked for
    (whole pixels, the handle's own width), so read back it looked moved: every quit saved a new
    place, a little further along each launch. Within two pixels of the saved place (length: the
    split's size in pixels; where that isn't known, within 0.4% of the split) it wasn't moved."""
    slack = 2.0 / length if length else 0.004
    return saved if abs(measured - saved) <= slack else measured


def flex(share: float) -> tuple:
    """A divider's place as the two whole-number weights a split is made with."""
    first = max(1, min(999, round(share * 1000)))
    return first, 1000 - first


# -- every widget of a window ------------------------------------------------------------
def widgets(root):
    """A widget and every widget in it, each before what it holds, in the order they're held: a
    box's children, a tabbed pane's pages, a split pane's two sides, a scrolling pane's content.
    (Toga keeps those in different places; a place that's empty is passed over.)"""
    yield root
    kind = type(root).__name__
    if kind == "OptionContainer":
        inner = [item.content for item in root.content]
    elif kind == "SplitContainer":
        inner = list(root.content)
    elif kind == "ScrollContainer":
        inner = [root.content]
    else:
        inner = list(root.children)
    for child in inner:
        if child is not None:
            yield from widgets(child)


# -- light and dark ----------------------------------------------------------------------
APPEARANCE_KEY = "appearance"  # settings.json
APPEARANCES = {"system": N_("System"), "light": N_("Light"), "dark": N_("Dark")}


def appearance(saved) -> str:
    """Settings' Appearance as saved: one of APPEARANCES, or System for anything else (nothing
    saved, or settings.json edited by hand into a list, a number, another word)."""
    return saved if isinstance(saved, str) and saved in APPEARANCES else "system"


def dark_by_name(theme) -> bool:
    """Whether a GTK theme is a dark one going by its name: "Adwaita:dark" (the dark side GTK_THEME
    asks for), "Adwaita-dark", "Yaru-dark", "Breeze-Dark"."""
    return bool(re.search(r"(^|[-_: ])dark($|[-_: ])", str(theme or "").strip().lower()))


def wants_dark(saved, system_dark: bool, follows_system: bool = True) -> bool:
    """Whether the app is to show dark: Dark or Light as chosen; with System, as the system is
    where the app follows it, and light where it doesn't (follows_system: Windows, whose dark
    look the app paints itself, shows it only when Dark is picked)."""
    choice = appearance(saved)
    if choice == "system":
        return bool(system_dark) and follows_system
    return choice == "dark"
