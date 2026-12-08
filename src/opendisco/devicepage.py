"""The desktops' device page: the pane beside the device list (app.py puts it there).

A header that stays in view (the status dot and the name, the model, role and vendor, the address
and MAC, and the buttons used most), over four tabs: Overview (what's wrong in a sentence, then
cards for the firmware, the network, the radio, its links and its note, and everything else
Details shows under More details), Issues (each finding by itself, the most serious first), Tools
(everything the right-click menu offers) and Packets (the decoded packets, as before).

It's one web page in a web view, like the Terminal: its text wraps to whatever width the pane is
dragged to and can be selected and copied, and it looks the same on every desktop.

Everything a device says about itself (its name, SSID, model, firmware string, a note written on
it, an issue's words, its packets) is hostile as far as the page goes. So no markup is ever made
from any of it: the page is static (page_html has not one word of text in it), and what it shows
arrives as data (model(), sent as JSON), which the page's own script puts in with textContent,
node by node. The page loads nothing from anywhere and runs only that script (its
Content-Security-Policy), has no links and never goes to another address. A button says which
action or which CVE was clicked; the app, which asks the page for its clicks a few times a second
(Pane), does only what it knows by that name, and builds a CVE's address itself.

What shows is decided by plain functions over a device (the cards, the sentence, the tools'
groups), so the tests cover it without a window:

    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
import sys
import time
import traceback

from opendisco import core, linkhealth, mainview, records, vulns, webpane
from opendisco.i18n import N_, _, tr

# What a device's right-click menu, the Device menu and the device page's Tools tab offer, by the
# name app.py does it under; None separates the menus' groups.
ACTIONS = [("web", N_("Open Web UI")), ("ssh", N_("Open SSH…")), ("ping", N_("Ping")),
           ("latency", N_("Measure latency")), ("link", N_("Link health…")), ("rescan", N_("Rescan device")),
           ("scan_from", N_("Scan from device…")), ("issues", N_("Show issues…")), None,
           ("find_http", N_("Find HTTP port")), ("find_https", N_("Find HTTPS port")),
           ("find_ssh", N_("Find SSH port")), ("all_ports", N_("Scan all ports")), None,
           ("fw_check", N_("Check for firmware update")), ("fw_update", N_("Update firmware…")),
           ("config", N_("Edit config…")), ("login", N_("Change login…")),
           ("recheck_creds", N_("Recheck credentials")), None,
           ("backup", N_("Back up config")), ("backups", N_("Config backups…")),
           ("upload", N_("Upload config…")), None,
           ("reboot", N_("Reboot…")), ("locate", N_("Locate (blink LED)")), None,
           ("copy_ip", N_("Copy IP address")), ("copy_mac", N_("Copy MAC address")), None,
           ("note", N_("Note…")), ("export_device", N_("Export device…")), None,
           ("forget", N_("Forget SSH key")), ("forget_login", N_("Forget saved login")),
           ("hide", N_("Hide device"))]

# -- the Tools tab: the menu's actions under four headings ---------------------------------
GROUPS = ((N_("Connect"), ("web", "ssh", "ping", "latency")),
          (N_("Diagnose"), ("link", "rescan", "scan_from", "issues", "all_ports", "find_http", "find_https",
                            "find_ssh")),
          (N_("Firmware and config"), ("fw_check", "fw_update", "backup", "backups", "config", "upload", "login",
                                       "recheck_creds", "reboot", "locate")),
          (N_("Record"), ("note", "export_device", "copy_ip", "copy_mac", "forget", "forget_login", "hide")))
# The header's buttons: the menu's action each one does, and its short name there
QUICK = (("web", N_("Open Web UI")), ("ssh", "SSH…"), ("ping", N_("Ping")), ("rescan", N_("Rescan")),
         ("note", N_("Note…")))
TABS = (("overview", N_("Overview")), ("issues", N_("Issues")), ("tools", N_("Tools")), ("packets", N_("Packets")))


def action_names(actions=None) -> list:
    """The names of the menu's actions, in the menu's order."""
    return [entry[0] for entry in (ACTIONS if actions is None else actions) if entry]


def action_groups(actions=None) -> list:
    """[(heading, [action names])] for the Tools tab: every action the menu has, once, under its
    heading in that heading's order. One the headings don't know (a later version's) goes at the
    end of the last heading, so the tab can't lack what the menu offers."""
    names = action_names(actions)
    placed = {name for _heading, group in GROUPS for name in group}
    found = [(heading, [name for name in group if name in names]) for heading, group in GROUPS]
    found[-1][1].extend(name for name in names if name not in placed)
    return [(heading, group) for heading, group in found if group]


# -- the header ----------------------------------------------------------------------------
def title(d) -> str:
    """What the header calls the device: its name, else its model, address or MAC (as the reports
    name a device: records' own rule)."""
    return records._who(d)


def role(d) -> str:
    """What the device is, as far as it's known: its product family and, for a radio that says,
    which end of a link it is ("airMAX AC access point", "EdgeRouter", "station"); "" when
    neither is known."""
    family = records.family_name(d)
    mode = d.info.get("wlan_mode")
    mode = mode if mode in (core.WLAN_MODES[2], core.WLAN_MODES[3]) else ""  # station, access point
    if family and mode and not _(family).lower().endswith(_(mode).lower()):  # (not "UniFi access point access point")
        return tr("{family} {mode}", family=_(family), mode=_(mode))
    return _(family or mode)


def subtitle(d) -> str:
    """The header's second line: model · role · vendor, without the parts that aren't known (and
    without the model where it stands in for a name)."""
    model = d.model if d.model != title(d) else ""
    return " · ".join(part for part in (model, role(d), d.vendor) if part)


# -- the issues ----------------------------------------------------------------------------
issue_level = mainview.issue_level  # how serious a finding is: the status dot's own rule


def ordered_issues(d) -> list:
    """The device's findings, the most serious first; equally serious ones stay in the scanner's order."""
    return sorted(d.issues, key=lambda issue: -core.LEVEL_ORDER.index(issue_level(issue)))


def issue_counts(d) -> dict:
    """What the summary sentence counts: the device's known CVEs where the scanner flagged them
    (one finding names them all), and its other findings by level."""
    counts = {"cve": 0, "error": 0, "warn": 0, "note": 0}
    for issue in d.issues:
        if issue[1] == "CVE":
            counts["cve"] = max(len(d.cves or ()), 1)
        else:
            counts[issue_level(issue)] += 1
    return counts


def _count(count: int, one: str, many: str) -> str:
    return _(one) if count == 1 else core.shown(many, count=count)


def issue_summary(d) -> str:
    """The Overview's sentence: "5 issues: 1 CVE, 2 warnings, 2 notices." ("" with no issue)."""
    if not d.issues:
        return ""
    counts = issue_counts(d)
    kinds = [text for text in (
        _count(counts["cve"], N_("1 CVE"), N_("{count} CVEs")) if counts["cve"] else "",
        _count(counts["error"], N_("1 error"), N_("{count} errors")) if counts["error"] else "",
        _count(counts["warn"], N_("1 warning"), N_("{count} warnings")) if counts["warn"] else "",
        _count(counts["note"], N_("1 notice"), N_("{count} notices")) if counts["note"] else "") if text]
    return tr("{issues}: {kinds}.", issues=_count(len(d.issues), N_("1 issue"), N_("{count} issues")),
              kinds=", ".join(kinds))


def issues_title(d) -> str:
    """The Issues tab's name: with the count, or without one when there's nothing to count."""
    return tr("Issues ({count})", count=len(d.issues)) if d.issues else _("Issues")


# -- the Overview's cards ------------------------------------------------------------------
# Details' rows (core.detail_fields) each card takes, in the card's order; the rest go in More details
FIRMWARE_ROWS = ("firmware", "version", "latest_firmware")
NETWORK_ROWS = ("vlan", "seen_via", "found_through", "alias", "answered_on", "ethernet", "latency", "uptime",
                "port_http", "port_https", "port_ssh", "open_ports", "port_search", "web_url")
WIRELESS_ROWS = ("essid", "wlan_mode")


def detail_groups(d) -> list:
    """Details' rows as [(key, label, [lines])]: a row and the lines it runs on over, together."""
    groups = []
    for key, label, value in core.detail_fields(d):
        if not label and groups and groups[-1][0] == key:
            groups[-1][2].append(value)
        else:
            groups.append((key, label, [value]))
    return groups


def _capacity(peer: dict) -> list:
    """A link's capacity beside what was expected of it, down and up: [(label, text, share of the
    expected, whether that's low)], for the bars. Nothing where airOS names no expected capacity."""
    bars = []
    for label, got, expected in ((N_("Down"), "dl_capacity_mbps", "dl_expected_mbps"),
                                 (N_("Up"), "ul_capacity_mbps", "ul_expected_mbps")):
        rate, most = peer.get(got), peer.get(expected)
        if rate and most:
            share = max(0.0, min(1.0, rate / most))
            bars.append((_(label), tr("{rate} of {expected} Mbps", rate=f"{rate:.0f}", expected=f"{most:.0f}"),
                         share, rate < most * linkhealth.LOW_CAPACITY_SHARE))
    return bars


def cards(d, state: dict | None = None) -> list:
    """The Overview tab, top to bottom, as dicts with a "kind": "summary" (the issues in a
    sentence and the most serious one, or that there are none), then, each only when the device
    has something for it, "firmware", "network", "wireless", "link" (each radio link's numbers),
    "note" and "more" (every row of Details the other cards didn't take). Between them they hold
    everything Details shows but its Diagnostics, which the Issues tab lists. state: the menu's
    state (app._menu_state), for the firmware card's Update… button."""
    groups = detail_groups(d)
    taken = set()

    def rows(keys) -> list:
        found = []
        for wanted in keys:
            for n, (key, label, lines) in enumerate(groups):
                if key == wanted and n not in taken:
                    taken.add(n)
                    found.append((label, lines))
        return found

    out = [{"kind": "summary", "text": issue_summary(d), "top": _issue(ordered_issues(d)[0]) if d.issues else None,
            "more": len(d.issues) > 1}]
    note = rows(("note",))
    firmware = rows(FIRMWARE_ROWS)
    if firmware or d.firmware:
        found = d.health.get("firmware") or {}
        out.append({"kind": "firmware", "title": _("Firmware"), "rows": firmware,
                    "current": found.get("current") or d.firmware,
                    "latest": found.get("latest", "") if found.get("newer") else "",
                    "update": _button("fw_update", _("Update…"), state) if state and "fw_update" in state else None})
    network = rows(NETWORK_ROWS)
    if network:
        out.append({"kind": "network", "title": _("Network"), "rows": network})
    # the radio's own link reading is Details' first Link row; each row after it is one link
    links = [n for n, (key, _label, _lines) in enumerate(groups) if key == "link"]
    wireless = rows(WIRELESS_ROWS)
    if links:
        taken.add(links[0])
        wireless.append(groups[links[0]][1:])
    if wireless:
        out.append({"kind": "wireless", "title": _("Wireless"), "rows": wireless})
    if links[1:]:
        reading = linkhealth.reading_of(d) or {}
        stations = list(reading.get("stations") or ())
        peers = []
        for at, n in enumerate(links[1:]):
            taken.add(n)
            _key, label, lines = groups[n]
            peers.append({"label": label, "who": lines[0], "lines": lines[1:],
                          "bars": _capacity(stations[at]) if at < len(stations) else []})
        out.append({"kind": "link", "title": _("Link health"), "peers": peers})
    if note:
        out.append({"kind": "note", "title": _("Note"), "lines": note[0][1]})
    more = [(label, lines) for n, (_key, label, lines) in enumerate(groups) if n not in taken]
    if d.cves:  # (under Details' rows, a line each)
        more.append((_("Known CVEs"), [tr("{count}, from the {list}", count=len(d.cves), list=vulns.list_label()),
                                       *vulns.detail_lines(d.cves)]))
    if more:
        out.append({"kind": "more", "title": _("More details"), "rows": more})
    return out


# -- what the page is given: data, never markup --------------------------------------------
# What the page may name for the app to open: a CVE's id and nothing else (plain digits, and no
# longer than CVE ids get), which the app then builds the NVD address from
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}", re.ASCII)


def _issue(issue) -> dict:
    """A finding for the page: how serious it is (for its tag's colour), the scanner's tag, what
    the Status column calls it, and the scanner's own words."""
    return {"level": issue_level(issue), "tag": issue[1], "title": core.status_label(issue[1]), "text": issue[2]}


def _button(name: str, text: str, state: dict) -> dict:
    """An action's button for the page: its text, what the menu calls the action now (shown when
    hovered over), and whether the menu has it on."""
    said, enabled = state.get(name, ("", False))
    return {"act": name, "text": text, "tip": said, "on": bool(enabled)}


def head(d, state: dict) -> dict:
    """The header: the dot and the name, model · role · vendor, the address and MAC, the buttons."""
    return {"dot": mainview.dot_level(d), "name": title(d), "sub": subtitle(d),
            "addresses": [value for value in (d.ip, d.mac) if value],
            "quick": [_button(name, _(text), state) for name, text in QUICK if name in state]}


def issues(d) -> list:
    """The Issues tab: a finding each, the most serious first."""
    return [_issue(issue) for issue in ordered_issues(d)]


def tools(state: dict) -> list:
    """The Tools tab: every action the menu has for this device under the four headings, each
    named and on or off as the menu has it now."""
    found = [{"heading": _(heading), "buttons": [_button(name, state[name][0], state) for name in names if name in state]}
             for heading, names in action_groups()]
    return [group for group in found if group["buttons"]]


def texts() -> dict:
    """The page's own few words, in the app's language (the page itself holds none)."""
    return {"empty": _("Select a device to see its details"), "none": _("No issues found"), "all": _("Show all")}


def model(d, state: dict | None = None, packets: str = "") -> dict:
    """What the page shows for a device (Pane.show takes it), as data: each part's content, the
    tabs' names, and the device's key, by which the page tells a new device from the same one
    changed. With no device, only the page's words: it shows its hint to select one."""
    if d is None:
        return {"key": "", "texts": texts()}
    state = state or {}
    return {"key": d.key, "texts": texts(), "head": head(d, state), "overview": cards(d, state),
            "issues": issues(d), "tools": tools(state), "packets": packets,
            "titles": {name: issues_title(d) if name == "issues" else _(text) for name, text in TABS}}


def as_script(call: str, value) -> str:
    """JavaScript that calls one of the page's functions with a value: the value as JSON, with
    every "<" and non-ASCII character written as an escape, so whatever text is in it stays inside
    its string."""
    return f"{call}({json.dumps(value).replace('<', chr(92) + 'u003c')})"


# The thin outline round each of the window's three parts (the device list, the drawer and this
# page), light and dark: the page draws its own, the app gives the other two the same (app.py).
EDGE = {"light": "#c7c7cc", "dark": "#4d4d52"}

_CSS = """
:root { --bg:#ffffff; --fg:#1d1d1f; --muted:#6e6e73; --line:#d9d9de; --card:#f5f5f7; --button:#ffffff;
  --edge:#c7c7cc; --hover:#ececf0; --accent:#0b57d0; --error:#c62828; --warn:#a15c00; --note:#1565c0;
  --ok:#2e7d32; --error-bg:#fdecea; --warn-bg:#fff4e0; --note-bg:#e8f1fd; --thumb:#c1c1c1; }
:root.dark { --bg:#1e1e1e; --fg:#e8e8ea; --muted:#9a9aa0; --line:#3a3a3c; --card:#2a2a2c; --button:#343437;
  --edge:#4d4d52; --hover:#414145; --accent:#8ab4f8; --error:#ef5350; --warn:#ffb74d; --note:#64b5f6;
  --ok:#81c784; --error-bg:#3b1f1e; --warn-bg:#3a2d12; --note-bg:#1a2c44; --thumb:#4a4a4a; }
html, body { height:100%; margin:0; background:var(--bg); color:var(--fg); }
body { display:flex; flex-direction:column; overflow:hidden; box-sizing:border-box;
  border:1px solid var(--edge); border-radius:6px;  /* a thin outline round the pane */
  font:13px/1.4 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
[hidden] { display:none !important; }
::-webkit-scrollbar { width:10px; height:10px; }
::-webkit-scrollbar-track { background:var(--bg); }
::-webkit-scrollbar-thumb { background:var(--thumb); border-radius:5px; }
#empty { flex:1; display:flex; align-items:center; justify-content:center; padding:0 24px; text-align:center;
  color:var(--muted); }
#page { flex:1; min-height:0; display:flex; flex-direction:column; }
#head { padding:8px 12px 7px; }
.name { display:flex; align-items:center; gap:8px; font-size:16px; font-weight:700; overflow-wrap:anywhere; }
.dot { flex:none; width:11px; height:11px; border-radius:50%; background:#1e8e3e; }
.dot.error { background:#d93025; } .dot.warn { background:#f29900; } .dot.note { background:#1a73e8; }
.sub { color:var(--muted); margin-top:1px; overflow-wrap:anywhere; }
.addr { display:flex; flex-wrap:wrap; gap:0 14px; margin-top:3px;
  font:12px ui-monospace, Menlo, Consolas, "DejaVu Sans Mono", monospace; }
.quick { display:flex; flex-wrap:wrap; gap:5px; margin-top:7px; }
.quick button { padding:3px 8px; }
button { font:inherit; color:var(--fg); background:var(--button); border:1px solid var(--edge); border-radius:5px;
  padding:4px 10px; user-select:none; -webkit-user-select:none; }
button:hover:not(:disabled) { background:var(--hover); }
button:disabled { color:var(--muted); opacity:.65; }
button.link { border:0; background:none; padding:0; color:var(--accent); text-decoration:underline; cursor:pointer; }
button.link:hover:not(:disabled) { background:none; }
#tabs { display:flex; flex-wrap:wrap; gap:0 2px; padding:0 8px; border-bottom:1px solid var(--line); }
#tabs button { border:0; border-bottom:2px solid transparent; border-radius:0; background:none; padding:6px 8px;
  color:var(--muted); }
#tabs button.on { color:var(--fg); border-bottom-color:var(--accent); font-weight:600; }
main { flex:1; min-height:0; position:relative; }
main > section { position:absolute; inset:0; overflow:auto; padding:10px 12px 14px; visibility:hidden; }
main > section.on { visibility:visible; }
h2 { font-size:13px; font-weight:600; margin:0 0 6px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:9px 11px; margin:0 0 10px; }
dl { display:grid; grid-template-columns:minmax(76px, min(32%, 180px)) 1fr; gap:3px 10px; margin:0; }
dt { color:var(--muted); overflow-wrap:anywhere; }
dd { margin:0; min-width:0; overflow-wrap:anywhere; }
.quiet { color:var(--muted); margin:2px 0 10px; }
.callout { border-left:4px solid var(--warn); background:var(--warn-bg); border-radius:6px; padding:8px 10px;
  margin:0 0 10px; overflow-wrap:anywhere; }
.callout.error { border-left-color:var(--error); background:var(--error-bg); }
.callout.note { border-left-color:var(--note); background:var(--note-bg); }
.callout .sum { font-weight:600; margin-bottom:4px; }
.callout .all { display:block; margin-top:6px; }
.tag { display:inline-block; font-size:11px; font-weight:700; padding:0 6px; border:1px solid currentColor;
  border-radius:4px; color:var(--warn); vertical-align:1px; }
.tag.error { color:var(--error); } .tag.note { color:var(--note); }
.fw { display:flex; flex-wrap:wrap; align-items:center; gap:6px 10px; margin-bottom:6px; }
.fw .ver { font-size:16px; font-weight:600; overflow-wrap:anywhere; min-width:0; }
.fw .new { color:var(--warn); font-weight:600; }
.fw button { margin-left:auto; }
.peer { padding:7px 0 0; margin-top:7px; border-top:1px solid var(--line); overflow-wrap:anywhere; }
.peer:first-of-type { border-top:0; padding-top:0; margin-top:0; }
.peer .who { font-weight:600; }
.peer .which { color:var(--muted); font-weight:400; }
.cap { display:grid; grid-template-columns:auto minmax(40px, 1fr) auto; gap:2px 8px; align-items:center; margin:4px 0; }
.bar { height:6px; background:var(--line); border-radius:3px; overflow:hidden; }
.bar i { display:block; height:100%; background:var(--ok); }
.bar.low i { background:var(--warn); }
.note { white-space:pre-wrap; overflow-wrap:anywhere; }
.issue { padding:10px 0; border-bottom:1px solid var(--line); overflow-wrap:anywhere; }
.issue:first-child { padding-top:0; } .issue:last-child { border-bottom:0; }
.issue h3 { font-size:13px; margin:0 0 3px; }
.issue h3 .tag { margin-right:4px; }
#tools h2 { color:var(--muted); margin:12px 0 5px; }
#tools h2:first-child { margin-top:0; }
.tools { display:grid; grid-template-columns:1fr 1fr; gap:6px; }
.tools button { min-width:0; overflow-wrap:anywhere; }
pre { margin:0; white-space:pre-wrap; overflow-wrap:anywhere;
  font:11.5px/1.35 ui-monospace, Menlo, Consolas, "DejaVu Sans Mono", monospace; }
"""

_SCRIPT = """
const outbox = [], LEVELS = {error: 1, warn: 1, note: 1, ok: 1}, CVE = /\\bCVE-[0-9]{4}-[0-9]{4,10}\\b/g;
let key = '', T = {};
// Everything shown is put in as text (textContent, append of strings): nothing is ever parsed as markup.
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}
function level(x) { return LEVELS[x] === 1 ? x : 'warn'; }
function linked(parent, text) {  // a text, each CVE it names a button
  text = String(text);
  let at = 0;
  for (const found of text.matchAll(CVE)) {
    parent.append(text.slice(at, found.index));
    const b = el('button', 'link', found[0]);
    b.dataset.cve = found[0];
    parent.append(b);
    at = found.index + found[0].length;
  }
  parent.append(text.slice(at));
  return parent;
}
function button(b) {
  const e = el('button', '', b.text);
  e.dataset.act = b.act;
  e.title = b.tip || '';
  e.disabled = !b.on;
  return e;
}
function tag(issue) { return el('span', 'tag ' + level(issue.level), issue.tag); }
function rows(list) {
  const dl = el('dl');
  for (const [label, lines] of list) {
    const dd = el('dd');
    for (const line of lines) dd.append(linked(el('div'), line));
    dl.append(el('dt', '', label), dd);
  }
  return dl;
}
function card(c) {
  if (c.kind === 'summary') {
    if (!c.top) return el('p', 'quiet', T.none);
    const box = el('div', 'callout ' + level(c.top.level)), top = el('div', 'top');
    top.append(tag(c.top), ' ');
    box.append(el('div', 'sum', c.text), linked(top, c.top.text));
    if (c.more) {
      const all = el('button', 'link all', T.all);
      all.dataset.tab = 'issues';
      box.append(all);
    }
    return box;
  }
  const box = el('div', 'card');
  box.dataset.kind = c.kind;
  box.append(el('h2', '', c.title));
  if (c.kind === 'firmware') {
    const fw = el('div', 'fw');
    fw.append(el('span', 'ver', c.current));
    if (c.latest) fw.append(el('span', 'new', '\\u2191 ' + c.latest));
    if (c.update) fw.append(button(c.update));
    box.append(fw);
  }
  if (c.kind === 'link') {
    for (const p of c.peers) {
      const peer = el('div', 'peer'), who = el('div', 'who');
      who.append(el('span', 'which', p.label), ' ' + p.who);
      peer.append(who);
      if (p.bars.length) {
        const cap = el('div', 'cap');
        for (const [label, text, share, low] of p.bars) {
          const bar = el('span', low ? 'bar low' : 'bar'), fill = el('i');
          fill.style.width = Math.round(Math.max(0, Math.min(1, Number(share) || 0)) * 100) + '%';
          bar.append(fill);
          cap.append(el('span', '', label), bar, el('span', '', text));
        }
        peer.append(cap);
      }
      for (const line of p.lines) peer.append(el('div', '', line));
      box.append(peer);
    }
  } else if (c.kind === 'note') {
    const note = el('div', 'note');
    for (const line of c.lines) note.append(el('div', '', line || '\\u00a0'));
    box.append(note);
  } else if (c.rows && c.rows.length) box.append(rows(c.rows));
  return box;
}
const draw = {
  head(m) {
    const name = el('div', 'name'), out = [name];
    name.append(el('i', 'dot ' + level(m.dot)), el('span', '', m.name));
    if (m.sub) out.push(el('div', 'sub', m.sub));
    if (m.addresses.length) {
      const a = el('div', 'addr');
      for (const x of m.addresses) a.append(el('span', '', x));
      out.push(a);
    }
    if (m.quick.length) {
      const q = el('div', 'quick');
      for (const b of m.quick) q.append(button(b));
      out.push(q);
    }
    return out;
  },
  overview(cards) { return cards.map(card); },
  issues(list) {
    if (!list.length) return [el('p', 'quiet', T.none)];
    return list.map(i => {
      const block = el('div', 'issue'), h = el('h3');
      h.append(tag(i), ' ' + i.title);
      block.append(h, linked(el('div'), i.text));
      return block;
    });
  },
  tools(groups) {
    const out = [];
    for (const g of groups) {
      const t = el('div', 'tools');
      for (const b of g.buttons) t.append(button(b));
      out.push(el('h2', '', g.heading), t);
    }
    return out;
  },
  packets(text) { return [el('pre', '', text)]; },
};
function theme(dark) { document.documentElement.classList.toggle('dark', dark); }
function pick(name) {
  for (const b of document.querySelectorAll('#tabs button')) b.classList.toggle('on', b.dataset.tab === name);
  for (const s of document.querySelectorAll('main > section')) s.classList.toggle('on', s.id === name);
}
function show(m) {
  if (m.texts) {
    T = m.texts;
    document.getElementById('empty').textContent = T.empty || '';
  }
  for (const id in draw) {
    if (!(id in m)) continue;
    const part = document.getElementById(id);
    while (part.firstChild) part.removeChild(part.firstChild);  // (its scrolling stays: the part itself does)
    part.append(...draw[id](m[id]));
  }
  if (m.titles) for (const b of document.querySelectorAll('#tabs button'))
    if (b.dataset.tab in m.titles) b.textContent = m.titles[b.dataset.tab];
  if ('key' in m && m.key !== key) {  // another device: each tab from its top (the tab stays)
    key = m.key;
    document.getElementById('page').hidden = !key;
    document.getElementById('empty').hidden = !!key;
    for (const s of document.querySelectorAll('main > section')) s.scrollTop = 0;
  }
}
document.addEventListener('click', e => {
  const b = e.target.closest('[data-tab],[data-act],[data-cve]');
  if (!b || b.disabled) return;
  if (b.dataset.tab) pick(b.dataset.tab);  // (said with the device the page shows: the click was for that one)
  else if (b.dataset.act) outbox.push(['act', b.dataset.act, key]);
  else outbox.push(['cve', b.dataset.cve, key]);
});
// the web view's own menu (Reload, Back) has no use here: only the one for a selection, to copy it
document.addEventListener('contextmenu', e => { if (!String(getSelection())) e.preventDefault(); });
// and nothing dropped on the page (a file, an address) takes it anywhere
for (const what of ['dragover', 'drop']) document.addEventListener(what, e => e.preventDefault());
function take() { const s = JSON.stringify(outbox); outbox.length = 0; return s; }
"""


def page_html(dark: bool = False) -> str:
    """The page, empty and wordless: show() fills it (Pane.show), the tabs' names and the hint
    included. Nothing here comes from a device or a file. Its policy lets nothing load, only this
    style sheet apply and only this script run, so nothing put into it later can run as script."""
    nonce = secrets.token_urlsafe(16)
    tabs = "".join(f'<button data-tab="{name}"{" class=on" if n == 0 else ""}></button>'
                   for n, (name, _text) in enumerate(TABS))
    sections = "".join(f'<section id="{name}"{" class=on" if n == 0 else ""}></section>'
                       for n, (name, _text) in enumerate(TABS))
    policy = f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; base-uri 'none'; form-action 'none'"
    return (f'<!doctype html><html{" class=dark" if dark else ""}><head><meta charset="utf-8">'
            f'<meta http-equiv="Content-Security-Policy" content="{policy}"><style nonce="{nonce}">{_CSS}</style></head>'
            f'<body><div id="empty"></div>'
            f'<div id="page" hidden><header id="head"></header><nav id="tabs">{tabs}</nav><main>{sections}</main></div>'
            f'<script nonce="{nonce}">{_SCRIPT}</script></body></html>')


# -- the web view --------------------------------------------------------------------------
ROOT = "https://device.invalid/"  # the page's own address: nothing is ever fetched from it
POLL = 0.15  # seconds between asking the page for its clicks, while it shows a device
POLL_IDLE = 0.30  # seconds between click checks after prolonged idle
TICK = 1.0  # seconds between on_tick calls, for what changes with no word to the app (a tool that's busy)
ANSWER_WITHIN = 5.0  # seconds the page has to answer a question
LOAD_WITHIN = 15.0  # seconds a page loaded has to come up
RELOADS = 2  # times in a row the page is loaded again before the pane gives up
WINDOWS, LINUX = sys.platform == "win32", sys.platform.startswith("linux")


class Pane(webpane.Bridge):
    """The device page's web view. show() gives it what to show (model()), of which only what
    changed is sent, so a refresh leaves the tab, the scrolling and a selection alone. said(kind,
    name, key) is called for each click the page reports: ("act", an action's name) or ("cve", a
    CVE's id), with the key of the device the page showed then; the app checks all three against
    what it knows. on_tick() is called about once a second while a device shows; showing() says
    whether the pane is in view (hidden, its page isn't asked for clicks it can't have had).

    The page can go away under the app (the web view's process ends, the view starts over): when
    it stops answering, it's loaded again and everything is sent again, with a line for the Log
    (log). When it won't come up at all (a web view that can't run script), failed() is called,
    once, and the pane does nothing more: the app shows the device as text instead; gave_up
    keeps the Log's line that says why.

    lasting holds the Log lines of the pane's that stay true for as long as the app runs (that
    one, and Windows' line about navigation it couldn't close), in the order they were written:
    a scan's start empties the Log, and the app writes these again under its first line."""

    def __init__(self, toga, Pack, said, on_tick=None, showing=None, dark: bool = False, log=None, failed=None):
        self.said, self.on_tick, self.showing, self.log, self.failed = said, on_tick, showing, log, failed
        self.dark = dark
        self._bridge()  # ready (the page has loaded), calls (JavaScript to run once it has), pumping
        self.wanted: dict = {}  # what the page is to show
        self.shown: dict = {}  # what it shows
        self.dead = False  # it never came up: given up on (failed() was called)
        self.failures = 0  # times in a row it stopped answering, or didn't come up
        self.since = 0.0  # when the page was last loaded
        self.leave = 0  # Linux: the loads WebKitGTK is still to ask about, each the page's own (_decide)
        self.unguarded = False  # Windows: Toga's leave to navigate couldn't be taken back (said once)
        self.gave_up = ""  # the Log's line on why the pane gave up, once it has
        self.lasting: list = []  # its Log lines that stay true, for the app to write again (see above)
        self._idle_polls = 0
        self.view = toga.WebView(style=Pack(flex=1))
        self._refuse_navigation()
        self._load()

    def show(self, wanted: dict) -> None:
        self.wanted = wanted
        self._idle_polls = 0
        self._send()
        self._start_pump()

    def front(self, tab: str) -> None:
        """Bring a tab to the front (its name in TABS)."""
        self._idle_polls = 0
        self._js(as_script("pick", tab))

    def set_theme(self, dark: bool) -> None:
        if dark != self.dark:
            self.dark = dark
            self._js(as_script("theme", bool(dark)))

    def _refuse_navigation(self) -> None:
        """The page never goes to another address: where the web view asks before it navigates
        (Toga's does on Windows and macOS, not on Linux), the answer is always no. Its own
        loading isn't asked about. On Linux, where Toga's web view doesn't ask, WebKitGTK itself
        does (its decide-policy signal): _decide answers."""
        try:
            if getattr(self.view._impl, "SUPPORTS_ON_NAVIGATION_STARTING", True):
                self.view.on_navigation_starting = lambda widget, url=None, **kwargs: False
        except Exception:
            pass  # (a Toga without the handler: the page's policy and its lack of links still hold)
        try:
            if LINUX:
                self.view._impl.native.connect("decide-policy", self._decide)
        except Exception:
            pass  # (not a WebKitGTK view: as before, a page that leaves is loaded again)

    def _decide(self, native, decision, kind, *more) -> bool:
        """WebKitGTK asks before the view goes to an address or opens a window. Only the page's
        own loading is let through: one leave for each time _load loads it, and only to the
        page's own address. Anything else is refused. True says it was decided here; anything
        that goes wrong leaves the decision to WebKit, as before there was this."""
        try:
            what = getattr(kind, "value_nick", "")
            if what not in ("navigation-action", "new-window-action"):
                return False  # (what to do with a response: WebKit's own business)
            if what == "navigation-action" and self.leave > 0:
                if decision.get_navigation_action().get_request().get_uri() == ROOT:
                    self.leave -= 1
                    return False
            decision.ignore()
            return True
        except Exception:
            return False

    def _load(self) -> None:
        """Load the page (again): nothing is shown or sent yet."""
        self.ready, self.shown, self.since = False, {}, time.monotonic()
        self.leave = 1
        self.view.set_content(ROOT, page_html(self.dark))

    def _loaded(self) -> None:
        """The page is up: from here on nothing more may load in the view. (Toga's Windows web view
        goes on allowing every navigation after content was set as a string: that leave is taken
        back, so the handler above is asked.)"""
        self.ready, self.failures, self.leave = True, 0, 0
        try:
            if getattr(self.view._impl, "_allowed_url", None) is not None:
                self.view._impl._allowed_url = None
            elif WINDOWS and not hasattr(self.view._impl, "_allowed_url") and not self.unguarded:
                self.unguarded = True  # (a Toga that keeps it elsewhere: navigation may be open again)
                self._say_for_good("Device page: this Toga's Windows web view has no _allowed_url, so the leave "
                                   "to navigate its loading had couldn't be taken back. The page may not be asked "
                                   "before it goes to another address.")
        except Exception:
            pass
        self._send()
        self._flush()

    def _say_for_good(self, line: str) -> None:
        """A line for the Log that stays true: written now, and kept (lasting) to be written again
        each time the Log is emptied."""
        self.lasting.append(line)
        if self.log:
            self.log(line)

    def _lost(self, why: str) -> None:
        """The page stopped answering, or didn't come up: load it again and send everything again;
        after RELOADS of those in a row, give up and say so (failed)."""
        self.failures += 1
        if self.failures > RELOADS:
            self.dead = True
            self.gave_up = f"The device page's web view doesn't run its page ({why}): showing the device as text."
            self._say_for_good(self.gave_up)
            if self.failed:
                self.failed()
            return
        if self.failures == 1 and self.log:
            self.log(f"The device page stopped answering ({why}): loading it again.")
        self._load()

    def _send(self) -> None:
        if not self.ready:
            return
        changed = {name: value for name, value in self.wanted.items() if self.shown.get(name) != value}
        if changed:
            self.shown.update(changed)
            self.view.evaluate_javascript(as_script("show", changed))

    def _may_pump(self) -> bool:  # (webpane.Bridge's _js and _start_pump: not once it has given up)
        return not self.dead

    async def _ask(self, code: str):
        """What the page answers to some JavaScript, within ANSWER_WITHIN seconds (a page that's
        gone may never answer)."""
        async def answer():
            return await self.view.evaluate_javascript(code)

        return await asyncio.wait_for(answer(), ANSWER_WITHIN)

    async def _pump(self) -> None:
        """Until the page has loaded, wait for it; then send what's wanted, and while a device
        shows, ask for the page's clicks every POLL seconds and call on_tick every TICK. A page
        that stops answering is loaded again (_lost); no error ends this."""
        since = 0.0
        try:
            while not self.dead:
                try:
                    if not self.ready:
                        if str(await self._ask("typeof take")) == "function":
                            self._loaded()
                        elif time.monotonic() - self.since > LOAD_WITHIN:
                            self._lost("it didn't come up")
                        else:
                            await asyncio.sleep(0.1)
                        continue
                    if not self.wanted.get("key"):  # the hint has nothing to click
                        return  # (show() starts this again)
                    if self.showing and not self.showing():
                        await asyncio.sleep(TICK)
                        continue
                    raw = await self._ask("typeof take === 'function' ? take() : null")
                    if raw is None or str(raw) in ("None", "null", ""):
                        self._lost("its page is gone")  # the view started over: an empty page answers null
                        continue
                    items = json.loads(str(raw))
                except asyncio.CancelledError:
                    raise
                except Exception as e:  # the view itself failed, or took too long: the page is taken as gone
                    self._lost(type(e).__name__)
                    await asyncio.sleep(1.0)
                    continue
                if items:
                    self._idle_polls = 0
                else:
                    self._idle_polls += 1
                for item in items:
                    if isinstance(item, list) and len(item) == 3 and all(isinstance(x, str) for x in item):
                        try:
                            self.said(*item)
                        except Exception:
                            if self.log:
                                self.log(traceback.format_exc())
                wait = POLL_IDLE if self._idle_polls >= 20 else POLL
                await asyncio.sleep(wait)
                since += wait
                if since >= TICK and self.on_tick:
                    since = 0.0
                    try:
                        self.on_tick()
                    except Exception:
                        if self.log:
                            self.log(traceback.format_exc())
        finally:  # (the next show() starts it again, unless it gave up)
            self.pumping = False
