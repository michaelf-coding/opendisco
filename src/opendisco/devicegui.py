"""The device tools' windows (desktop only): firmware check and update, the config editor, config
backups (list, compare, restore, upload with a diff first, back up all), reboot, locate, the new
login, Scan from device (also from an address, for a device not in the table), link health
(airMAX: into Details), and the login window they share, which can remember a device's login in
the operating system's credential store. The work itself is opendisco.devicetools, run in worker
threads.

app.py only lists the actions in DEVICE_ACTIONS and calls menu_state(), act(), scan_address() and
back_up_all().
"""
import asyncio
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import webbrowser
from pathlib import Path

import toga
from toga.sources import AccessorColumn
from toga.style import Pack
from toga.style.pack import COLUMN, ROW

from opendisco import (core, credprobe, credstore, devicetools, fullexport, i18n, linkhealth, mainview, savedlogins,
                       sshcommon, terminal, terms, toolframe, util)
from opendisco.devicetools import sshrun  # the system's ssh and scp, or without them the app's own (phonessh)
from opendisco.i18n import N_, _, tr

ACTIONS = ("scan_from", "fw_check", "fw_update", "config", "login", "backup", "backups", "upload", "reboot", "locate",
           "forget_login", "link", "recheck_creds")
_busy: dict = {}  # device key -> what's running on it
_busy_lock = threading.RLock()
_in_use: dict = {}  # downloaded firmware path -> updates using it
_in_use_lock = threading.Lock()
_locating: dict = {}  # device key -> the login its LED was set blinking with
_backup_windows: dict = {}  # MAC -> its open Config backups window
_backup_all = None  # the Back up all configs window, while it's open


def get_busy(key) -> str | None:
    """Thread-safe lookup of the current busy activity for a device key."""
    with _busy_lock:
        return _busy.get(key)


def try_acquire_busy(key, doing: str) -> bool:
    """Atomically claim a device key for an activity; False if another tool already holds it."""
    with _busy_lock:
        if key in _busy:
            return False
        _busy[key] = doing
        return True


def release_busy(key) -> None:
    """Thread-safe release of a device key from _busy."""
    with _busy_lock:
        _busy.pop(key, None)


def busy_snapshot() -> dict:
    """Thread-safe shallow copy of currently busy devices."""
    with _busy_lock:
        return dict(_busy)


def _device_busy_notice(app, d) -> None:
    doing = get_busy(d.key)
    if doing:
        app.status.text = tr("{ip} is {doing}: try again once that's done.", ip=d.ip, doing=_(doing))


ROUTED = ("ssh", "ping", "web", "rescan", "find_http", "find_https", "find_ssh", "all_ports")


def route(app, d) -> list:
    """The devices on the way to d, the nearest to this computer first (Inventory.route)."""
    return app.result.inv.route(d) if app.result else []


def handles(app, d, name: str) -> bool:
    """Whether this module does the action: the device tools, and for a device behind other
    devices, the app's own SSH, ping, web UI and port actions too."""
    return name in ACTIONS or (name in ROUTED and bool(route(app, d)))


def menu_state(app, d, titles: dict) -> dict:
    """{action: (title, enabled)} for the device tools, and for a device behind others, the
    app's own actions that reach it through them."""
    state = {}
    hops = route(app, d)  # (the parentheses stay outside the translations: app.py looks for "(")
    via = f"  ({tr('via {route}', route=' → '.join(h.ip or h.mac for h in hops))})" if hops else ""
    tools = not app.caps["mobile"] and sshrun.available()
    busy = get_busy(d.key)
    has_fw_info = bool(d.info.get("firmware") or d.info.get("platform"))
    is_ubnt = credprobe.is_ubiquiti(d)
    state["fw_check"] = (titles["fw_check"], has_fw_info and not busy)
    for name, action in (("scan_from", "scan"), ("fw_update", "update"), ("config", "edit"), ("login", "login"),
                         ("backup", "backup"), ("upload", "upload"), ("reboot", "reboot"), ("locate", "locate"),
                         ("link", "link")):
        offered, why = devicetools.offers(d, action)
        title = _("Stop locating (LED)") if name == "locate" and d.key in _locating else titles[name]
        if busy:
            title += f"  ({_(busy)})"
        elif not offered:
            title += f"  ({why})"
        elif not tools:
            title += f"  ({_('needs ssh and scp')})"
        if offered and not busy:
            title += via
        state[name] = (title, bool(d.ip) and offered and tools and not busy)
    if not hops and not ssh_here() and not (app.term and app.term.find(d.key, "ssh")):
        state["ssh"] = (titles["ssh"] + f"  ({_('needs ssh')})", False)
    idle = bool(app.result) and not (app.running or app.rescanning or app.finding)
    recheck_title = titles["recheck_creds"] + (via if hops and not busy else "")
    recheck_reach = bool(d.ip) and (tools and all(h.ip for h in hops) if hops else not app.caps["mobile"])
    state["recheck_creds"] = (recheck_title, is_ubnt and recheck_reach and idle and not busy)
    if hops:
        reach = bool(d.ip) and tools and all(h.ip for h in hops)
        for name in ("ssh", "ping", "web"):
            state[name] = (titles[name] + via, reach)
        for name in ("find_http", "find_https", "find_ssh", "all_ports"):
            state[name] = (titles[name] + via, reach and idle)
        state["rescan"] = (titles["rescan"] + "  (" + _("discovery can't travel over SSH") + ")", False)
    if state["scan_from"][1] and not idle:  # it adds to the scan's results
        state["scan_from"] = (titles["scan_from"], False)
    state["forget_login"] = (titles["forget_login"], bool(d.mac and _remembered(app, d)))
    kept = devicetools.backup_count(d.mac) if d.mac else 0
    state["backups"] = (titles["backups"] + (f"  ({tr('{count} kept', count=kept)})" if kept else ""),
                        bool(d.mac and (kept or state["backup"][1])))  # filed by MAC: none without one
    return state


def ssh_here() -> bool:
    """Whether this computer can open SSH sessions: with its ssh, or the app's own SSH client."""
    return devicetools.OWN_SSH or bool(shutil.which("ssh"))


def act(app, d, name: str) -> None:
    flow = {"scan_from": scan_flow, "fw_check": check_flow, "fw_update": update_flow, "config": config_flow,
            "login": login_flow, "backup": backup_flow, "backups": backups_flow, "upload": upload_flow,
            "reboot": reboot_flow, "locate": locate_flow, "link": link_flow, "ssh": routed_ssh, "ping": routed_ping,
            "web": routed_web, "recheck_creds": recheck_flow}.get(name)
    if name in ("find_http", "find_https", "find_ssh", "all_ports"):
        kind = {"find_http": "http", "find_https": "https", "find_ssh": "ssh", "all_ports": "all"}[name]
        flow = lambda app, d: routed_find(app, d, kind)  # noqa: E731
    if flow:
        asyncio.create_task(_guarded(app, d, flow))
    elif name == "forget_login":
        asyncio.create_task(forget_login(app, d))


async def _guarded(app, d, flow):
    try:
        await flow(app, d)
    except Exception as e:  # a bug, not the device: say so rather than fail silently
        app._append_log(traceback.format_exc())
        await app.main_window.dialog(toga.ErrorDialog(_("Something went wrong"), f"{type(e).__name__}: {e}"))


async def _work(fn, *args):
    return await asyncio.get_running_loop().run_in_executor(None, fn, *args)


class _RecheckOpts:
    """A tiny opts stand-in for a credential recheck (not a full scan)."""

    def __init__(self, app):
        self.check_default_login = True  # always try Ubiquiti factory defaults
        self.selected_login_entries = app._selected_saved_login_entries(for_recheck=True)
        self.selected_logins = []  # populated in worker thread to avoid blocking UI on keyring unlock
        self.save_device_credentials = app.settings.get("save_device_credentials", True)
        self.known_hosts = getattr(app, "known_hosts", None)
        self.probe_saved_logins = {}
        # a copy, merged back after: a recheck notes each device's address and logins too
        self.cred_attempts = {m: dict(r) for m, r in getattr(app, "_cred_attempts", {}).items()}


async def recheck_credentials(app, devices, via_map: dict | None = None):
    """Recheck the default/saved login on the given already-scanned devices, off a full rescan.

    Runs the credential probe on just these devices (bypassing the once-per-device memory, so a
    changed password is noticed), then re-diagnoses so FACTORY-LOGIN warnings appear or clear."""
    if app.caps["mobile"]:
        return
    if not app.result or app.running or app.rescanning or app.finding:
        app.status.text = _("Works once the scan has finished.")
        return
    targets = set()
    for d in devices:
        if not d.ip or not credprobe.is_ubiquiti(d):
            continue
        if d.mac and core.valid_mac(d.mac):
            targets.add(core.norm_mac(d.mac))
        elif d.key:
            targets.add(d.key)
    if not targets:
        app.status.text = _("No device to recheck.")
        return
    opts = _RecheckOpts(app)
    checked_copy = set(getattr(app, "_cred_checked", set()))
    saved_creds: list[tuple[str, str, int]] = []
    app.finding = True
    app.start_button.enabled, app.stop_button.enabled = False, True
    if getattr(app, "recheck_button", None) is not None:
        app.recheck_button.enabled = False
    app.spinner.start()
    core.STOP.clear()
    app.status.text = tr("Rechecking credentials on {count} device(s)…", count=len(targets))
    log_cb = lambda m: app._from_worker(app._append_log, m)  # noqa: E731

    def on_saved(mac: str, user: str, port: int) -> None:
        saved_creds.append((mac, user, port))

    def work():
        if opts.selected_login_entries:
            opts.selected_logins = credprobe.load_saved_logins(opts.selected_login_entries, credstore)
        return credprobe.probe_inventory(app.result.inv, opts, log_cb, core.STOP,
                                         checked=checked_copy, targets=targets, via_map=via_map,
                                         on_saved=on_saved)

    try:
        hits = await _work(work)
    finally:
        app.finding = False
        app.start_button.enabled, app.stop_button.enabled = True, False
        if getattr(app, "recheck_button", None) is not None:
            app.recheck_button.enabled = bool(app.result and app.result.devices)
        app.spinner.stop()
    if hasattr(app, "_cred_checked"):
        app._cred_checked.update(checked_copy)
    if isinstance(getattr(app, "_cred_attempts", None), dict):
        app._cred_attempts.update(opts.cred_attempts)
    if saved_creds or opts.probe_saved_logins:
        logins = _logins(app)
        for mac, user, port in saved_creds:
            logins[mac] = {"user": user, "port": port}
        for mac, info in opts.probe_saved_logins.items():
            logins[mac] = dict(info)
    app._persist_cred_checked()
    app._rediagnose()
    if hasattr(app, "_refresh_device"):
        app._refresh_device(settled=True)
    if core.STOP.is_set():
        app.status.text = (tr("Credential recheck stopped ({hits} device(s) accepted a login).", hits=hits) if hits
                           else _("Credential recheck stopped."))
    else:
        app.status.text = (tr("Credential recheck: {hits} device(s) accepted a login.", hits=hits) if hits
                           else _("Credential recheck: no default or saved login worked."))


async def recheck_flow(app, d):
    hops = route(app, d)
    via_map = None
    if hops:
        asked = await ask_route(app, d, tr("Log in to recheck credentials on {ip}.", ip=d.ip), hops_only=True)
        if asked is None:
            return
        if asked:
            via_map = {d.key: asked}
    await recheck_credentials(app, [d], via_map=via_map)


async def recheck_all(app):
    devices = list(app.result.devices) if app.result else []
    direct = [d for d in devices if not route(app, d)]
    routed = [d for d in devices if d.ip and credprobe.is_ubiquiti(d) and route(app, d)]
    if routed:
        app._append_log(tr("Skipping {count} routed device(s) during bulk credential recheck (recheck each one from "
                           "its menu to supply hop logins).", count=len(routed)), False)
    await recheck_credentials(app, direct)


def _label(d) -> str:
    return f"{d.ip}  {d.name or d.model or d.mac or ''}".strip()


def _fill(text: str, width: int) -> str:
    """Labels don't wrap by themselves (Windows' and macOS's alike): each paragraph broken to
    `width` characters, so it stays inside its window."""
    return "\n".join(i18n.fill(part, width) if part.strip() else "" for part in str(text).split("\n"))


# ---------------------------------------------------------------------------
# The frame every tool window is built in (toolframe.py has its words)
# ---------------------------------------------------------------------------
# A header (the device's status dot and name, and under it its model and address), the tool's own
# content, and a footer: the status line on the left, the buttons on the right, the main action
# last. Only the layout: what each window asks, says and does is its own, as before.
MUTED = "#808080"  # a grey that reads on a light window and on a dark one
WARNING = {False: ("#fff4e0", "#4a3200"), True: ("#3a2d12", "#f3e3c3")}  # a callout's band and text, light and dark


def _own(widget, colours=None):
    """A widget whose colours are the frame's own (the grey lines, the warning band): Windows'
    painted dark look, which gives every label and box its colours, leaves these as they are
    (app._paint_tree). colours: {dark: (background, text)} for one whose colours turn with the
    look, set again by the app whenever it does (app._own_colours)."""
    widget.own_colours = colours or True
    return widget


def _header(app, d=None, title: str = "") -> list:
    """The top of a tool window, as widgets: for a device, its status dot and name in bold and,
    under it, its model and address; for a window about no device yet, its title."""
    name, line = (title, "") if d is None else toolframe.header(d)
    heading = toga.Label(name, style=Pack(flex=1, font_weight="bold", font_size=13))
    app._let_shrink(heading)  # a long name is cut short, it doesn't widen the window
    top = [heading]
    if d is not None:
        try:
            image = toga.Image(Path(__file__).parent / "resources" / f"dot-{mainview.dot_level(d)}.png")
            top.insert(0, toga.ImageView(image, style=Pack(width=16, height=16)))
        except Exception:
            pass  # (the name says which device it is)
    head = [toga.Box(style=Pack(direction=ROW, align_items="center", gap=6), children=top)]
    if line:
        under = _own(toga.Label(line, style=Pack(color=MUTED)))
        app._let_shrink(under)
        head.append(under)
    return head


def _label_width(picker, *texts) -> int:
    """The width of a login window's field labels, wide enough for the longest in the app's
    language ("Nombre de usuario" was cut short at the 80 they all had); the Saved login row's
    label, when the window has that row (picker), is given the same, so the fields line up."""
    width = toolframe.label_width([*texts, *([_("Saved login")] if picker else [])])
    if picker:
        picker.label.style.width = width
    return width


def _status(text: str = "") -> toga.Label:
    """A footer's status line: muted, taking the room the buttons leave."""
    return _own(toga.Label(text, style=Pack(flex=1, color=MUTED)))


def _footer(status, buttons) -> toga.Box:
    """The bottom of a tool window: its status line on the left (or nothing), its buttons on the
    right, in the order given: the main action last."""
    return toga.Box(style=Pack(direction=ROW, align_items="center", gap=8),
                    children=[status if status is not None else toga.Box(style=Pack(flex=1)), *buttons])


def _callout(app, text: str, width: int) -> toga.Box:
    """A warning set apart from the rest: on a band of its own, behind a warning sign."""
    band, ink = WARNING[bool(getattr(app, "dark", False))]
    bands = {dark: (pair[0], None) for dark, pair in WARNING.items()}
    inks = {dark: (None, pair[1]) for dark, pair in WARNING.items()}
    return _own(toga.Box(style=Pack(direction=COLUMN, background_color=band), children=[
        _own(toga.Box(style=Pack(direction=ROW, margin=8, gap=8), children=[
            _own(toga.Label("\u26a0", style=Pack(color=ink, font_weight="bold")), inks),
            _own(toga.Label(_fill(text, width), style=Pack(flex=1, color=ink)), inks)]))]), bands)


def _framed(app, size, head: list, body: list, footer: toga.Box, fields: bool = True):
    """A tool window's content: the header, the tool's own content, the footer. fields: the
    content is a column of fields and texts, which scrolls over the footer when the screen is too
    short for the window (app._fit_content); else it has a text area or a list that takes the
    room there is."""
    if fields:
        return app._fit_content(size, [*head, *body, footer])
    return toga.Box(style=Pack(direction=COLUMN, margin=12, gap=8), children=[*head, *body, footer])


# ---------------------------------------------------------------------------
# Logins
# ---------------------------------------------------------------------------

def _logins(app) -> dict:
    return app.settings.setdefault("device_logins", {})  # MAC -> {"user", "port"}; passwords in the store


def _remembered(app, d) -> dict | None:
    return _logins(app).get(d.mac) if d.mac else None


def remembers_logins(app) -> bool:
    """Settings' "Remember working logins" (on unless turned off): every login that works on a
    device is kept for it, by MAC, the password in the credential store and never in a file.
    Factory logins never are."""
    return bool(app.settings.get("save_device_credentials", True))


async def remember_login(app, mac, user: str, password: str, port: int) -> bool:
    """Keep a login that just worked for the device with this MAC, as remembers_logins says.
    True when it was kept; the caller saves the settings."""
    if not (mac and remembers_logins(app)) or (user, password) in devicetools.FACTORY_LOGINS:
        return False
    if not await _work(credstore.available):
        return False
    if await _work(credstore.save, mac, user, password):
        _logins(app)[mac] = {"user": user, "port": port}
        return True
    app.status.text = tr("Logged in, but {store} didn't take the password.", store=credstore.store_name())
    return False


def _login(app, d, user: str, password: str, port: int, via: tuple = ()) -> sshrun.Login:
    return sshrun.Login(d.ip, port, user, password, terminal.host_key_alias(d.mac, d.ip), app.known_hosts, via)


# ---------------------------------------------------------------------------
# Saved logins (Settings): the login windows' Saved login list and what fills a login window
# ---------------------------------------------------------------------------

async def login_to_fill(app, d=None, its_password: bool = True) -> tuple:
    """(username, password, saved login or None) to open a login window with, one rule for them
    all: a device's own remembered login (its password too when its_password); for a device with
    none (or none given), the default saved login; else the last username typed. A device with a
    login of its own never gets the default's, even when its password can't be read. (It asks the
    credential store from a worker thread, so the windows' sync calls after it don't wait.)"""
    can_store = await _work(credstore.available)
    saved = _remembered(app, d) if d is not None else None
    if saved and saved.get("user"):
        password = await _work(credstore.load, d.mac) if its_password and can_store else None
        return saved["user"], password or "", None
    entry = savedlogins.default(app.settings) if can_store else None
    if entry is not None:
        password = await _work(savedlogins.password, entry, credstore)
        if password is not None:
            return entry["user"], password, entry
    return app.settings.get("ssh_user") or "", "", None


class SavedLoginPicker:
    """The Saved login row above a login window's Username (row): choosing a saved login fills the
    username and password boxes with it, once the credential store answers. While it's filling,
    busy() is True and the window shouldn't log in yet; close() when the window closes, so a late
    answer goes nowhere. picked() is the saved login chosen."""

    def __init__(self, app, user_box, password_box, entries, chosen):
        self.app, self.user_box, self.password_box = app, user_box, password_box
        self.filling, self.closed = None, False
        items = [{"title": _("Type it in"), "id": ""}] + [{"title": savedlogins.title(e), "id": e["id"]}
                                                          for e in entries]
        self.selection = toga.Selection(items=items, accessor="title", style=Pack(flex=1))
        if chosen is not None:
            self.selection.value = next((row for row in self.selection.items if row.id == chosen["id"]),
                                        self.selection.items[0])
        self.shown = self.picked()  # what the boxes hold: Type it in clears only what a saved login put there
        self.selection.on_change = self._changed
        self.label = toga.Label(_("Saved login"), style=Pack(width=80))  # (as wide as the window's others: _label_width)
        self.row = toga.Box(style=Pack(direction=ROW, align_items="center", gap=8),
                            children=[self.label, self.selection])

    def picked(self) -> dict | None:
        row = self.selection.value
        return savedlogins.find(self.app.settings, getattr(row, "id", "")) if row is not None else None

    def busy(self) -> bool:
        return self.filling is not None

    def close(self):
        self.closed = True

    def _changed(self, widget, **kwargs):
        entry = self.picked()
        self.filling = None
        if entry is None:
            if self.shown is not None:  # back to typing: not the saved login's password
                self.password_box.value = ""
                self.shown = None
                self.user_box.focus()
            return
        self.filling = entry["id"]
        self.app.loop.create_task(self._fill(entry))

    async def _fill(self, entry):
        password = await _work(savedlogins.password, entry, credstore)
        if self.closed or self.filling != entry["id"]:  # the window closed, or another was chosen
            return
        self.filling, self.shown = None, entry
        self.user_box.value = entry["user"]
        self.password_box.value = password or ""
        if password is None:
            self.app.status.text = tr("{store} has no password for the saved login {label}: type it, or save it "
                                      "again in Settings.", store=credstore.store_name(), label=entry["label"])
        self.password_box.focus()


def saved_login_picker(app, user_box, password_box, chosen: dict | None = None) -> SavedLoginPicker | None:
    """The Saved login list for a login window (its .row goes above Username), or None when no
    login is saved or there's no credential store, so the window shows no empty list. chosen is the
    saved login the boxes hold already. Call login_to_fill first: it asks the store from a worker."""
    entries = savedlogins.entries(app.settings)
    if not entries or not credstore.available():
        return None
    return SavedLoginPicker(app, user_box, password_box, entries, chosen)


def saved_logins_section(app) -> toga.Box:
    """Settings' Saved logins: the list, with Add…, Edit… and Remove. A box to put in Settings
    wherever it goes; it saves settings.json itself."""
    heading = Pack(font_weight="bold", margin_top=6)
    said = toga.Label("", style=Pack(flex=1))
    can_store = []  # [True] once the credential store answers (it can take a while: asked from a worker)

    def rows():
        return [{"label": e["label"], "user": e["user"], "id": e["id"],
                 "default": "✓" if savedlogins.is_default(app.settings, e) else ""}
                for e in savedlogins.entries(app.settings)]

    table = toga.Table(columns=[AccessorColumn(_("Label"), "label"), AccessorColumn(_("Username"), "user"),
                                AccessorColumn(_("Default"), "default")],
                       data=rows(), missing_value="", style=Pack(height=110))

    def refresh():
        table.data = rows()
        edit.enabled = remove.enabled = False
        if hasattr(app, "_refresh_saved_login_dropdown"):
            app._refresh_saved_login_dropdown()

    def entry_of(row) -> dict | None:
        return savedlogins.find(app.settings, getattr(row, "id", None)) if row is not None else None

    def select(widget, **kwargs):
        edit.enabled = remove.enabled = entry_of(table.selection) is not None

    async def open_form(entry):
        done = await _saved_login_window(app, entry)
        if done:
            said.text = _fill(done, 60)
            refresh()

    def edit_row(row):
        entry = entry_of(row)
        if entry is not None and can_store:
            app.loop.create_task(open_form(entry))

    async def forget(widget, **kwargs):
        entry = entry_of(table.selection)
        if entry is None:
            return
        if not await app.main_window.dialog(toga.ConfirmDialog(
                _("Remove saved login"), tr("Remove the saved login {label}? Its password is deleted from {store}.",
                                            label=entry["label"], store=credstore.store_name()))):
            return
        deleted = await _work(savedlogins.forget_password, entry["id"], credstore)
        savedlogins.remove(app.settings, entry["id"])
        app._save_settings()
        said.text = _fill(tr("Removed {label}.", label=entry["label"]) if deleted
                          else tr("Removed {label} from the list, but {store} didn't delete its password: delete "
                                  "it there by hand.", label=entry["label"], store=credstore.store_name()), 60)
        refresh()

    add = toga.Button(_("Add…"), enabled=False, on_press=lambda w, **kw: app.loop.create_task(open_form(None)))
    edit = toga.Button(_("Edit…"), enabled=False, on_press=lambda w, **kw: edit_row(table.selection))
    remove = toga.Button(_("Remove"), enabled=False, on_press=forget)
    table.on_select = select
    table.on_activate = lambda widget, row, **kw: edit_row(row)
    about = toga.Label(app._wrap(tr("Usernames and passwords the login windows offer in their Saved login list, each "
                                    "under a label. The default fills the login fields of a device with no login of "
                                    "its own remembered. Passwords are kept in {store}, never in a file.",
                                    store=credstore.store_name())))

    async def ask_store():
        if await _work(credstore.available):
            can_store.append(True)
            add.enabled = True
        else:
            about.text = app._wrap(_("This computer has no credential store the app can use, so logins can't be "
                                     "saved."))

    app.loop.create_task(ask_store())
    return toga.Box(style=Pack(direction=COLUMN, gap=8), children=[
        toga.Label(_("Saved logins"), style=heading),
        about,
        table,
        toga.Box(style=Pack(direction=ROW, align_items="center", gap=8), children=[said, add, edit, remove])])


async def _saved_login_window(app, entry: dict | None) -> str:
    """Add a saved login (entry None) or change one; what was done, for Settings to say, or ""
    when cancelled. Only the credential store is asked from a worker thread; the settings change
    on this one."""
    answer = app.loop.create_future()
    label_box = toga.TextInput(value=entry["label"] if entry else "", placeholder=_("e.g. Office radios"),
                               style=Pack(flex=1))
    user_box = toga.TextInput(value=entry["user"] if entry else "", placeholder=_("e.g. ubnt or admin"),
                              style=Pack(flex=1))
    hint = _("unchanged") if entry else ""
    first = util.no_password_autofill(toga.PasswordInput(placeholder=hint, style=Pack(flex=1)))
    second = util.no_password_autofill(toga.PasswordInput(placeholder=hint, style=Pack(flex=1)))
    default = toga.Switch(_("Use as the default for every login"),
                          value=savedlogins.is_default(app.settings, entry) if entry
                          else not savedlogins.entries(app.settings))
    trouble = toga.Label("", style=Pack(flex=1))
    working = []

    async def save():
        if working or answer.done():
            return
        label, user = label_box.value.strip(), user_box.value.strip()
        wrong = savedlogins.problem(app.settings, label, user, entry["id"] if entry else None)
        if not wrong and first.value != second.value:
            wrong = _("The two passwords aren't the same.")
        if not wrong and not entry and not first.value:
            wrong = _("A saved login needs a password.")
        if not wrong and entry and savedlogins.find(app.settings, entry["id"]) is None:
            wrong = _("This saved login was removed meanwhile: close this window and add it again.")
        if wrong:
            trouble.text = _fill(wrong, 46)
            return
        entry_id = entry["id"] if entry else savedlogins.new_id()
        if first.value:
            working.append(True)
            cancel_button.enabled = False  # it's saved once the store answers, closed or not
            trouble.text = tr("Saving in {store}…", store=credstore.store_name())
            try:
                stored = await _work(savedlogins.store_password, entry_id, user, first.value, credstore)
            finally:
                working.clear()
                cancel_button.enabled = True
            if not stored:
                trouble.text = _fill(tr("{store} didn't take the password, so nothing was saved.",
                                        store=credstore.store_name()), 46)
                return
        kept = savedlogins.save(app.settings, entry_id, label, user, default.value, new=entry is None)
        if kept is None:  # removed while the store was being asked
            trouble.text = _fill(_("This saved login was removed meanwhile: close this window and add it again."), 46)
            return
        app._save_settings()
        if not answer.done():
            answer.set_result(tr("Saved {label}.", label=kept["label"]))
        window.close()

    def cancel(*args, **kwargs):
        if working:
            return
        if not answer.done():
            answer.set_result("")
        window.close()

    def closing(widget, **kwargs):
        if working:  # stays open until the store has answered
            return False
        if not answer.done():
            answer.set_result("")
        return True

    label_box.on_confirm = lambda widget: user_box.focus()
    user_box.on_confirm = lambda widget: first.focus()
    first.on_confirm = lambda widget: second.focus()
    second.on_confirm = lambda widget: app.loop.create_task(save())
    label = Pack(width=110)
    row = Pack(direction=ROW, align_items="center", gap=8)
    size = (520, 300)
    cancel_button = toga.Button(_("Cancel"), on_press=cancel)
    window = toga.Window(title=_("Edit saved login") if entry else _("Add saved login"), on_close=closing,
                         **app._window_frame(size, resizable=False))
    window.content = app._fit_content(size, [
        toga.Box(style=row, children=[toga.Label(_("Label"), style=label), label_box]),
        toga.Box(style=row, children=[toga.Label(_("Username"), style=label), user_box]),
        toga.Box(style=row, children=[toga.Label(_("Password"), style=label), first]),
        toga.Box(style=row, children=[toga.Label(_("Again"), style=label), second]),
        default,
        toga.Box(style=Pack(direction=ROW, align_items="center", gap=8), children=[
            trouble,
            cancel_button,
            toga.Button(_("Save"), on_press=lambda w: app.loop.create_task(save()))])])
    app._show_over_main(window)
    label_box.focus()
    return await answer


async def ask_route(app, d, purpose: str, hops_only: bool = False):
    """The login for d, through the devices on its route (found_by), each asked for in turn,
    nearest first. A device this computer can reach itself is logged in to directly. With
    hops_only, the logins of the devices on the way only (a tuple; empty when it's direct)."""
    hops = route(app, d)
    tunnels = getattr(app, "tunnel_logins", None) or {}
    # Behind a tunnel, the same address here is another device (a remote site's 192.168.1.20 is
    # not this network's): never reached directly.
    tunneled = any(hop.key in tunnels for hop in hops)
    if hops and not tunneled and await _work(devicetools.answers, d.ip, d.port("ssh"), 2):
        hops = []  # reachable from here after all
    via = ()
    for n, hop in enumerate(hops, 1):
        if hop.key in tunnels and not via:  # the tunnel's own login, kept while the app is open
            via += (tunnels[hop.key],)
            continue
        login = await ask_login(app, hop, i18n.sentences(tr("Device {number} of {total} on the way to {ip}.", number=n,
                                                            total=len(hops), ip=d.ip), purpose), via)
        if not login:
            return None
        via += (login,)
    if hops_only:
        return via
    if hops:
        purpose = i18n.sentences(purpose, tr("Through {route}: each device on the way adds latency.",
                                             route=" → ".join(h.ip for h in hops)))
    return await ask_login(app, d, purpose, via)


async def forget_login(app, d) -> None:
    _logins(app).pop(d.mac, None)
    app._save_settings()
    gone = await _work(credstore.forget, d.mac)
    app.status.text = (tr("Forgot the saved login for {device}.", device=d.ip or d.mac) if gone
                       else tr("Forgot the saved username for {device}; {store} had no password for it.",
                               device=d.ip or d.mac, store=credstore.store_name()))


async def ask_login(app, d, purpose: str, via: tuple = ()) -> sshrun.Login | None:
    """Ask for the username, password and port, then log in once to check them. Remembers or
    forgets the login as the checkbox says, once it has worked. None when cancelled. (The
    credential store is asked from a worker thread: it can wait up to a minute to be unlocked.)"""
    saved = _remembered(app, d)
    await _work(credstore.available)  # (asked once; _login_window reads the answer kept)
    user, password, chosen = await login_to_fill(app, d)
    port = int((saved or {}).get("port") or d.port("ssh"))
    problem = ""
    while True:  # until it works or is cancelled, keeping what was typed
        answer = await _login_window(app, d, purpose, user, password or "", port, problem, chosen)
        if answer is None:
            return None
        user, password, port, chosen = answer
        login = _login(app, d, user, password, port, via)
        app.status.text = tr("Logging in to {where}…", where=login.where)
        try:
            await _work(sshrun.check_login, login)
        except sshrun.SSHError as e:
            app.status.text = str(e)
            problem = str(e)
            continue
        app.status.text = tr("Logged in to {ip} as {user}.", ip=d.ip, user=user)
        await remember_login(app, d.mac, user, password, port)
        app._save_settings()
        await warn_factory_login(app, d, login)
        return login


async def warn_factory_login(app, d, login) -> None:
    """Keep whether a login that just worked on d is a factory one, and say so the first time: the
    device keeps its FACTORY-LOGIN issue until it has a new password."""
    if devicetools.note_login(d, login):
        app._save_settings()
        app._rediagnose()
        if devicetools.is_factory(login):
            await app.main_window.dialog(toga.InfoDialog(
                _("Factory login"), f"{_label(d)}\n\n{core.factory_login_text(login.user, login.password)}"))


async def _login_window(app, d, purpose, user, password, port, problem, chosen=None):
    answer = app.loop.create_future()
    user_box = toga.TextInput(value=user, placeholder=_("e.g. ubnt or admin"), style=Pack(flex=1))
    password_box = util.no_password_autofill(toga.PasswordInput(value=password, style=Pack(flex=1)))
    picker = saved_login_picker(app, user_box, password_box, chosen)
    port_box = toga.TextInput(value=str(port), style=Pack(width=80))
    trouble = _status(_fill(problem, 46))  # the footer's status line: what was wrong with the last try
    can_remember = bool(d.mac) and credstore.available()

    def finish(ok):
        if answer.done():
            return
        if ok:
            text = port_box.value.strip()
            user_val = user_box.value.strip()
            if not user_val:
                trouble.text = _("The device tools need a username.")
                return
            if not sshcommon.valid_user(user_val):
                trouble.text = _fill(_("A username can't have spaces, quotes or line breaks."), 46)
                return
            if not text.isdigit() or not 0 < int(text) < 65536:
                trouble.text = _fill(_("The port is a number from 1 to 65535."), 46)
                return
            if picker and picker.busy():
                trouble.text = _fill(_("Wait a moment: the saved login is still being filled in."), 46)
                return
            answer.set_result((user_val, password_box.value, int(text), picker.picked() if picker else None))
        else:
            answer.set_result(None)
        if picker:
            picker.close()
        window.close()

    def closing(widget, **kwargs):
        if not answer.done():
            answer.set_result(None)
        if picker:
            picker.close()
        return True

    password_box.on_confirm = lambda widget: finish(True)
    user_box.on_confirm = lambda widget: password_box.focus()
    label = Pack(width=_label_width(picker, _("Username"), _("Password"), _("Port")))
    row = Pack(direction=ROW, align_items="center", gap=8)
    note = i18n.sentences(
        _("The password goes only to the device.") if devicetools.OWN_SSH
        else _("The password goes only to ssh and scp."),
        (tr("Remembered logins are kept in {store}, never in a file.", store=credstore.store_name())
         if remembers_logins(app) else "") if can_remember
        else _("This computer has no credential store the app can use, so it isn't remembered."))
    size = (560, 370 if picker else 330)
    window = toga.Window(title=tr("Log in to {ip}", ip=d.ip), on_close=closing,
                         **app._window_frame(size, resizable=False))
    window.content = _framed(app, size, _header(app, d), [
        toga.Label(_fill(purpose, 72)),
        *([picker.row] if picker else []),
        toga.Box(style=row, children=[toga.Label(_("Username"), style=label), user_box]),
        toga.Box(style=row, children=[toga.Label(_("Password"), style=label), password_box]),
        toga.Box(style=row, children=[toga.Label(_("Port"), style=label), port_box]),
        toga.Label(_fill(note, 72))],
        _footer(trouble, [toga.Button(_("Cancel"), on_press=lambda w: finish(False)),
                          toga.Button(_("Log in"), on_press=lambda w: finish(True))]))
    app._show_over_main(window)
    (password_box if user_box.value else user_box).focus()
    cancel_cb = lambda: finish(False)  # noqa: E731
    app.register_dialog_cancel(cancel_cb)  # quitting must not leave it waiting
    try:
        return await answer
    finally:
        app.unregister_dialog_cancel(cancel_cb)


# ---------------------------------------------------------------------------
# Progress
# ---------------------------------------------------------------------------

class Progress:
    """A window showing what a long job is doing: what it's for, a warning where there is one, its
    steps by name where the tool's reports tell them apart (steps: one of toolframe's lists), a
    bar and a log, with the tool's own words in the status line; Cancel while it may. The log's
    lines are also kept by device (d) for the Full Export (fullexport.keep_activity)."""

    def __init__(self, app, title: str, what: str, d=None, steps=None, warning: str = ""):
        self.app, self.d, self.title = app, d, title
        self.stop = threading.Event()
        self.closed = False
        self.said = ""  # the step as it was said, before it was broken into lines
        self.percent = None  # how far along what's said now is, when the tool says
        self.steps, self.at = steps, None  # the named steps, and the one the job is at
        self.list = toga.Label(toolframe.step_lines(steps, None)) if steps else None
        self.step = _status()
        self.bar = toga.ProgressBar(max=100, value=0, style=Pack(flex=1))
        self.log = toga.MultilineTextInput(readonly=True, style=Pack(flex=1, font_family="monospace", font_size=11))
        self.button = toga.Button(_("Cancel"), on_press=self._pressed)
        # (room for the steps' lines and the warning over the log; fitted to the screen like every window)
        size = (640, 400 + (20 * len(steps) + 10 if steps else 0) + (60 if warning else 0))
        self.window = toga.Window(title=title, closable=False, **app._window_frame(size))
        self.window.content = _framed(app, size, _header(app, d, title), [
            *([toga.Label(_fill(what, 84))] if what else []),
            *([_callout(app, warning, 80)] if warning else []),
            *([self.list] if steps else []),
            self.bar, self.log], _footer(self.step, [self.button]), fields=False)
        app._show_over_main(self.window)

    def _pressed(self, widget, **kwargs):
        if self.button.text == _("Cancel"):
            self.stop.set()
            self.button.enabled = False
            self.show(_("Cancelling…"))
        else:
            self.closed = True
            self.window.close()

    def show(self, text: str | None = None, percent: float | None = None) -> None:
        """From any thread."""
        self.app._from_worker(self._show, text, percent)

    def _show(self, text, percent, finished=False, failed=False):
        if text:
            if text.split("…")[0] != self.said.split("…")[0]:
                clean = util.strip_elapsed(text)
                self.log.value += time.strftime("%H:%M:%S  ") + clean + "\n"
                fullexport.keep_activity(self.app, self.d, self.title, clean)
                self.log.scroll_to_bottom()
            self.said, self.percent = text, None
            if self.steps and not finished:
                self.at = toolframe.advance(self.steps, self.at, text)
        if percent is not None:
            self.bar.value = max(0, min(100, percent))
            self.percent = percent
        status = _fill(toolframe.status_text(self.said, self.percent), 70)
        if self.step.text != status:  # (a download's percentages come often: each new text is a new layout)
            self.step.text = status
        if self.steps:
            lines = toolframe.step_lines(self.steps, self.at, finished, failed)
            if self.list.text != lines:
                self.list.text = lines

    def no_cancel(self) -> None:
        self.app._from_worker(setattr, self.button, "enabled", False)

    def finish(self, text: str, failed: bool = False) -> None:
        """The job is over: what came of it in the status line, and the steps marked done, or the
        one it failed at."""
        self._show(text, None, finished=True, failed=failed)
        self.button.text, self.button.enabled = _("Close"), True


# ---------------------------------------------------------------------------
# Scan from a device
# ---------------------------------------------------------------------------

async def scan_flow(app, d):
    """What the device knows of its neighbours, added to the table: its stations (airOS), LLDP
    neighbours and ARP table."""
    result = app.result
    if not result or get_busy(d.key):
        return
    fam = devicetools.family(d)
    login = await ask_route(app, d, _("Log in to read what it sees: its ARP table and LLDP neighbours and the stations "
                                      "associated with it.") if fam == "airos"
                            else _("Log in to read what it sees: its ARP table and LLDP neighbours."))
    if not login:
        return
    if not try_acquire_busy(d.key, N_("scanning")):  # (shown translated; devicetools compares them in English)
        _device_busy_notice(app, d)
        return
    app.spinner.start()
    app.status.text = tr("Reading what {ip} sees…", ip=d.ip)
    try:
        def work():
            return devicetools.parse_scan(devicetools.read_scan(login, fam)), core.local_addresses()

        try:
            sightings, local = await _work(work)
        except sshrun.SSHError as e:
            app.status.text = tr("Scan from {ip}: {error}", ip=d.ip, error=e)
            return
    finally:
        release_busy(d.key)
        app.spinner.stop()
        if hasattr(app, "_refresh_device"):
            app._refresh_device(settled=True)
    if result is not app.result:  # a new scan started meanwhile
        app.status.text = tr("Scan from {ip} finished after a new scan started: start it again.", ip=d.ip)
        return
    seen, new = devicetools.merge_scan(result, d, sightings, local)
    app._show_devices(result.devices)
    _report_scan(app, d, sightings, seen, new)


def _report_scan(app, d, sightings, seen, new):
    """What a scan from a device found, in the log and the status line."""
    counts = ", ".join(f"{_(devicetools.SCAN_HOW[how])} {n}" for how in devicetools.SCAN_HOW
                       if (n := sum(1 for s in sightings if s.how == how)))
    lines = [tr("Scan from {ip} ({name}): {counts}; {count} device(s), {new} new.", ip=d.ip,
                name=d.name or d.model or d.mac, counts=counts or _("nothing listed"), count=len(seen), new=len(new))]
    for dev in seen:
        how = sorted({_(devicetools.SCAN_HOW[s.how]) for s in sightings
                      if (s.mac and dev.mac == core.norm_mac(s.mac)) or (s.ip and s.ip in dev.ips)})
        lines.append(f"  {dev.ip or '-':15} {dev.mac or '-':17} {dev.name or dev.model or dev.vendor or '':24} "
                     f"{', '.join(how)}{'  ' + _('(new)') if dev in new else ''}")
    app._append_log("\n".join(lines))
    app.status.text = lines[0]
    selected = app._selected_device()
    if selected is not None:
        app._show_details(selected)


# ---------------------------------------------------------------------------
# Link health (airMAX)
# ---------------------------------------------------------------------------

async def link_flow(app, d):
    """Read a radio's link health (linkhealth): its own link, and each station's on an access
    point, into Details' Link section, with weak links flagged and said in the Log."""
    if get_busy(d.key):
        return
    login = await ask_route(app, d, _("Log in to read its link health: signal, noise floor, SNR, capacity, airtime "
                                      "and distance, its own and, on an access point, each station's."))
    if not login:
        return
    if not try_acquire_busy(d.key, N_("reading its link")):
        _device_busy_notice(app, d)
        return
    app.spinner.start()
    app.status.text = tr("Reading the link health of {ip}…", ip=d.ip)
    try:
        try:
            reading = await _work(devicetools.read_link, login)
        except (sshrun.SSHError, devicetools.ToolError) as e:
            app.status.text = tr("Link health of {ip}: {error}", ip=d.ip, error=e)
            return
    finally:
        release_busy(d.key)
        app.spinner.stop()
        if hasattr(app, "_refresh_device"):
            app._refresh_device(settled=True)
    linkhealth.keep(d, reading)
    app._rediagnose()  # its issues, in the list and Details (at the end of a scan that's running)
    if app._selected_device() is d:
        app._show_details(d, front=True)  # (the device pane opens if it was hidden)
    found = [f"  [{tag}] {msg}" for _lvl, tag, msg in linkhealth.issues(d)]
    app._append_log("\n".join([linkhealth.summary(d)] + found), status=False)
    app.status.text = linkhealth.summary(d)


# ---------------------------------------------------------------------------
# Reaching a device through others: SSH, ping, web UI, ports
# ---------------------------------------------------------------------------

def _through(hops) -> str:
    return " → ".join(h.ip for h in hops)


async def routed_ssh(app, d):
    session = app.term.find(d.key, "ssh")
    if session:
        app._show_terminal(session)
        return
    login = await ask_route(app, d, _("Log in for an SSH session."))
    if not login:
        return
    title = tr("{ip}  SSH {user}@ via {route}  {name}", ip=d.ip, user=login.user,
               route=sshrun.route_text(login) or _("direct"), name=d.name or d.model or "").rstrip()
    if not login.via:
        title = tr("{ip}  SSH {user}@port {port}  {name}", ip=d.ip, user=login.user, port=login.port,
                   name=d.name or d.model or "").rstrip()
    if devicetools.OWN_SSH:  # (it goes through the last hop's own client by itself where it must)
        app._show_terminal(app.term.open_own(d.key, "ssh", title, login))
        return
    if login.nested:  # a device on the way doesn't forward: a session on the last hop's own client
        argv = sshrun.ssh_command(sshrun.last_hop(login), sshrun.nested_command(login, None), "-tt")
    else:
        argv = sshrun.ssh_command(login, None)
    app._show_terminal(app.term.open(d.key, "ssh", title, argv, login.passwords))


async def routed_ping(app, d):
    if not d.ip or not core._usable_ip(d.ip):
        return
    session = app.term.find(d.key, "ping")
    if session:
        if not session.alive:
            session.type(b"\r")
        app._show_terminal(session)
        return
    hops = await ask_route(app, d, tr("Log in to ping {ip} from the device before it.", ip=d.ip), hops_only=True)
    if hops is None:
        return
    if not hops:  # reachable from here
        app._open_ping(d)
        return
    last = hops[-1]  # the last device on the way, its login already through the ones before it
    title = tr("{ip}  ping from {via}  {name}", ip=d.ip, via=last.ip, name=d.name or d.model or "").rstrip()
    quoted_ip = shlex.quote(d.ip)
    if devicetools.OWN_SSH:
        app._show_terminal(app.term.open_own(d.key, "ping", title, last, command=f"ping {quoted_ip}"))
        return
    app._show_terminal(app.term.open(d.key, "ping", title, sshrun.ssh_command(last, f"ping {quoted_ip}", "-tt"),
                                     last.passwords))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def routed_web(app, d):
    """The web UI through a local port forward from the last device on the way: the browser
    opens 127.0.0.1, and the forward runs as a Terminal session until it's closed."""
    if not d.ip or not core._usable_ip(d.ip):
        return
    url = urllib.parse.urlsplit(core.web_url(d, fallback=True))
    port = url.port or (443 if url.scheme == "https" else 80)
    session = app.term.find(d.key, "web")
    if session and session.alive:
        webbrowser.open(session.url)
        app.status.text = tr("Opened {url} (forwarded to {ip}:{port}).", url=session.url, ip=d.ip, port=port)
        return
    hops = await ask_route(app, d, tr("Log in to forward {ip}'s web UI to this computer.", ip=d.ip),
                           hops_only=True)
    if hops is None:
        return
    if not hops:
        webbrowser.open(url.geturl())
        app.status.text = tr("Opened {url}", url=url.geturl())
        return
    last, local = hops[-1], _free_port()
    quoted_ip = shlex.quote(d.ip)
    if not any(kind in ("https", "http") for kind in d.services.values()):
        # This computer can't check its ports: the device before it looks for a web server.
        candidates = list(dict.fromkeys([port, 443, 80, 8443, 8080]))
        try:
            out = (await _work(lambda: sshrun.run(last, "for p in " + " ".join(map(str, candidates)) +
                                                  f"; do nc -z -w1 {quoted_ip} $p 2>/dev/null && echo $p && break; done"))).out
        except sshrun.SSHError as e:
            app.status.text = tr("Web UI of {ip}: {error}", ip=d.ip, error=e)
            return
        found = next((int(p) for p in out.split() if p.isdigit()), None)
        if found and found != port:
            port, url = found, urllib.parse.urlsplit(f"{'http' if found in (80, 8080) else 'https'}://{d.ip}:{found}/")
    target = f"{url.scheme}://127.0.0.1:{local}/"
    title = tr("{ip}  web UI via {route}  {url}", ip=d.ip, route=_through(hops), url=target)
    if devicetools.OWN_SSH:
        session = app.term.open_own(d.key, "web", title, last, forward=(local, d.ip, port))
    else:
        argv = sshrun.ssh_command(last, None, "-N", "-L", f"127.0.0.1:{local}:{d.ip}:{port}")
        session = app.term.open(d.key, "web", title, argv, last.passwords)
    session.url = target
    app.status.text = tr("Forwarding {url} to {ip}:{port} through {route}…", url=target, ip=d.ip, port=port,
                         route=_through(hops))
    if await _work(_wait_local, local, 30):
        webbrowser.open(target)
        app.status.text = tr("Opened {url}: forwarded to {ip}:{port} through {route} for as long as its session stays "
                             "open in the Terminal tab. Each device on the way adds latency.", url=target, ip=d.ip,
                             port=port, route=_through(hops))
    else:
        app._show_terminal(session)
        app.status.text = tr("The forward to {ip}:{port} didn't start: its session in the Terminal tab says why.",
                             ip=d.ip, port=port)


def _wait_local(port: int, within: float) -> bool:
    start = time.monotonic()
    while time.monotonic() - start < within:
        if devicetools.answers("127.0.0.1", port, 1):
            return True
        time.sleep(0.5)
    return False


async def routed_find(app, d, kind: str):
    """A port search run on the last device on the way, with its nc: every connection through
    an SSH forward is a channel of its own, far too slow for 65,535 ports from here."""
    if not d.ip or not core._usable_ip(d.ip):
        return
    if not (app.settings.get("skip_port_warning") or app.port_warning_accepted or await app._port_warning(d)):
        return
    hops = await ask_route(app, d, tr("Log in to search {ip}'s ports from the device before it.", ip=d.ip),
                           hops_only=True)
    if hops is None:
        return
    if not hops:
        app._find(d, kind)
        return
    if app.running or app.rescanning or app.finding or not app.result:  # (started while it asked)
        app.status.text = _("Works once the scan has finished.")
        return
    last, result = hops[-1], app.result
    quoted_ip = shlex.quote(d.ip)
    name = _(core.SERVICE_NAMES[kind])  # ("services"; protocol names stay)
    ports = core.search_order(kind, result.devices if result else ())
    app.finding = True
    app.start_button.enabled, app.stop_button.enabled = False, True
    app.spinner.start()
    core.STOP.clear()

    def work():
        if sshrun.run(last, f"nc -z -w1 127.0.0.1 {last.port}").code:
            raise devicetools.ToolError(tr("{via} has no nc that can check ports (nc -z), so {ip}'s ports can't be "
                                           "searched from it.", via=last.ip, ip=d.ip))
        found = {}
        for start in range(0, len(ports), 600):
            if core.STOP.is_set():
                break
            chunk = " ".join(map(str, ports[start:start + 600]))
            try:  # (Stop ends the chunk too: one can take ten minutes)
                out = sshrun.run(last, f"for p in {chunk}; do nc -z -w1 {quoted_ip} $p 2>/dev/null && echo $p; done",
                                 timeout=900, stop=core.STOP).out
            except sshrun.SSHError as e:
                if e.kind == "cancelled":
                    break
                raise
            for port in (int(p) for p in out.split() if p.isdigit()):
                banner = sshrun.run(last, f"printf 'HEAD / HTTP/1.0\\r\\n\\r\\n' | nc -w2 {quoted_ip} {port} 2>/dev/null "
                                          "| head -c 80").out
                found[port] = ("ssh" if banner.startswith("SSH-") else "http" if banner.startswith("HTTP/")
                               else kind if kind != "all" and port in core.SEARCH_FIRST.get(kind, ()) else "open")
            done = min(start + 600, len(ports))
            app._from_worker(setattr, app.status, "text",
                             tr("{ip} (from {via}): checked {done:,} of {total:,} TCP ports for {service}, {open} "
                                "open…", ip=d.ip, via=last.ip, done=done, total=len(ports), service=name,
                                open=len(found)))
            if kind != "all" and any(k == kind for k in found.values()):
                break
        return found

    error, found = None, {}
    try:
        found = await _work(work)
    except (devicetools.ToolError, sshrun.SSHError) as e:
        error = str(e)
    finally:
        app.finding = False
        if not app.running:  # (a scan started meanwhile keeps its Stop)
            app.spinner.stop()
            app.start_button.enabled, app.stop_button.enabled = True, False
    if error:
        app.status.text = tr("Port search on {ip}: {error}", ip=d.ip, error=error)
        return
    d.ports = sorted(set(d.ports or []) | set(found))
    for port, what in found.items():
        d.services.setdefault(port, what)
    if result is app.result:
        app._show_devices(result.devices)
        if app._selected_device() is d:
            app._show_details(d)
    listed = ", ".join(f"{p} {k}" for p, k in sorted(found.items())) or _("none")
    app.status.text = tr("{ip}, checked from {via}: open TCP ports {ports}.", ip=d.ip, via=last.ip, ports=listed)


# ---------------------------------------------------------------------------
# Firmware
# ---------------------------------------------------------------------------

async def _check(app, d) -> devicetools.Check | None:
    app.status.text = tr("Asking Ubiquiti's firmware server about {device}…", device=d.ip or d.mac)
    try:
        check = await _work(devicetools.check_firmware, d)
    except devicetools.ToolError as e:
        app.status.text = str(e)
        await app.main_window.dialog(toga.ErrorDialog(_("Firmware check"), str(e)))
        return None
    app.status.text = devicetools.summary(d, check).split("\n")[0]
    return check


async def check_flow(app, d):
    check = await _check(app, d)
    if check is None:
        return
    text = devicetools.summary(d, check)
    title = tr("Firmware of {device}", device=_label(d))
    can = (check.newer and devicetools.offers(d, "update")[0] and not devicetools.fits(d, check.release)
           and bool(d.ip) and sshrun.available() and not get_busy(d.key))
    if can and await app.main_window.dialog(toga.QuestionDialog(title, text + "\n\n" + _("Update it now?"))):
        await update_flow(app, d, check)
    elif not can:
        await app.main_window.dialog(toga.InfoDialog(title, text))


async def update_flow(app, d, check=None):
    if get_busy(d.key):
        return
    check = check or await _check(app, d)
    if check is None:
        return
    if not check.newer:
        await app.main_window.dialog(toga.InfoDialog(tr("Firmware of {device}", device=_label(d)),
                                                     devicetools.summary(d, check)))
        return
    why = devicetools.fits(d, check.release)
    if why:
        await app.main_window.dialog(toga.ErrorDialog(_("Firmware update"), why))
        return
    if not try_acquire_busy(d.key, N_("updating")):
        _device_busy_notice(app, d)
        return
    try:
        login = await ask_route(app, d, tr("Log in to install firmware {version}.", version=check.latest))
        if not login:
            return
        family = devicetools.FAMILY_NAMES[devicetools.family(d)]
        message = tr("Install {family} firmware {version} on {device}? It runs {current} now.\n\nThe app downloads it "
                     "from Ubiquiti ({size}), checks it, copies it to the device and starts the installation. The "
                     "device restarts to install it and is offline for a few minutes: don't unplug it or turn it off "
                     "until it's back.", family=family, version=check.latest, device=_label(d), current=check.current,
                     size=devicetools.fmt_size(check.size))
        if devicetools.family(d) == "edgeos":
            app.status.text = tr("Reading the firmware images of {ip}…", ip=d.ip)
            try:
                note = await _work(devicetools.edgeos_update_note, login, check.latest)
            except (devicetools.ToolError, sshrun.SSHError) as e:
                app.status.text = tr("Firmware update of {ip}: {error}", ip=d.ip, error=e)
                await app.main_window.dialog(toga.ErrorDialog(_("Firmware update"), str(e)))
                return
            message = tr("Install EdgeOS firmware {version} on {device}? It runs {current} now.\n\nThe app downloads "
                         "it from Ubiquiti ({size}), checks it, copies it to the router and adds it with EdgeOS's add "
                         "system image. Once EdgeOS lists it as the image it boots, the app restarts the router, which "
                         "is offline for a few minutes: don't unplug it or turn it off until it's back.",
                         version=check.latest, device=_label(d), current=check.current,
                         size=devicetools.fmt_size(check.size)) + f"\n\n{note}"
        if devicetools.family(d) in ("unifi", "unifi-os"):
            message += "\n\n" + _("Ubiquiti's help center describes updating over SSH as a last resort, for when the "
                                  "UniFi app can't update the device.")
        # (the paragraph that says what happens to the device, for the progress window's warning)
        warning = message.split("\n\n")[1] if message.count("\n\n") else ""
        message += "\n\n" + terms.risk("firmware")
        if not await app.main_window.dialog(toga.QuestionDialog(_("Install firmware?"), message)):
            return
        await _install(app, d, check, login, warning)
    finally:
        release_busy(d.key)
        if hasattr(app, "_refresh_device"):
            app._refresh_device(settled=True)


def _acquire_firmware(release, folder: Path, stop=None, progress=None) -> Path:
    """Download/verify a firmware release and atomically increment its in-use refcount."""
    path = devicetools.download_release(release, folder, stop=stop, progress=progress)
    with _in_use_lock:
        if path.is_file():
            _in_use[path] = _in_use.get(path, 0) + 1
            return path
    # Narrow window where another worker finished and unlinked the shared file right before we locked
    path = devicetools.download_release(release, folder, stop=stop, progress=progress)
    with _in_use_lock:
        _in_use[path] = _in_use.get(path, 0) + 1
        return path


async def _install(app, d, check, login, warning=""):
    what = f"{check.current} → {check.latest}" + (" " + tr("(released {date})", date=check.date) if check.date else "")
    progress = Progress(app, tr("Firmware update: {ip}", ip=d.ip), what, d, toolframe.FIRMWARE, warning)
    folder = Path(app.paths.cache) / "firmware"
    outcome = {}

    def work():
        path = None
        try:
            progress.show(tr("Downloading firmware {version} from Ubiquiti…", version=check.latest), 0)
            path = _acquire_firmware(
                check.release, folder, stop=progress.stop,
                progress=lambda done, total: progress.show(None, 100 * done / total if total else None))
            progress.show(tr("Downloaded and checked (SHA-256 {checksum}…).",
                             checksum=check.release["sha256_checksum"][:16]), 100)

            def report(text, percent):
                if text and (text in map(_, devicetools.INSTALL_STARTS)):
                    progress.no_cancel()
                progress.show(text, percent)

            outcome["offline"] = devicetools.install_firmware(d, login, path, report, stop=progress.stop,
                                                              version=check.latest)
        except (devicetools.ToolError, sshrun.SSHError) as e:
            outcome["error"] = str(e)
        except Exception as e:
            outcome["error"] = f"{type(e).__name__}: {e}"
            app._from_worker(app._append_log, traceback.format_exc())
        finally:
            if path is not None:
                with _in_use_lock:
                    count = _in_use.get(path, 0) - 1
                    if count <= 0:
                        _in_use.pop(path, None)
                        if "offline" in outcome:
                            path.unlink(missing_ok=True)  # installed: no need to keep it
                    else:
                        _in_use[path] = count

    await _work(work)
    if "error" in outcome:
        text = outcome["error"]
        if progress.stop.is_set() and ("Cancelled" in text or _("Cancelled.") in text):  # (ToolError's, translated)
            text = _("Cancelled. Nothing was installed.")
        progress.finish(text, failed=True)
        app.status.text = tr("Firmware update of {ip}: {error}", ip=d.ip, error=text)
        return
    text = tr("Back after {seconds:.0f} s.", seconds=outcome["offline"])
    progress.finish(i18n.sentences(text, _("Reading its firmware again…")))
    now = await _reread(app, d)
    wrong = False
    if now is None:
        text = i18n.sentences(text, _("Rescan it to see the version it runs."))
    elif devicetools.version_key(now) == devicetools.version_key(check.latest):
        text = i18n.sentences(tr("Updated: it runs {version}.", version=now), text)
    else:
        wrong = True  # (it restarted, but on another version: the steps don't say it all went well)
        text = i18n.sentences(tr("It's back, but reports firmware {version}, not {latest}.",
                                 version=now or _("unknown"), latest=check.latest), text)
    progress.finish(text, failed=wrong)
    app.status.text = f"{d.ip}: {text}"


async def _reread(app, d) -> str | None:
    """Rescan the device for the firmware it reports now; None when a scan is busy or it didn't answer."""
    found = await app.reread(d)
    return devicetools.device_version(found[0]) if found and found[1] else None


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

async def config_flow(app, d):
    kind = devicetools.config_kind(d)
    login = await ask_route(app, d, tr("Log in to read its configuration ({file}).",
                                       file=devicetools.CONFIG_FILES.get(kind, _("its config"))))
    if not login:
        return
    app.status.text = tr("Reading the config of {ip}…", ip=d.ip)
    try:
        text, pending = await _work(devicetools.read_device_config, login, kind)
        tools = await _work(devicetools.config_tools, login, kind)
    except (sshrun.SSHError, devicetools.ToolError) as e:
        app.status.text = str(e)
        await app.main_window.dialog(toga.ErrorDialog(_("Config"), str(e)))
        return
    app.status.text = tr("Read the config of {ip}.", ip=d.ip)
    ConfigEditor(app, d, login, text, pending, kind, tools)


# Each kind of config's note, filled in with its file and the device's address (translated where it's shown)
ABOUT_CONFIG = {
    "airos": N_("{file} on {ip}: airOS's whole configuration, one setting per line.\nSave writes it to flash: it "
                "takes effect at the next reboot. Apply saves it and applies it now, the way the web UI's Apply does: "
                "the device restarts only what the changes affect, and the connection to it can drop for a moment."),
    "isp": N_("{file} on {ip}: its whole configuration, one setting per line.\nSave writes it to flash: it takes "
              "effect at the next reboot. Apply saves it and applies it now, the way the web UI's Apply does: the "
              "device restarts only what the changes affect, and the connection to it can drop for a moment."),
    "edgeos": N_("{file} on {ip}: EdgeOS's boot config (what it loads when it starts; changes committed since "
                 "without saving aren't in it).\nSave checks that EdgeOS reads it and makes it the boot config: it "
                 "takes effect at the next reboot. Apply loads it, commits and saves it, as configure; load; commit; "
                 "save do: EdgeOS restarts what the changes affect, and the connection can drop for a moment."),
}


class ConfigEditor:
    def __init__(self, app, d, login, text, pending, kind="airos", tools=None):
        self.app, self.d, self.login, self.kind = app, d, login, kind
        self.tools = tools or {"save": True, "apply": True, "why": ""}
        self.saved = text  # as the device has it
        self._force_close = False
        self._asking_close = False
        self.box = toga.MultilineTextInput(value=text, style=Pack(flex=1, font_family="monospace", font_size=11))
        self.state = _status()
        self.save_button = toga.Button(_("Save"), on_press=self.save)
        self.apply_button = toga.Button(_("Apply"), on_press=self.apply)
        self.buttons = [toga.Button(_("Reload"), on_press=self.reload), self.save_button, self.apply_button]
        about = _(ABOUT_CONFIG[kind]).format(file=devicetools.CONFIG_FILES.get(kind, _("its config")), ip=d.ip)
        if d.mac:
            about = i18n.sentences(about, _("Before writing, the app keeps the config it read as a backup (Config "
                                            "backups…)."))
        size = (900, 680)
        self.window = toga.Window(title=tr("Config: {device}", device=_label(d)), on_close=self.closing,
                                  **app._window_frame(size))
        self.window.content = _framed(app, size, _header(app, d), [toga.Label(_fill(about, 118)), self.box], _footer(
            self.state, [*self.buttons, toga.Button(_("Close"), on_press=lambda w: self.closing(w) and self.window.close())]),  # (asks about edits)
            fields=False)
        self._pending(pending)
        self._enable(True)
        app._show_over_main(self.window)

    def _pending(self, pending):
        self.state.text = _fill(_("It has changes that aren't applied yet (made in its web UI, or saved without "
                                  "applying).") if pending else self.tools["why"], 64)

    def _enable(self, on: bool):
        for button in self.buttons:
            button.enabled = on
        self.save_button.enabled = on and self.tools["save"]
        self.apply_button.enabled = on and self.tools["apply"]

    def closing(self, widget, **kwargs):
        if self._force_close or getattr(self.window, "_demo_force_close", False):
            return True
        if self.box.value.replace("\r", "") == self.saved.replace("\r", ""):
            return True
        if not self._asking_close:
            self._asking_close = True
            asyncio.create_task(self._close_unsaved())
        return False

    async def _close_unsaved(self):
        try:
            if await self.window.dialog(toga.QuestionDialog(_("Discard the changes?"),
                                                            _("The edits haven't been saved to the device."))):
                self._force_close = True
                self.window.close()
        finally:
            self._asking_close = False

    async def reload(self, widget, **kwargs):
        self._enable(False)
        self.state.text = _("Reading…")
        try:
            text, pending = await _work(devicetools.read_device_config, self.login, self.kind)
        except (sshrun.SSHError, devicetools.ToolError) as e:
            self.state.text = _fill(e, 64)
        else:
            self.saved = self.box.value = text
            self._pending(pending)
        self._enable(True)

    async def save(self, widget, **kwargs):
        await self._write(False)

    async def apply(self, widget, **kwargs):
        await self._write(True)

    async def _write(self, apply: bool):
        text = self.box.value
        problems = devicetools.config_problems(text, self.kind)
        if problems:
            heading = (_("EdgeOS wouldn't read it:") if self.kind == "edgeos"
                       else _("airOS reads only key=value lines. These aren't:")) + "\n"
            await self.window.dialog(toga.ErrorDialog(_("Not a config"), heading + "\n".join(problems[:10])))
            return
        changed = devicetools.lines_changed(self.saved, text)
        edgeos, device = self.kind == "edgeos", _label(self.d)
        what = (tr("Apply the config on {device}?", device=device) if apply
                else tr("Save the config to its boot config on {device}?", device=device) if edgeos
                else tr("Save the config to flash on {device}?", device=device))
        detail = i18n.sentences(
            tr("{count} line(s) changed.", count=changed) if changed else _("Nothing changed in the editor."),
            (_("It's applied now and saved to its boot config; the device restarts what the changes affect.") if edgeos
             else _("It's applied now and saved to flash; the device restarts what the changes affect.")) if apply
            else _("It takes effect at the next reboot.")) + "\n\n" + terms.risk("apply" if apply else "save")
        if not await self.window.dialog(toga.QuestionDialog(what, detail)):
            return
        self._enable(False)
        self.state.text = _("Applying…") if apply else _("Saving…")
        say = lambda m: self.app._from_worker(setattr, self.state, "text", _fill(m, 64))  # noqa: E731

        def work():
            if self.d.mac:  # what it had, kept before it's replaced
                devicetools.save_backup(self.d, self.saved, self.kind, N_("before edit"))  # (shown translated)
                self.app._from_worker(_refresh_backups, self.d)
            return devicetools.push_config(self.login, self.kind, text, apply, report=say)

        try:
            message = await _work(work)
        except devicetools.LostConnection as e:  # what it means for the device, as far as it's known
            self.state.text = _fill(e, 64)
            self.app.status.text = f"{self.d.ip}: {e}"
            await self.window.dialog(toga.ErrorDialog(_("Connection lost"), str(e)))
        except (devicetools.ToolError, sshrun.SSHError, OSError) as e:
            self.state.text = _fill(e, 64)
        else:
            self.saved = text
            self.state.text = _fill(message, 64)
            self.app.status.text = f"{self.d.ip}: {message}"
        self._enable(True)


# ---------------------------------------------------------------------------
# A new login
# ---------------------------------------------------------------------------

async def login_flow(app, d):
    if get_busy(d.key):
        return
    login = await ask_route(app, d, _("Log in with its current username and password first."))
    if not login:
        return
    kind = devicetools.config_kind(d)  # "airos" or "edgeos"
    if not login.password and kind == "airos":
        await app.main_window.dialog(toga.ErrorDialog(
            _("Change login"), _("Changing the login needs the current password (an SSH key isn't enough): the app "
                                 "checks it against the device's stored hash before writing a new one.")))
        return
    if not try_acquire_busy(d.key, N_("changing login")):
        _device_busy_notice(app, d)
        return
    try:
        app.status.text = tr("Reading the config of {ip}…", ip=d.ip)
        try:
            if kind == "edgeos":
                text, _pending = await _work(devicetools.read_device_config, login, kind)
                pending = await _work(devicetools.edgeos_unsaved, login)
            else:
                text, pending = await _work(devicetools.read_config, login)
        except (sshrun.SSHError, devicetools.ToolError) as e:
            await app.main_window.dialog(toga.ErrorDialog(_("Change login"), str(e)))
            return
        answer = await _new_login_window(app, d, login, text)
        if not answer:
            return
        new_text, new_user, new_password, scheme = answer
        same, names = new_user == login.user, {"device": _label(d), "user": login.user, "new_user": new_user}
        if kind == "edgeos":
            message = (tr("Change the password of {user} on {device}? EdgeOS commits it right away and saves it to "
                          "its boot config; the old password stops working.", **names) if same
                       else tr("Change the login of {device} from {user} to {new_user} with the new password? EdgeOS "
                               "commits it right away and saves it to its boot config; the old login stops working.",
                               **names))
            if new_user != login.user:
                message += "\n\n" + tr("As Ubiquiti's help center does it, {new_user} is made first, with {user}'s "
                                       "level and settings, and the app logs in with it; only then is {user} deleted, "
                                       "logged in as {new_user}.", **names)
            message += "\n\n" + _("EdgeOS hashes the password itself and stores it so, never as plain text.")
            if pending:
                message += "\n\n" + _("Its config also has changes that are committed but not saved (in its CLI): "
                                      "saving the new login saves them too.")
        else:
            message = (tr("Change the password of {user} on {device}? It's applied right away and saved to flash; the "
                          "old login stops working.", **names) if same
                       else tr("Change the login of {device} from {user} to {new_user} with the new password? It's "
                               "applied right away and saved to flash; the old login stops working.", **names))
            message += "\n\n" + tr("The password is stored on the device as an {scheme} hash, the format it uses now.",
                                   scheme=scheme)
            if pending:
                message += "\n\n" + _("Its config also has changes that aren't applied yet (made in its web UI, or "
                                      "saved without applying): they're applied with it.")
        message += "\n\n" + terms.risk("login")
        if not await app.main_window.dialog(toga.QuestionDialog(_("Change login?"), message)):
            return
        new = sshrun.Login(login.ip, login.port, new_user, new_password, login.alias, login.known_hosts,
                           login.via, login.nested)
        progress = Progress(app, tr("Changing login: {ip}", ip=d.ip), f"{login.user} → {new_user}", d,
                            toolframe.NEW_LOGIN_RENAMED if kind == "edgeos" and new_user != login.user
                            else toolframe.NEW_LOGIN)
        progress.no_cancel()
        outcome = {}

        def work():
            try:
                if d.mac:  # what it had, kept before it's replaced
                    devicetools.save_backup(d, text, kind, N_("before login change"))
                    app._from_worker(_refresh_backups, d)
                if kind == "edgeos":  # new_text: the steps; it logs in with the new login itself
                    outcome["said"] = devicetools.change_edgeos_login(login, new, new_text, report=progress.show)
                    return
                outcome["said"] = devicetools.write_config(login, new_text, True, report=progress.show,
                                                           new_login=new)
                progress.show(_("Logging in with the new login…"))
                sshrun.check_login(new)
            except (devicetools.ToolError, sshrun.SSHError, OSError) as e:
                outcome["error"] = str(e)

        await _work(work)
        if "error" in outcome:
            progress.finish(outcome["error"] + "\n" + _("If the device no longer takes either login, its web UI or a "
                                                        "reset to factory defaults gets it back."), failed=True)
            return
        if _remembered(app, d):
            if await _work(credstore.save, d.mac, new_user, new_password):
                _logins(app)[d.mac] = {"user": new_user, "port": login.port}
                app._save_settings()
            else:
                app._append_log(tr("Couldn't update the saved password for {ip} in {store}.",
                                   ip=d.ip, store=credstore.store_name()), False)
        devicetools.forget_factory_login(d)
        app._save_settings()
        app._rediagnose()
        progress.finish(i18n.sentences(tr("Done: {ip} takes the new login ({user}).", ip=d.ip, user=new_user),
                                       outcome["said"]) if kind == "edgeos"
                        else tr("Done: {ip} takes the new login ({user}), applied and saved to flash.", ip=d.ip,
                                user=new_user))
        app.status.text = tr("{ip}: the login is now {user}.", ip=d.ip, user=new_user)
    finally:
        release_busy(d.key)
        if hasattr(app, "_refresh_device"):
            app._refresh_device(settled=True)


async def _new_login_window(app, d, login, text):
    answer = app.loop.create_future()
    user_box = toga.TextInput(value=login.user, style=Pack(flex=1))
    first = util.no_password_autofill(toga.PasswordInput(style=Pack(flex=1)))
    second = util.no_password_autofill(toga.PasswordInput(style=Pack(flex=1)))
    trouble = _status()  # the footer's status line: what's wrong with what was typed

    def finish(ok):
        if answer.done():
            return
        if ok:
            if first.value != second.value:
                trouble.text = _("The two passwords differ.")
                return
            user_val = user_box.value.strip()
            if user_val and not sshcommon.valid_user(user_val):
                trouble.text = _fill(_("A username can't have spaces, quotes or line breaks."), 52)
                return
            try:
                new_text, scheme = devicetools.new_login(d, login, text, user_val, first.value)
            except devicetools.ToolError as e:
                trouble.text = _fill(e, 52)
                return
            answer.set_result((new_text, user_val, first.value, scheme))
        else:
            answer.set_result(None)
        window.close()

    def closing(widget, **kwargs):
        if not answer.done():
            answer.set_result(None)
        return True

    second.on_confirm = lambda widget: finish(True)
    first.on_confirm = lambda widget: second.focus()
    label = Pack(width=120)
    row = Pack(direction=ROW, align_items="center", gap=8)
    size = (600, 320)
    window = toga.Window(title=tr("New login: {ip}", ip=d.ip), on_close=closing,
                         **app._window_frame(size, resizable=False))
    window.content = _framed(app, size, _header(app, d), [
        toga.Label(_fill(devicetools.new_login_note(d), 76)),
        toga.Box(style=row, children=[toga.Label(_("Username"), style=label), user_box]),
        toga.Box(style=row, children=[toga.Label(_("New password"), style=label), first]),
        toga.Box(style=row, children=[toga.Label(_("Again"), style=label), second])],
        _footer(trouble, [toga.Button(_("Cancel"), on_press=lambda w: finish(False)),
                          toga.Button(_("Change"), on_press=lambda w: finish(True))]))
    app._show_over_main(window)
    first.focus()
    cancel_cb = lambda: finish(False)  # noqa: E731
    app.register_dialog_cancel(cancel_cb)
    try:
        return await answer
    finally:
        app.unregister_dialog_cancel(cancel_cb)


# ---------------------------------------------------------------------------
# Config backups
# ---------------------------------------------------------------------------

async def backup_flow(app, d):
    """Read the device's config and keep it in its backups folder."""
    if get_busy(d.key):
        return
    kind = devicetools.config_kind(d)
    login = await ask_route(app, d, tr("Log in to back up its config ({file}).",
                                       file=devicetools.CONFIG_FILES.get(kind, _("its config"))))
    if not login:
        return
    if not try_acquire_busy(d.key, N_("backing up")):
        _device_busy_notice(app, d)
        return
    app.spinner.start()
    app.status.text = tr("Reading the config of {ip}…", ip=d.ip)
    try:
        def work():
            text, _pending = devicetools.read_device_config(login, kind)
            return devicetools.save_backup(d, text, kind, N_("backup"))

        try:
            backup = await _work(work)
        except (sshrun.SSHError, devicetools.ToolError, OSError) as e:
            app.status.text = tr("Backup of {ip}: {error}", ip=d.ip, error=e)
            await app.main_window.dialog(toga.ErrorDialog(_("Config backup"), str(e)))
            return
    finally:
        release_busy(d.key)
        app.spinner.stop()
        if hasattr(app, "_refresh_device"):
            app._refresh_device(settled=True)
    kept = devicetools.backup_count(d.mac) if d.mac else 0
    app._append_log(tr("Config backup of {device}: {detail}", device=_label(d), detail=backup.path))
    app.status.text = tr("Backed up the config of {ip} ({date}); {count} kept for it. Config backups… lists them.",
                         ip=d.ip, date=backup.date, count=kept)
    _refresh_backups(d)


async def compare_flow(app, d, backup, other=None):
    """What differs between two of the device's backups (the older first), or, with one, between
    it and the config the device has now, read over SSH; that one can then be kept as a backup."""
    kind = devicetools.config_kind(d) or str(backup.meta.get("kind") or "")
    try:
        old, new = backup.text(), other.text() if other is not None else None
    except OSError as e:
        await app.main_window.dialog(toga.ErrorDialog(_("Compare"), str(e)))
        return
    # The diff's own labels (in its --- and +++ lines) stay as they are
    names = (f"backup {backup.date}", f"backup {other.date}" if other is not None else "on the device now")
    if other is None:
        doing = get_busy(d.key)
        if doing:
            app.status.text = tr("{ip} is {doing}: compare once that's done.", ip=d.ip, doing=_(doing))
            return
        login = await ask_route(app, d, tr("Log in to read its config ({file}) and compare it with the backup taken "
                                           "{date}.", file=devicetools.CONFIG_FILES.get(kind, _("its config")),
                                           date=backup.date))
        if not login:
            return
        if not try_acquire_busy(d.key, N_("reading its config")):
            _device_busy_notice(app, d)
            return
        app.spinner.start()
        app.status.text = tr("Reading the config of {ip} to compare…", ip=d.ip)
        try:
            new = await _work(devicetools.read_current, login, kind)
        except (sshrun.SSHError, devicetools.ToolError) as e:
            app.status.text = f"{d.ip}: {e}"
            await app.main_window.dialog(toga.ErrorDialog(_("Compare"), str(e)))
            return
        finally:
            release_busy(d.key)
            app.spinner.stop()
            if hasattr(app, "_refresh_device"):
                app._refresh_device(settled=True)
        app.status.text = ""
    diff, changed = devicetools.config_diff(old, new, *names)
    dates = {"device": _label(d), "count": changed, "date": backup.date,
             "other": other.date if other is not None else ""}
    if other is None:
        heading = (tr("{device}: {count} line(s) differ between the backup {date} and the config on the device now.",
                      **dates) if changed else
                   tr("{device}: no differences between the backup {date} and the config on the device now.", **dates))
        note = tr("Lines marked - are only in the first (backup {date}), lines marked + only in the second (on the "
                  "device now); the ones around them are in both, for context.", **dates)
    else:
        heading = (tr("{device}: {count} line(s) differ between the backup {date} and the backup {other}.", **dates)
                   if changed else
                   tr("{device}: no differences between the backup {date} and the backup {other}.", **dates))
        note = tr("Lines marked - are only in the first (backup {date}), lines marked + only in the second (backup "
                  "{other}); the ones around them are in both, for context.", **dates)
    buttons = [(_("Close"), None, True)]
    if other is None:  # the config now can be kept, unless the last backup has it already
        latest = devicetools.list_backups(d.mac)
        same = bool(latest) and latest[0].holds(new)
        buttons.insert(0, (_("Same as its last backup") if same else _("Keep it as a backup"), "keep", not same))
    if await _diff_view(app, tr("Compare configs: {ip}", ip=d.ip), heading, diff, note, buttons, d) != "keep":
        return
    try:
        kept = devicetools.save_backup(d, new, kind, N_("backup"))
    except (OSError, devicetools.ToolError) as e:
        await app.main_window.dialog(toga.ErrorDialog(_("Config backup"), str(e)))
        return
    app._append_log(tr("Config backup of {device}: {detail}", device=_label(d), detail=kept.path))
    _refresh_backups(d)
    if hasattr(app, "_refresh_device"):
        app._refresh_device(settled=True)


async def backups_flow(app, d):
    window = _backup_windows.get(d.mac)
    if window is not None and not window.window.closed:
        window.window.show()
        return
    BackupsWindow(app, d)


def _refresh_backups(d):
    window = _backup_windows.get(d.mac)
    if window is not None:
        window.refresh()


def _show_folder(path: Path) -> None:
    """Open a folder in the Finder, Explorer or the desktop's file manager."""
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    elif sys.platform.startswith("win"):
        os.startfile(str(path))  # noqa: S606 (a folder, opened as Explorer does)
    else:
        subprocess.Popen(["xdg-open", str(path)])


class BackupsWindow:
    """The configs kept for one device, the newest first, with the selected one's text; Compare
    shows what differs between two selected, or between one and the device's config now; Restore
    uploads one (after a diff), Save a copy writes it elsewhere."""

    def __init__(self, app, d):
        self.app, self.d = app, d
        self.backups = []
        # (headings translated; each column's accessor stays as the rows name it)
        self.table = toga.Table(columns=[AccessorColumn(_("Taken"), "taken"), AccessorColumn(_("Why"), "why"),
                                         AccessorColumn(_("Address"), "address"),
                                         AccessorColumn(_("Firmware"), "firmware"), AccessorColumn(_("Size"), "size")],
                                on_select=self.selected, multiple_select=True, style=Pack(flex=1))
        self.text = toga.MultilineTextInput(readonly=True, style=Pack(flex=2, font_family="monospace", font_size=11))
        self.state = _status()
        offered = devicetools.offers(d, "backup")[0] and bool(d.ip) and sshrun.available()
        self.compare_button = toga.Button(_("Compare…"), on_press=self.compare, enabled=False)
        self.restore_button = toga.Button(_("Restore…"), on_press=self.restore, enabled=False)
        self.copy_button = toga.Button(_("Save a copy…"), on_press=self.save_copy, enabled=False)
        self.delete_button = toga.Button(_("Delete…"), on_press=self.delete, enabled=False)
        kind = devicetools.config_kind(d)
        about = tr("Copies of {file} kept for {mac} in {folder}. Compare shows what differs between two selected, or "
                   "between one and its config now. Restore uploads one to it again (the same model only), showing "
                   "what changes first and keeping its current config as a backup.",
                   file=devicetools.CONFIG_FILES.get(kind, _("its config")), mac=d.mac,
                   folder=devicetools.backup_folder(d.mac))
        size = (860, 620)
        self.window = toga.Window(title=tr("Config backups: {device}", device=_label(d)),
                                  on_close=self.closing, **app._window_frame(size))
        self.window.content = _framed(app, size, _header(app, d), [
            toga.Label(_fill(about, 112)), self.table, self.text], _footer(self.state, [
                toga.Button(_("Back up now"), on_press=self.backup_now, enabled=offered),
                self.compare_button, self.restore_button, self.copy_button, self.delete_button,
                toga.Button(_("Show folder"), on_press=lambda w: _show_folder(devicetools.backup_folder(d.mac))),
                toga.Button(_("Close"), on_press=lambda w: self.closing(w) and self.window.close())]), fields=False)
        _backup_windows[d.mac] = self
        self.refresh()
        app._show_over_main(self.window)

    def closing(self, widget, **kwargs):
        _backup_windows.pop(self.d.mac, None)
        return True

    def refresh(self):
        self.backups = devicetools.list_backups(self.d.mac)
        self.table.data = [{"taken": b.date, "why": _(b.reason or "backup"), "address": b.meta.get("ip", ""),
                            "firmware": b.version,
                            "size": f"{b.path.stat().st_size:,} B", "backup": b} for b in self.backups]
        self.text.value = ""
        self.state.text = tr("{count} kept.", count=len(self.backups)) if self.backups else _("None kept yet.")
        self.selected(self.table)

    def _chosen(self) -> list:
        """The backups selected (several can be)."""
        return [row.backup for row in self.table.selection or [] if getattr(row, "backup", None) is not None]

    def _current(self):
        chosen = self._chosen()
        return chosen[0] if len(chosen) == 1 else None

    def selected(self, widget, **kwargs):
        chosen = self._chosen()
        backup = self._current()
        busy = get_busy(self.d.key)
        can = devicetools.offers(self.d, "upload")[0] and bool(self.d.ip) and sshrun.available()
        self.restore_button.enabled = backup is not None and can and not busy
        self.copy_button.enabled = self.delete_button.enabled = backup is not None
        reads = devicetools.offers(self.d, "backup")[0] and bool(self.d.ip) and sshrun.available()
        self.compare_button.text = (_("Compare the two…") if len(chosen) == 2 else _("Compare with its config now…")
                                    if len(chosen) == 1 and reads else _("Compare…"))
        self.compare_button.enabled = len(chosen) == 2 or (backup is not None and reads and not busy)
        if backup is not None:
            try:
                self.text.value = backup.text()
            except OSError as e:
                self.text.value = tr("Can't read {path}: {error}", path=backup.path, error=e)
        else:
            self.text.value = (_("Two backups selected: Compare the two shows what differs between them.")
                               if len(chosen) == 2 else "")

    async def compare(self, widget, **kwargs):
        chosen = sorted(self._chosen(), key=lambda b: b.when)  # the older first
        if len(chosen) in (1, 2):
            await _guarded(self.app, self.d, lambda app, d: compare_flow(app, d, *chosen))

    async def backup_now(self, widget, **kwargs):
        await _guarded(self.app, self.d, backup_flow)

    async def restore(self, widget, **kwargs):
        backup = self._current()
        if backup is not None:
            await _guarded(self.app, self.d, lambda app, d: upload_flow(app, d, backup))

    async def save_copy(self, widget, **kwargs):
        backup = self._current()
        if backup is None:
            return
        # The device names itself: only what every file system takes ("/" or ":" in it would break the name)
        who = util.safe_filename(self.d.name or self.d.mac, fallback="device")
        name = f"{who}_{backup.path.name}"
        path = await self.window.dialog(toga.SaveFileDialog(_("Save a copy of the config"), suggested_filename=name))
        if path:
            try:
                Path(path).write_bytes(backup.path.read_bytes())
            except OSError as e:
                await self.window.dialog(toga.ErrorDialog(_("Save a copy"), str(e)))
                return
            self.state.text = tr("Saved a copy as {path}.", path=path)

    async def delete(self, widget, **kwargs):
        backup = self._current()
        if backup is None or not await self.window.dialog(toga.QuestionDialog(
                _("Delete this backup?"), tr("The config taken {date} is deleted from {folder}.", date=backup.date,
                                             folder=backup.path.parent))):
            return
        try:
            devicetools.delete_backup(backup)
        except OSError as e:
            await self.window.dialog(toga.ErrorDialog(_("Delete"), str(e)))
        self.refresh()
        if hasattr(self.app, "_refresh_device"):
            self.app._refresh_device(settled=True)


# ---------------------------------------------------------------------------
# Back up all configs
# ---------------------------------------------------------------------------

def _saved_login(app, d, via: tuple = ()) -> sshrun.Login | None:
    """d's remembered login: its username and port from the settings, its password from the
    credential store. None when there's none. (It asks the store: from a worker thread.)"""
    saved = _remembered(app, d)
    if not saved or not saved.get("user") or not credstore.available():
        return None
    password = credstore.load(d.mac)
    if password is None:
        return None
    return _login(app, d, saved["user"], password, int(saved.get("port") or d.port("ssh")), via)


async def back_up_all(app):
    """Device > Back up all configs…: every device in the table that keeps a config, with the
    login remembered for it (BackupAllWindow). While a run goes on, its window shows again, and
    so does one that finished hidden (the status line says so): its results come first. One that's
    over and showing makes way for a new run."""
    last = _backup_all
    if last is not None and not last.window.closed:
        if last.running or not last.window.visible:
            last.window.show()
            return
        last.closing(last.window) and last.window.close()
    if not sshrun.available():
        app.status.text = _("Back up all configs needs ssh and scp.")
        return
    devices = [d for d in (app._device(getattr(row, "key", None)) for row in app.table.data) if d is not None]
    if not any(devicetools.config_kind(d) for d in devices):
        await app.main_window.dialog(toga.InfoDialog(
            _("Back up all configs"), _("No device in the table keeps a config the app can back up (airMAX, "
                                        "airFiber, LTU, GigaBeam, EdgeOS).") if devices
            else _("Scan first: the table is empty.")))
        return
    app.status.text = _("Looking up the saved logins…")
    jobs = await _work(devicetools.backup_jobs, devices, lambda d, via: _saved_login(app, d, via),
                       lambda d: route(app, d))
    app.status.text = ""
    BackupAllWindow(app, jobs, searched=bool((app.search.value or "").strip()))


class BackupAllWindow:
    """Back up all configs: a line for each device saying how its backup went, as it goes,
    BACKUP_AT_ONCE at a time; Stop starts no more and cancels those running. The devices without
    a saved login come last, skipped; once the run is over they, and any that failed, have a
    Back up… button of their own, which asks for the login. Closed while it runs, it carries on
    (the status line follows it) and the menu item shows it again."""

    def __init__(self, app, jobs, searched=False):
        global _backup_all
        self.app, self.jobs = app, jobs
        self.stop = threading.Event()
        self.running = False
        self.lines = {}  # id(job) -> (the label saying how it went, its Back up… button)
        rows = []
        for job in jobs:
            state = toga.Label(_fill(job.text, 50), style=Pack(flex=1))
            button = toga.Button(_("Back up…"), style=Pack(visibility="hidden"),
                                 on_press=lambda w, job=job: asyncio.create_task(_guarded(app, job.d, self._one(job))))
            self.lines[id(job)] = (state, button)
            rows.append(toga.Box(style=Pack(direction=ROW, align_items="center", gap=8), children=[
                toga.Label(_fill(_label(job.d), 36), style=Pack(width=270)), state, button]))
        if searched:
            about = tr("Backs up the config of each device in the table (the ones the search shows) that keeps one "
                       "(airMAX, airFiber, LTU, GigaBeam, EdgeOS), with the login remembered for it, {count} at a "
                       "time; one the same as the device's last backup isn't kept again. Devices without a saved "
                       "login are skipped and listed at the end, each with a Back up… button that asks for its "
                       "login.",
                       count=devicetools.BACKUP_AT_ONCE)
        else:
            about = tr("Backs up the config of each device in the table that keeps one (airMAX, airFiber, LTU, "
                       "GigaBeam, EdgeOS), with the login remembered for it, {count} at a time; one the same as the "
                       "device's last backup isn't kept again. Devices without a saved login are skipped and listed "
                       "at the end, each with a Back up… button that asks for its login.",
                       count=devicetools.BACKUP_AT_ONCE)
        self.bar = toga.ProgressBar(max=100, value=0, style=Pack(flex=1))
        self.summary = toga.Label("", style=Pack(flex=1))
        self.stop_button = toga.Button(_("Stop"), on_press=self.stopping, enabled=False)
        size = (860, 560)
        self.window = toga.Window(title=_("Back up all configs"), on_close=self.closing,
                                  **app._window_frame(size))
        self.window.content = toga.Box(style=Pack(direction=COLUMN, margin=12, gap=8), children=[
            toga.Label(_fill(about, 112)),
            toga.ScrollContainer(horizontal=False, style=Pack(flex=1), content=toga.Box(
                style=Pack(direction=COLUMN, margin=4, gap=6), children=rows)),
            self.bar,
            toga.Box(style=Pack(direction=ROW, align_items="center", gap=8), children=[
                self.summary, self.stop_button,
                toga.Button(_("Show folder"), on_press=lambda w: _show_folder(devicetools.backup_root())),
                toga.Button(_("Close"), on_press=lambda w: self.closing(w) and self.window.close())])])
        _backup_all = self
        app._show_over_main(self.window)
        asyncio.create_task(self.run())

    def closing(self, widget, **kwargs):
        global _backup_all
        if getattr(self.window, "_demo_force_close", False):
            self.stop.set()
            _backup_all = None
            return True
        if self.running:  # it carries on; the menu item shows it again
            self.window.hide()
            return False
        _backup_all = None
        return True

    def stopping(self, widget, **kwargs):
        self.stop.set()
        self.stop_button.enabled = False
        self.summary.text = _("Stopping…")

    async def run(self):
        app = self.app
        self.running = True
        self.stop_button.enabled = True
        app.spinner.start()
        try:
            await _work(devicetools.back_up_all, self.jobs, lambda job: app._from_worker(self.show, job), self.stop,
                        devicetools.BACKUP_AT_ONCE, _busy, _busy_lock)
        finally:
            self.running = False
            app.spinner.stop()
            if hasattr(app, "_refresh_device"):
                app._refresh_device(settled=True)
        self.stop_button.enabled = False
        for job in self.jobs:
            self.show(job)
        said = devicetools.backup_summary(self.jobs)
        self.summary.text = tr("Done: {summary}.", summary=said)
        app._append_log(_("Back up all configs:") + "\n" + "".join(f"  {_label(job.d)}: {job.text}\n"
                                                                   for job in self.jobs) + f"  {said}.", status=False)
        app.status.text = i18n.sentences(tr("Back up all configs: {summary}.", summary=said), "" if self.window.visible
                                         else _("Device > Back up all configs… shows how each went."))

    def show(self, job):
        """How a job went, in its line; with the counts under the lines and in the status line."""
        state, button = self.lines[id(job)]
        state.text = _fill(job.text, 50)
        retry = job.can_retry and not self.running
        button.style.visibility = "visible" if retry else "hidden"
        button.enabled = retry
        if job.state == "backed up":
            _refresh_backups(job.d)
            if hasattr(self.app, "_refresh_device"):
                self.app._refresh_device(settled=True)
        if self.running:
            done = sum(j.state not in ("waiting", "backing up") for j in self.jobs)
            self.bar.value = 100 * done / max(1, len(self.jobs))
            self.summary.text = devicetools.backup_summary(self.jobs) + "…"
            self.app.status.text = tr("Back up all configs: {done} of {total} done…", done=done, total=len(self.jobs))
        else:
            self.bar.value = 100

    def _one(self, job):
        return lambda app, d: self.one(job)

    async def one(self, job):
        """A device's own Back up… button: its login asked for, then backed up as the run does."""
        app, d = self.app, job.d
        doing = get_busy(d.key)
        if doing:
            app.status.text = tr("{ip} is {doing}: back it up once that's done.", ip=d.ip, doing=_(doing))
            return
        _state, button = self.lines[id(job)]
        login = await ask_route(app, d, tr("Log in to back up its config ({file}).",
                                           file=devicetools.CONFIG_FILES.get(job.kind, _("its config"))))
        if not login:
            return
        if not try_acquire_busy(d.key, N_("backing up")):
            _device_busy_notice(app, d)
            return
        button.enabled = False
        job.state, job.said = "backing up", ""  # (the job's state: devicetools says it)
        self.show(job)
        try:
            job.state, job.backup = await _work(devicetools.back_up, login, d, job.kind)
        except (sshrun.SSHError, devicetools.ToolError, OSError) as e:
            job.state, job.said = "failed", str(e)
        finally:
            release_busy(d.key)
            if hasattr(app, "_refresh_device"):
                app._refresh_device(settled=True)
        self.show(job)
        self.summary.text = tr("Done: {summary}.", summary=devicetools.backup_summary(self.jobs))
        app._append_log(tr("Config backup of {device}: {detail}", device=_label(d), detail=job.text))


# ---------------------------------------------------------------------------
# Uploading a config: from a file or a backup, after a diff
# ---------------------------------------------------------------------------

async def upload_flow(app, d, backup=None):
    """Upload a config to the device: a file, or one of its backups (Restore). It must be the
    device's kind of config and from the same model; the app shows what changes, keeps the
    device's current config as a backup, then saves it (next boot) or applies it now."""
    if get_busy(d.key):
        return
    kind = devicetools.config_kind(d)
    if backup is None:
        path = await app.main_window.dialog(toga.OpenFileDialog(
            tr("Upload a config to {ip} ({file})", ip=d.ip, file=devicetools.CONFIG_NAMES[kind])))
        if not path:
            return
        try:
            text, meta = devicetools.read_config_file(path)
        except (OSError, devicetools.ToolError) as e:
            await app.main_window.dialog(toga.ErrorDialog(_("Upload config"), str(e)))
            return
        source = Path(path).name
    else:
        try:
            text, meta = backup.text(), backup.meta
        except OSError as e:
            await app.main_window.dialog(toga.ErrorDialog(_("Restore"), str(e)))
            return
        source = tr("the backup taken {date}", date=backup.date)
    refuse, warn = devicetools.upload_check(d, kind, text, meta)
    if refuse:
        await app.main_window.dialog(toga.ErrorDialog(_("Can't upload this config"), refuse))
        return
    if warn and not await app.main_window.dialog(toga.QuestionDialog(_("Upload this config?"),
                                                                     warn + "\n\n" + _("Go on?"))):
        return
    login = await ask_route(app, d, tr("Log in to upload {source}: what changes is shown first.", source=source))
    if not login:
        return
    if not try_acquire_busy(d.key, N_("uploading config")):
        _device_busy_notice(app, d)
        return
    try:
        app.status.text = tr("Reading the config of {ip} to compare…", ip=d.ip)
        try:
            current, _pending = await _work(devicetools.read_device_config, login, kind)
            tools = await _work(devicetools.config_tools, login, kind)
        except (sshrun.SSHError, devicetools.ToolError) as e:
            app.status.text = f"{d.ip}: {e}"
            await app.main_window.dialog(toga.ErrorDialog(_("Upload config"), str(e)))
            return
        app.status.text = ""
        choice = await _diff_window(app, d, kind, current, text, source, tools)
        if not choice:
            return
        apply = choice == "apply"
        progress = Progress(app, tr("Uploading a config: {ip}", ip=d.ip), source, d, toolframe.UPLOAD)
        progress.no_cancel()
        outcome = {}

        def work():
            try:
                kept = devicetools.save_backup(d, current, kind, N_("before upload"))
                app._from_worker(_refresh_backups, d)
                progress.show(tr("Kept its current config as a backup ({date}).", date=kept.date))
                outcome["said"] = devicetools.push_config(login, kind, text, apply, report=progress.show)
                if backup is None and devicetools.keep_uploaded(d, text, kind):  # (a backup restored is kept already)
                    app._from_worker(_refresh_backups, d)
            except (devicetools.ToolError, sshrun.SSHError, OSError) as e:
                outcome["error"] = str(e)

        await _work(work)
        message = outcome.get("said") or outcome.get("error", "")
        progress.finish(message, failed=not outcome.get("said"))
        app.status.text = f"{d.ip}: {message}"
    finally:
        release_busy(d.key)
        if hasattr(app, "_refresh_device"):
            app._refresh_device(settled=True)


async def _diff_window(app, d, kind, current, text, source, tools):
    """What uploading the config changes on the device; "save", "apply" or None (cancelled)."""
    diff, changed = devicetools.config_diff(current, text)
    edgeos = kind == "edgeos"
    heading = (tr("{source} → {device}: {count} line(s) change.", source=source, device=_label(d), count=changed)
               if changed else tr("{source} → {device}: no differences, the device has this config already.",
                                  source=source, device=_label(d)))
    note = (_("Save writes it to its boot config: it takes effect at the next reboot. Apply now also applies it: the "
              "device restarts what the changes affect, and the connection to it can drop for a moment. Either way "
              "the device's current config is kept as a backup first.") if edgeos else
            _("Save writes it to flash: it takes effect at the next reboot. Apply now also applies it: the device "
              "restarts what the changes affect, and the connection to it can drop for a moment. Either way the "
              "device's current config is kept as a backup first."))
    note += "\n" + i18n.sentences(_(terms.RISKS["upload"]), _(terms.RISKS["apply" if tools["apply"] else "save"]),
                                  _(terms.TESTED))
    if tools["why"]:
        note += f"\n{tools['why']}"
    return await _diff_view(app, tr("Upload config: {ip}", ip=d.ip), heading, diff, note, [
        (_("Cancel"), None, True), (_("Save (next boot)") if edgeos else _("Save (to flash)"), "save", tools["save"]),
        (_("Apply now"), "apply", tools["apply"])], d, warns=True)


async def _diff_view(app, title, heading, diff, note, buttons, d=None, warns=False):
    """A diff in a window of its own, under its heading and over a note, with a button for each
    (text, answer, enabled) in buttons. Returns the answer of the one pressed; None when it's
    closed. d: the device it's about, for the header; warns: the note says what the buttons do
    to the device, and is set apart as a warning."""
    answer = app.loop.create_future()

    def finish(choice):
        if not answer.done():
            answer.set_result(choice)
            window.close()

    def closing(widget, **kwargs):
        if not answer.done():
            answer.set_result(None)
        return True

    view = toga.MultilineTextInput(readonly=True, value=diff or _("(no differences)"),
                                   style=Pack(flex=1, font_family="monospace", font_size=11))
    size = (900, 640)
    window = toga.Window(title=title, on_close=closing, **app._window_frame(size))
    window.content = _framed(app, size, _header(app, d, title), [
        toga.Label(_fill(heading, 118)), view,
        _callout(app, note, 112) if warns else toga.Label(_fill(note, 118))], _footer(None, [
            toga.Button(text, on_press=lambda w, choice=choice: finish(choice), enabled=enabled)
            for text, choice, enabled in buttons]), fields=False)
    app._show_over_main(window)
    cancel_cb = lambda: finish(None)  # noqa: E731
    app.register_dialog_cancel(cancel_cb)
    try:
        return await answer
    finally:
        app.unregister_dialog_cancel(cancel_cb)


# ---------------------------------------------------------------------------
# Reboot and Locate
# ---------------------------------------------------------------------------

async def reboot_flow(app, d):
    if get_busy(d.key):
        return
    hops = route(app, d)
    text = tr("{device} restarts and is offline for a minute or two, longer for some models: whatever goes through it "
              "stops meanwhile.", device=_label(d))
    if hops:
        text = i18n.sentences(text, tr("It's reached through {route}.", route=_through(hops)))
    warning = text  # (what happens to the device, for the progress window too)
    text += "\n\n" + terms.risk("reboot")
    if not await app.main_window.dialog(toga.QuestionDialog(tr("Reboot {ip}?", ip=d.ip), text)):
        return
    login = await ask_route(app, d, _("Log in to reboot it."))
    if not login:
        return
    if not try_acquire_busy(d.key, N_("rebooting")):
        _device_busy_notice(app, d)
        return
    try:
        progress = Progress(app, tr("Reboot: {ip}", ip=d.ip), "", d, toolframe.REBOOT, warning)
        outcome = {}

        def work():
            try:
                outcome["took"] = devicetools.reboot(login, d, report=progress.show, stop=progress.stop)
            except (devicetools.ToolError, sshrun.SSHError) as e:
                outcome["error"] = str(e)

        await _work(work)
        message = outcome.get("error") or tr("Rebooted: back after {seconds:.0f} s.", seconds=outcome["took"])
        progress.finish(message, failed="error" in outcome)
        app.status.text = f"{d.ip}: {message}"
    finally:
        release_busy(d.key)
        if hasattr(app, "_refresh_device"):
            app._refresh_device(settled=True)


async def locate_flow(app, d):
    """Blink its LED until stopped: here, or later with Stop locating."""
    login = _locating.get(d.key)
    if login is not None:
        try:
            await _work(devicetools.locate, login, d, False)
        except (devicetools.ToolError, sshrun.SSHError) as e:
            app.status.text = tr("Stop locating {ip}: {error}", ip=d.ip, error=e)
            return
        _locating.pop(d.key, None)
        app.status.text = tr("{ip}: its LED is back to normal.", ip=d.ip)
        if hasattr(app, "_refresh_device"):
            app._refresh_device(settled=True)
        return
    login = await ask_route(app, d, _("Log in to blink its LED."))
    if not login:
        return
    try:
        state = await _work(devicetools.locate, login, d, True)
    except (devicetools.ToolError, sshrun.SSHError) as e:
        app.status.text = tr("Locate {ip}: {error}", ip=d.ip, error=e)
        await app.main_window.dialog(toga.ErrorDialog(_("Locate"), str(e)))
        return
    _locating[d.key] = login
    if hasattr(app, "_refresh_device"):
        app._refresh_device(settled=True)
    said = "" if state else (_("It doesn't say it's locating: it may be busy (upgrading).") if state is False
                             else _("It doesn't say whether it took."))
    app.status.text = i18n.sentences(tr("{ip}: its LED is blinking.", ip=d.ip), said)
    if await app.main_window.dialog(toga.QuestionDialog(
            _("Locating"), i18n.sentences(tr("{device}'s LED is blinking.", device=_label(d)), said) + "\n\n" +
            _("Stop it now? (No keeps it blinking: Stop locating, in its menu, stops it later.)"))):
        await locate_flow(app, d)


# ---------------------------------------------------------------------------
# Scan from a device given by its address
# ---------------------------------------------------------------------------

async def scan_address(app):
    """Scan from device with none selected: log in to a device by its address (one the scan
    didn't find, over a VPN say), list it, and what it sees under it."""
    if app.running or app.rescanning or app.finding:
        app.status.text = _("Works once the scan has finished.")
        return
    if not sshrun.available():
        app.status.text = _("Scan from device needs ssh and scp.")
        return
    ip, port = "", 22
    problem = ""
    user, password, chosen = await login_to_fill(app)  # no device yet: the default saved login, if any
    while True:
        answer = await _address_window(app, ip, port, user, password, problem, chosen)
        if answer is None:
            return
        ip, port, user, password, chosen = answer
        known = app.result.inv.find(ip=ip) if app.result else None
        login = sshrun.Login(ip, port, user, password, terminal.host_key_alias(known.mac if known else None, ip),
                             app.known_hosts)
        app.status.text = tr("Logging in to {where}…", where=login.where)
        try:
            await _work(sshrun.check_login, login)
            break
        except sshrun.SSHError as e:
            app.status.text = problem = str(e)
    if app.running or app.rescanning or app.finding:
        app.status.text = _("A scan started meanwhile: Scan from device again once it has finished.")
        return
    result = app.result or _empty_result()
    app.spinner.start()
    app.status.text = tr("Reading what {ip} sees…", ip=ip)
    try:
        def work():
            return devicetools.scan_from_address(result, login, core.local_addresses())

        try:
            finder, sightings, seen, new = await _work(work)
        except (sshrun.SSHError, devicetools.ToolError) as e:
            app.status.text = tr("Scan from {ip}: {error}", ip=ip, error=e)
            return
    finally:
        app.spinner.stop()
    if app.result is None and not app.running:
        app.result = result  # the table's devices from now on, as a scan's would be
        app.export_button.enabled = True
        if getattr(app, "recheck_button", None) is not None:
            app.recheck_button.enabled = bool(result.devices)
    elif result is not app.result:
        app.status.text = tr("Scan from {ip} finished after a new scan started: start it again.", ip=ip)
        return
    app._show_devices(result.devices)
    if not finder.ubnt_packets:  # what it is: UBNT discovery sent straight to it, as Rescan device does
        key = finder.key
        await _reread(app, finder)
        finder = (result.inv.find(mac=finder.mac) if finder.mac else None) or result.inv.find(ip=ip) or finder
        devicetools.relink(result, key, finder)
        app._show_devices(result.devices)
    app.settings["ssh_user"] = user
    if finder.mac:
        await remember_login(app, finder.mac, user, password, port)
    elif remembers_logins(app):
        app._append_log(tr("{ip}'s login isn't remembered: the app didn't learn its MAC address, which it's filed "
                           "under.", ip=ip))
    app._save_settings()
    _report_scan(app, finder, sightings, seen, new)
    await warn_factory_login(app, finder, login)


def _empty_result():
    """A scan result with nothing in it yet, for devices added before any scan has run."""
    return core.empty_scan_result()


async def _address_window(app, ip, port, user, password, problem, chosen=None):
    answer = app.loop.create_future()
    ip_box = toga.TextInput(value=ip, placeholder=_("e.g. 10.20.0.1"), style=Pack(flex=1))
    port_box = toga.TextInput(value=str(port), style=Pack(width=80))
    user_box = toga.TextInput(value=user, placeholder=_("e.g. ubnt or admin"), style=Pack(flex=1))
    password_box = util.no_password_autofill(toga.PasswordInput(value=password, style=Pack(flex=1)))
    picker = saved_login_picker(app, user_box, password_box, chosen)
    trouble = _status(_fill(problem, 46))  # the footer's status line

    def finish(ok):
        if answer.done():
            return
        if ok:
            address, text = ip_box.value.strip(), port_box.value.strip()
            user_val = user_box.value.strip()
            if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", address) or not core._usable_ip(address):
                trouble.text = _fill(_("The address is an IPv4 address, such as 10.20.0.1."), 46)
                return
            if not text.isdigit() or not 0 < int(text) < 65536:
                trouble.text = _fill(_("The port is a number from 1 to 65535."), 46)
                return
            if not user_val:
                trouble.text = _("Logging in needs a username.")
                return
            if not sshcommon.valid_user(user_val):
                trouble.text = _fill(_("A username can't have spaces, quotes or line breaks."), 46)
                return
            if picker and picker.busy():
                trouble.text = _fill(_("Wait a moment: the saved login is still being filled in."), 46)
                return
            answer.set_result((address, int(text), user_val, password_box.value,
                               picker.picked() if picker else None))
        else:
            answer.set_result(None)
        if picker:
            picker.close()
        window.close()

    def closing(widget, **kwargs):
        if not answer.done():
            answer.set_result(None)
        if picker:
            picker.close()
        return True

    password_box.on_confirm = lambda widget: finish(True)
    user_box.on_confirm = lambda widget: password_box.focus()
    ip_box.on_confirm = lambda widget: user_box.focus()
    label = Pack(width=_label_width(picker, _("Address"), _("Port"), _("Username"), _("Password")))
    row = Pack(direction=ROW, align_items="center", gap=8)
    size = (580, 410 if picker else 370)
    window = toga.Window(title=_("Scan from a device"), on_close=closing,
                         **app._window_frame(size, resizable=False))
    window.content = _framed(app, size, _header(app, None, _("Scan from a device")), [
        toga.Label(_fill(_("Log in to a device by its address, one the scan didn't find (over a VPN, say), to list "
                           "what it sees: its ARP table, LLDP neighbours and, on airOS, its stations. They're listed "
                           "under it, and the device tools reach them through it."), 74)),
        toga.Box(style=row, children=[toga.Label(_("Address"), style=label), ip_box]),
        toga.Box(style=row, children=[toga.Label(_("Port"), style=label), port_box]),
        *([picker.row] if picker else []),
        toga.Box(style=row, children=[toga.Label(_("Username"), style=label), user_box]),
        toga.Box(style=row, children=[toga.Label(_("Password"), style=label), password_box])],
        _footer(trouble, [toga.Button(_("Cancel"), on_press=lambda w: finish(False)),
                          toga.Button(_("Log in and scan"), on_press=lambda w: finish(True))]))
    app._show_over_main(window)
    ip_box.focus()
    cancel_cb = lambda: finish(False)  # noqa: E731
    app.register_dialog_cancel(cancel_cb)
    try:
        return await answer
    finally:
        app.unregister_dialog_cancel(cancel_cb)


# ---------------------------------------------------------------------------
# Tunnel mode: scan a remote site's network from one device there, reached over SSH
# ---------------------------------------------------------------------------

TUNNEL_KEY = "tunnel"  # settings.json: the last tunnel's address, port, username and factory choice (no password)


def tunnel_login(app, d):
    """The login of the tunnel d was found through, kept while the app is open (never saved), or
    None when d isn't behind a tunnel."""
    tunnels = getattr(app, "tunnel_logins", None) or {}
    for hop in [*route(app, d), d]:
        if hop.key in tunnels:
            return tunnels[hop.key]
    return None


async def tunnel_flow(app):
    """Scan in Tunnel mode: ask for the tunnel (its address, port and login), with Test to try it,
    then scan the network behind it from its device (tunnel.py)."""
    if app.running or app.rescanning or app.finding:
        app.status.text = _("Works once the scan has finished.")
        return
    if not sshrun.available():
        app.status.text = _("Tunnel mode needs ssh and scp.")
        return
    last = app.settings.get(TUNNEL_KEY) if isinstance(app.settings.get(TUNNEL_KEY), dict) else {}
    user, password, chosen = await login_to_fill(app)
    answer = await _tunnel_window(app, str(last.get("host") or ""), int(last.get("port") or 22),
                                  str(last.get("user") or user), password, chosen, bool(last.get("factory", True)))
    if answer is None:
        return
    login, host, factory = answer
    app.settings[TUNNEL_KEY] = {"host": host, "port": login.port, "user": login.user, "factory": factory}
    app.settings["ssh_user"] = login.user
    app._save_settings()
    if app.running or app.rescanning or app.finding:
        app.status.text = _("A scan started meanwhile: start the tunnel's scan again once it has finished.")
        return
    await _tunnel_scan(app, login, factory)


async def _tunnel_scan(app, login, factory: bool):
    from opendisco import tunnel
    if app.demo is not None:  # a real scan ends the demo
        app.demo.end()
        app.demo = None
    result = _empty_result()  # a scan of its own: the remote site's devices, not mixed with this network's
    app.result, app.live_inv, app.shown_packets = None, None, None
    app.table.data = []
    app._clear_device()
    app.wire.value = app.notes.value = ""
    app._start_log(tr("Tunnel: {where}", where=login.where))
    app.finding = True
    app.start_button.enabled, app.stop_button.enabled = False, True
    app.export_button.enabled = app.hold_button.enabled = app.recheck_button.enabled = False
    app.spinner.start()
    core.STOP.clear()
    app.status.text = tr("Scanning the network behind {where}…", where=login.where)

    def log(message):
        app._from_worker(app._append_log, message)

    def work():
        return tunnel.scan(result, login, factory, core.local_addresses(), core.STOP, log)

    look, error = None, None
    try:
        look = await _work(work)
    except sshrun.SSHError as e:
        error = (_("Stopped.") if e.kind == "cancelled" else str(e))
    except (devicetools.ToolError, ValueError) as e:
        error = str(e)
    except Exception as e:  # a bug, not the device: say so rather than fail silently
        app._append_log(traceback.format_exc())
        error = f"{type(e).__name__}: {e}"
    finally:
        app.finding = False
        app.spinner.stop()
        app.start_button.enabled, app.stop_button.enabled = True, False
    if error:
        app.status.text = tr("Tunnel {where}: {error}", where=login.where, error=error)
        app._append_log(app.status.text)
        return
    finder = look.finder
    app.tunnel_logins = {**(getattr(app, "tunnel_logins", None) or {}), finder.key: login}
    app.result = result
    app.export_button.enabled = True
    if getattr(app, "recheck_button", None) is not None:
        app.recheck_button.enabled = bool(result.devices)
    app._show_devices(result.devices)
    if look.alias:
        app._append_log(tr("Used the temporary address {ip} on {where} to look for factory-reset gear; {state}",
                           ip=look.alias, where=login.ip,
                           state=_("it's removed again.") if look.removed else _("its removal couldn't be confirmed.")))
    if finder.mac:
        await remember_login(app, finder.mac, login.user, login.password, login.port)
        app._save_settings()
    _report_scan(app, finder, look.sightings, look.seen, look.new)
    await warn_factory_login(app, finder, login)


async def _tunnel_window(app, host, port, user, password, chosen, factory):
    """The Tunnel window: the tunnel's address and port (a port forward to its device's SSH,
    say), and its username and password. Test logs in once and says Good! or why it didn't
    work; Scan logs in and, when that works, closes the window to scan. (login, host, factory),
    or None when cancelled."""
    from opendisco import tunnel
    answer = app.loop.create_future()
    host_box = toga.TextInput(value=host, placeholder=_("e.g. 203.0.113.10 or a host name"), style=Pack(flex=1))
    port_box = toga.TextInput(value=str(port), style=Pack(width=80))
    user_box = toga.TextInput(value=user, placeholder=_("e.g. ubnt or admin"), style=Pack(flex=1))
    password_box = util.no_password_autofill(toga.PasswordInput(value=password, style=Pack(flex=1)))
    picker = saved_login_picker(app, user_box, password_box, chosen)
    factory_box = toga.Switch(_("Also look for factory-reset gear in 192.168.1.0/24 (a temporary address on the "
                                "device, removed afterwards)"), value=factory)
    trouble = _status("")
    busy = {"on": False}

    def read():
        """(Login, host) from the boxes, or None after saying what's wrong."""
        address, text = host_box.value.strip(), port_box.value.strip()
        user_val = user_box.value.strip()
        try:
            address, _port = tunnel.parse_target(address)
        except ValueError:
            trouble.text = _fill(_("The address is an IPv4 address or a host name."), 46)
            return None
        if not text.isdigit() or not 0 < int(text) < 65536:
            trouble.text = _fill(_("The port is a number from 1 to 65535."), 46)
            return None
        if not user_val:
            trouble.text = _("Logging in needs a username.")
            return None
        if not sshcommon.valid_user(user_val):
            trouble.text = _fill(_("A username can't have spaces, quotes or line breaks."), 46)
            return None
        if picker and picker.busy():
            trouble.text = _fill(_("Wait a moment: the saved login is still being filled in."), 46)
            return None
        return address, int(text), user_val, password_box.value

    async def attempt(scan: bool):
        if busy["on"] or answer.done():
            return
        typed = read()
        if typed is None:
            return
        address, port_val, user_val, password_val = typed
        busy["on"] = True
        test_button.enabled = scan_button.enabled = False
        trouble.text = tr("Connecting to {host} port {port}…", host=address, port=port_val)
        try:
            try:
                ip = await _work(tunnel.resolve, address)
            except ValueError as e:
                trouble.text = _fill(str(e), 46)
                return
            login = sshrun.Login(ip, port_val, user_val, password_val, terminal.host_key_alias(None, ip),
                                 app.known_hosts)
            ok, said = await _work(tunnel.test, login)
            if answer.done():
                return
            if not ok:
                trouble.text = _fill(said, 46)
                return
            if not scan:
                trouble.text = said
                return
            answer.set_result((login, address, bool(factory_box.value)))
            if picker:
                picker.close()
            window.close()
        finally:
            busy["on"] = False
            if not answer.done():
                test_button.enabled = scan_button.enabled = True

    def cancel():
        if not answer.done():
            answer.set_result(None)
            if picker:
                picker.close()
            window.close()

    def closing(widget, **kwargs):
        if not answer.done():
            answer.set_result(None)
        if picker:
            picker.close()
        return True

    test_button = toga.Button(_("Test"), on_press=lambda w: app.loop.create_task(attempt(False)))
    scan_button = toga.Button(_("Scan"), on_press=lambda w: app.loop.create_task(attempt(True)))
    password_box.on_confirm = lambda widget: app.loop.create_task(attempt(True))
    user_box.on_confirm = lambda widget: password_box.focus()
    host_box.on_confirm = lambda widget: port_box.focus()
    label = Pack(width=_label_width(picker, _("IP"), _("Port"), _("Admin username"), _("Admin password")))
    row = Pack(direction=ROW, align_items="center", gap=8)
    size = (600, 470 if picker else 430)
    window = toga.Window(title=_("Tunnel"), on_close=closing, **app._window_frame(size, resizable=False))
    window.content = _framed(app, size, _header(app, None, _("Scan through a tunnel")), [
        toga.Label(_fill(_("Log in to one device at a remote site, by the address and port that reach its SSH (a "
                           "router's port forward, say). It looks for the gear on its network: it pings its subnets "
                           "and reads its ARP and bridge tables, so gear that took an address the router doesn't know "
                           "still shows. What it finds is listed under it, and Open Web UI, Open SSH and the port "
                           "searches reach it through the device."), 76)),
        toga.Box(style=row, children=[toga.Label(_("IP"), style=label), host_box]),
        toga.Box(style=row, children=[toga.Label(_("Port"), style=label), port_box]),
        *([picker.row] if picker else []),
        toga.Box(style=row, children=[toga.Label(_("Admin username"), style=label), user_box]),
        toga.Box(style=row, children=[toga.Label(_("Admin password"), style=label), password_box]),
        factory_box],
        _footer(trouble, [toga.Button(_("Cancel"), on_press=lambda w: cancel()), test_button, scan_button]))
    app._show_over_main(window)
    host_box.focus()
    app.register_dialog_cancel(cancel)
    try:
        return await answer
    finally:
        app.unregister_dialog_cancel(cancel)
