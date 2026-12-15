"""OpenDisco's GUI (Toga): native on macOS, Windows, Linux, iOS and Android.

The scanning is opendisco.core; this module only builds the window, runs scans in a
worker thread and shows what they find. Each platform offers the modes it allows: phones can't
capture traffic, add addresses or tag VLANs, while Windows supports capture via Npcap and
temporary addresses when run as administrator. The iOS app doesn't update itself (Apple allows
installs from the App Store, TestFlight or Xcode only) and runs SSH device tools via phonessh.
"""
import asyncio
import contextlib
import io
import json
import math
import os
import shutil
import signal
import textwrap
import threading
import time
import traceback
import webbrowser
from pathlib import Path

import toga
from toga.sources import AccessorColumn
from toga.style import Pack
from toga.style.pack import COLUMN, ROW
from travertino.size import at_least

from opendisco import (FULL_NAME, __version__, core, datafolder, fullexport, health, i18n, phone, records,
                       savedlogins, screenfit, sshcommon, terms, updatekey, util, vulns)
from opendisco.i18n import _, N_, tr
from opendisco import mainview  # the desktop main window's list: its columns, filters and status dots
from opendisco import devicepage  # and its device page, beside the list
from opendisco import settingsview  # the desktops' Settings window: its sections

if core.platform_name() != "ios":  # left out of the iOS app (packaging/ios/build_ios.py)
    from opendisco import update

# (name, description, command-line flags, needs) where needs is a capability from core.capabilities()
MODES = [
    (N_("Quick"), N_("Broadcast and multicast discovery only, like Ubiquiti's old Java tool."), ["--quick"], None),
    (N_("Full scan"), N_("Discovery plus a sweep of the local subnets, mDNS, SSDP and the ARP table."), [], None),
    (N_("Sniff the wire"), N_("Listen on every interface for gear on any subnet (ARP, LLDP, CDP, broadcasts)."),
     ["--sniff"], "listen"),
    (N_("Trunk VLANs"),
     N_("Find the VLANs on a trunk port, then probe each one through a temporary tagged interface."),
     ["--vlans"], "vlans"),
    (N_("Direct to a device"),
     N_("Wired straight into one radio: find its IP and VLAN from what it says, then probe it."),
     ["--direct"], "vlans"),
    (N_("Tunnel"), N_("Scan a remote site's network from one device there, reached over SSH (a router's port "
                      "forward, say). Scan asks for its address and login."), ["--tunnel"], "tunnel"),  # tunnel.py
    (N_("Demo network"), N_("Made-up WISP gear, for trying the app without any."), ["--demo"], None),  # demo.py
]
COLUMNS = list(core.EXPORT_COLUMNS)
ACCESSORS = [c.lower() for c in COLUMNS]
HEADINGS = dict(zip(ACCESSORS, COLUMNS))  # a column's English heading, by its accessor
# Phones: Android's table doesn't scroll sideways, so twelve columns ran off the screen. Three
# larger ones instead; tapping a device shows the rest in Details.
PHONE_COLUMNS = [N_("IP"), N_("Model"), N_("Name")]
ANY_PORT = N_("Any interface")
SUBNETS_KEY = "subnets_per_vlan"  # Settings: subnets probed per VLAN (--max-subnets)
# What a device's right-click menu, the Device menu and the device page's Tools tab offer
DEVICE_ACTIONS = devicepage.ACTIONS
FINDS = {"find_http": "http", "find_https": "https", "find_ssh": "ssh", "all_ports": "all"}
# An issue's or a scan note's level, as Show issues… and the Notes tab name it
LEVELS = {"error": N_("error"), "warn": N_("warning"), "note": N_("notice")}
# Said before a port search, until switched off: to intrusion prevention it looks like a port scan.
PORT_SEARCH_WARNING = N_("A port search connects to {ip}'s TCP ports: all 65,535 of them when the service isn't on "
                          "a usual one. Intrusion prevention on the network (UniFi's IPS / Threat Management, a "
                          "firewall's port-scan detection) can take that for a port scan from this computer: it may "
                          "raise an alert, a false alarm here, or block this computer for a while.")
SITE_EXAMPLE = N_("Tower 1, Main office…")  # the Site Report's site name, before one is typed
# The Settings window's checkboxes: settings.json key -> text. All are on until turned off.
SETTINGS = {"check_app_updates": N_("Check for OpenDisco updates when opening"),
            "check_cve_updates": N_("Check for new CVEs when opening"),
            "check_firmware": N_("Check firmware versions during scans"),
            "keep_addresses": N_("Keep temporary addresses while OpenDisco is open")}
# What settings.json keeps; "update" remembers an update while the app restarts into it,
# "update_source" and "update_prereleases" (set by hand) change where and what updates come from,
# "deep_checks" and "check_default_login" are the phones' switches (in Settings there),
# "sweep_subnets" Settings' list of subnets every scan also sweeps (records.SWEEP_KEY), "site_name"
# the last Site Report's site and "saved_logins" / "default_login" Settings' saved logins (their
# passwords are in the credential store).
SAVED_SETTINGS = ("hidden", "ssh_user", "skip_port_warning", "device_logins", "factory_logins",
                  "save_device_credentials", "cred_checked", "cred_attempts", "check_default_login", *SETTINGS, "update",
                  "update_source", "update_prereleases", "deep_checks", "tunnel", records.SWEEP_KEY, records.SITE_KEY,
                  records.SORT_KEY, SUBNETS_KEY, i18n.SETTING, savedlogins.KEY, savedlogins.DEFAULT_KEY)
# The desktop main window's own: light or dark, the columns switched off, and the panes' sizes
SAVED_SETTINGS += (mainview.APPEARANCE_KEY, mainview.COLUMNS_KEY, mainview.LAYOUT_KEY)
# Light and dark, on every desktop: macOS's and Linux's standard controls turn at the app's word
# (_apply_appearance). Windows Forms' controls don't: they keep the system's light colours
# whatever an app asks for. There the app paints its own dark colours on its own widgets (_paint),
# which leaves some parts light: column headings, the tab strips, tick boxes, drop-down arrows and
# lists, menus once opened, and the system's dialogs. Not tried on a Windows PC yet.
PAINTS_APPEARANCE = ("windows",)
DARK = {"window": "#202020", "field": "#2b2b2b", "button": "#3a3a3a", "text": "#f0f0f0"}  # (_paint)
# The widgets painted as places to type or pick in, and the ones that keep their own background
DARK_FIELDS = ("TextInput", "PasswordInput", "NumberInput", "MultilineTextInput", "Table", "Tree", "DetailedList",
               "Selection")
DARK_SKIPPED = ("WebView", "ActivityIndicator", "ImageView", "Canvas", "ProgressBar")
# The start screen's choices, before the first scan: (the mode each starts, its button)
START_CHOICES = (("Quick", N_("Quick scan")), ("Full scan", N_("Full scan")), ("Demo network", N_("Try the demo")))
COPYRIGHT = N_("© 2026 Michael Froehlke")  # at the end of the desktops' status line
# A narrow list: the letters a name keeps, and the other columns (the address and the MAC stay
# whole); narrower than that, the list scrolls sideways
NAME_CHARS, OTHER_CHARS = 18, 10
LOG_KEEP = 200_000  # characters kept visible in the desktop Log widget; exports keep the full log
# Toga's own menu items, menus and dialog buttons, English in Toga, translated in place (_translate_toga);
# {app} is the app's name, as in About OpenDisco.
TOGA_TEXTS = (N_("About {app}"), N_("Quit {app}"), N_("Hide {app}"), N_("Hide Others"), N_("Show All"),
              N_("Settings…"), N_("Preferences"), N_("Exit"), N_("Visit homepage"), N_("Close"), N_("Close All"),
              N_("Undo"), N_("Redo"), N_("Cut"), N_("Copy"), N_("Paste"), N_("Paste and Match Style"),
              N_("Delete"), N_("Select All"), N_("Minimize"), N_("File"), N_("Edit"), N_("View"), N_("Commands"),
              N_("Window"), N_("Help"), N_("Settings"), N_("OK"), N_("Cancel"), N_("Yes"), N_("No"), N_("Retry"))

_MENU_TARGET = None
_TIP_TABLE = None


def _safe_export_path(folder: Path, name: str) -> Path:
    """Validate an export filename and resolve it strictly inside `folder` (no traversal/symlink escape)."""
    if not name or "/" in name or "\\" in name or "\x00" in name or name in (".", "..") or Path(name).name != name:
        raise ValueError(f"Invalid export filename: {name!r}")
    root = folder.resolve()
    candidate = folder / name
    if candidate.is_symlink():
        raise ValueError(f"Export target must not be a symlink: {name!r}")
    path = candidate.resolve()
    if path.parent != root:
        raise ValueError(f"Export path escapes destination folder: {name!r}")
    return path


def _level(level: str) -> str:
    """English keeps the levels' own short names (warn, note); other languages say them."""
    return level if i18n.language == i18n.ENGLISH else _(LEVELS.get(level, level))


def _whole_points(app):
    """macOS: text can measure in half points ("Deep checks" in English, much of Japanese), and
    Toga's layout drops the half, so a switch or a button lost its last characters to "…". Their
    widths are rounded up to whole points, in every language. (Not under Toga's dummy backend,
    which the tests run the app on, on a Mac too.)"""
    if core.platform_name() != "macos" or not type(app._impl).__module__.startswith("toga_cocoa"):
        return
    from toga_cocoa.widgets import button, switch
    for widget in (button.Button, switch.Switch):
        if getattr(widget.rehint, "whole_points", False):
            continue

        def whole(self, rehint=widget.rehint):
            rehint(self)
            width = self.interface.intrinsic.width
            self.interface.intrinsic.width = at_least(math.ceil(getattr(width, "value", width)))

        whole.whole_points = True
        widget.rehint = whole


def _translate_toga(app):
    """Toga's standard commands and menus (made before startup, built into menus after it) and its
    dialogs' buttons, in the app's language. Windows and GTK label a dialog's buttons in the
    system's language themselves."""
    if i18n.language == i18n.ENGLISH:
        return
    texts = {text.format(app=app.formal_name): text for text in TOGA_TEXTS}
    for command in app.commands:
        if isinstance(command, toga.Command) and command.text in texts:
            command.text = _(texts[command.text]).replace("{app}", app.formal_name)
    for group in (toga.Group.FILE, toga.Group.EDIT, toga.Group.VIEW, toga.Group.COMMANDS, toga.Group.WINDOW,
                  toga.Group.HELP, toga.Group.SETTINGS):
        group._text = _(group.text)
    platform = core.platform_name()
    if platform == "macos":
        from toga_cocoa import dialogs
        made = dialogs.NSAlertDialog.__init__

        def labelled(self, *args, **kwargs):
            made(self, *args, **kwargs)
            buttons = list(self.native.buttons)
            for btn in buttons:
                btn.title = _(str(btn.title))
            if not buttons:  # (NSAlert would add an English OK)
                self.native.addButtonWithTitle(_("OK"))

        dialogs.NSAlertDialog.__init__ = labelled
    elif platform == "ios":
        from toga_iOS import dialogs
        for name in ("add_null_response_button", "add_true_response_button", "add_false_response_button"):
            setattr(dialogs.AlertDialog, name,
                    lambda self, label, add=getattr(dialogs.AlertDialog, name): add(self, _(label)))
    elif platform == "android":
        from toga_android import dialogs
        made = dialogs.TextDialog.__init__

        def labelled(self, title, message, positive_text, negative_text=None, icon=None):
            made(self, title, message, _(positive_text), None if negative_text is None else _(negative_text), icon)

        dialogs.TextDialog.__init__ = labelled


def _menu_target_class():
    """The Objective-C object a device's right-click menu reports to (macOS)."""
    global _MENU_TARGET
    if _MENU_TARGET is None:
        from rubicon.objc import NSObject, objc_method, objc_property

        class OpenDiscoDeviceMenuTarget(NSObject):
            app = objc_property(object, weak=True)

            @objc_method
            def menuNeedsUpdate_(self, menu) -> None:
                self.app._context_menu_opening()

            @objc_method
            def pick_(self, sender) -> None:
                self.app._device_action(DEVICE_ACTIONS[int(sender.tag)][0])

        _MENU_TARGET = OpenDiscoDeviceMenuTarget
    return _MENU_TARGET


_SORT_TABLE = None  # macOS: the device table's class, with header clicks passed on (_sorting_macos)
SORT_ARROWS = {False: " ▲", True: " ▼"}  # Windows: after the heading of the column the list is sorted by


def _headed(headings, accessors=None) -> list:
    """A table's columns, headed in the app's language and read by their English accessors."""
    return [AccessorColumn(_(heading), accessor)
            for heading, accessor in zip(headings, accessors or [h.lower() for h in headings])]


def _fix_gtk_text_flush():
    """Linux: setting a text box's text makes Toga run GTK's pending events until none are left.
    PyGObject's asyncio loop can't run meanwhile, yet counts as pending while a callback of its
    own is due, so text set from a GTK signal at such a moment never returned: the terms of use,
    at startup, hung the app every time. Stop once a round runs nothing."""
    try:
        from gi.repository import GLib
        from toga_gtk.widgets.base import Widget
    except ImportError:
        return

    def flush_gtk_events(self):
        context = GLib.MainContext.default()
        while context.pending() and context.iteration(False):
            pass

    Widget.flush_gtk_events = flush_gtk_events


def _edge_room(app) -> int:
    """The margin round the device list and the drawer: on macOS a pixel, for the outline drawn
    round each (OpenDiscoApp._outline_parts); elsewhere none."""
    return 1 if app.caps["platform"] == "macos" else 0


class OpenDiscoApp(toga.App):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Windows: %LOCALAPPDATA%\<datafolder.WINDOWS_PUBLISHER>\OpenDisco, not the author's name
        paths = getattr(self.paths, "_impl", None)
        if core.IS_WINDOWS and hasattr(paths, "platformdirs_args"):
            toga_args = paths.platformdirs_args
            paths.platformdirs_args = lambda: {**toga_args(), "appauthor": datafolder.WINDOWS_PUBLISHER}
            paths.__dict__.pop("_dirs", None)  # in case the folders were looked up already

    def startup(self):
        self._toga_commands = {c.id for c in self.commands if isinstance(c, toga.Command)}  # Quit, About...
        self.terms_waiting = False
        self.caps = core.capabilities()
        if self.caps["platform"] == "linux":
            _fix_gtk_text_flush()
        elif self.caps["platform"] == "ios":  # before any text box is made
            phone.native(self).fix_text_scrolling()
        self.caps["vlans"] = self.caps["aliases"] and self.caps["listen"]
        self.caps["updates"] = self.caps["platform"] != "ios"  # OpenDisco updates itself
        self.caps["tunnel"] = not self.caps["mobile"]  # Tunnel mode: the desktops' ssh and scp (devicegui)
        self.tunnel_logins = {}  # a tunnel's device key -> its login, while the app is open (never saved)
        self.tunnel_keys = set()  # the tunnels' devices: what's behind one is never reached directly
        self.tunnel_window = None  # tunnelgui.TunnelWindow
        offered = dict(self.caps)
        if self.caps["platform"] == "windows":  # listed before Npcap is installed: starting one offers it
            offered.update(listen=True, vlans=self.caps["aliases"])
        self.modes = [m for m in MODES if m[3] is None or offered.get(m[3])]
        self.offers_listening = offered["listen"]
        if not self.caps["mobile"] and self.caps["platform"] != "windows":
            for name in ("SIGTERM", "SIGHUP"):  # killed, logged out, its terminal closed
                try:
                    self.loop.add_signal_handler(getattr(signal, name), self._ended_by_signal, getattr(signal, name))
                except (NotImplementedError, RuntimeError, ValueError):
                    pass
        self.result = None  # the last finished scan
        self.demo = None  # demo.Demo while the demo network shows
        self.live_inv = None  # the inventory of the scan that's running
        self.running = False
        self.rescanning = False
        self.finding = False  # a port search on one device
        self.kept = None  # desktops: core.KeptAddresses, made once the GUI asks for sudo's password
        self.watching_kept = False  # the minute's check of the kept addresses is running
        self.hinted = set()  # phones: devices whose manual-address hint was shown
        self.cancel_password = None
        self.cancel_ssh_login = None
        self.cancel_port_warning = None
        self._cancel_dialogs = set()
        self._log_full: list[str] = []
        self._log_pending: list[str] = []
        self._log_flush_handle = None
        self._resize_handle = None
        self.port_warning_accepted = False  # phones: asked once per run
        self.updating = False  # checking for, downloading or installing an update
        self.starting = False  # Start was clicked and is waiting (Npcap, administrator rights, Keep addresses)
        self.update_cancel = None  # stops a download
        self.close_settings = None
        self._panels = []  # Android: (page, what Back does, title, subtitle) over the device list, newest last
        # Desktops (the main window's parts, _desktop_window): None or empty on phones
        self.filter = mainview.ALL  # the filter button picked over the device list
        self.filter_buttons = {}
        self.dots = {}  # the status dots, by level
        self.start_screen = None  # in the list's place until the first scan
        self.drawer = self.drawer_area = self.body = self.left = self.theme_button = None
        self._edge_colours = {}  # macOS: the parts' outline colours, as CGColors (_outline_parts)
        self.drawer_button = self.pane_button = None  # the arrows that fold away the drawer and the device pane
        # Desktops: the device page beside the list (devicepage.Pane), and the box it's in. (Not
        # self.page: that's the phones' own page object, phone.py's.) None on phones, and on a
        # desktop whose web view can't run the page: the device then shows as text (_page_failed).
        self.device_page = self.device_area = None
        self.page_lasting = []  # the device page's Log lines that stay true, kept once it has given way to text
        self.page_error = ""  # what last went wrong showing the device page
        self.close_columns = None  # closes View > Columns… while it's open
        self.options_row = self.scan_options_row = self.cred_options_row = None  # holds the options the picked mode uses (on_mode)
        self.options_area = self.options_holder = None  # the rows (in their holder) over the line that says what the mode does
        self.dark = False  # the app shows dark (desktops that switch: _apply_appearance)
        self.painted = False  # Windows: the app's own dark colours are on its widgets (_paint)
        self.ever_painted = False  # ...or were at some time in this run: only then is anything put back
        self.settings_pages = []  # Settings' sections while it's open: painted too, shown or not (_paint_roots)
        self.system_dark = False
        self.theme_look = None  # Linux: the look a theme fixes, dark or light (_theme_look)
        self.look_picker = None  # Settings' Appearance list, while Settings is open
        self.back_callback = None  # Android: takes Back while a page is open
        self._move_old_data()
        self._private_data()
        self.networks_path = self._networks_file()
        self.settings_path = Path(self.paths.data) / "settings.json"
        self.known_hosts = Path(self.paths.data) / "known_hosts"  # SSH host keys, filed by MAC
        vulns.CACHE_DIR = Path(self.paths.data)  # where a downloaded CVE list is kept (vulns.refresh)
        try:  # config backups, by MAC (its SSH parts load only when used; a build may leave it out)
            from opendisco import devicetools
            devicetools.BACKUP_ROOT = Path(self.paths.data) / devicetools.BACKUP_FOLDER
        except ImportError:
            pass
        self.settings = self._load_settings()
        # Settings' language, else the system's: set once, before any window or menu has text
        i18n.set_language(i18n.choose(self.settings.get(i18n.SETTING)))
        _whole_points(self)
        _translate_toga(self)
        self.hidden = self.settings.setdefault("hidden", {})  # device key (its MAC) -> what it was
        # Sanitize factory_logins on load so only valid Ubiquiti factory pairs under valid MACs are kept (#59)
        raw_factory = self.settings.get("factory_logins")
        clean_factory = {}
        if isinstance(raw_factory, dict):
            for mac, pair in raw_factory.items():
                norm = core.norm_mac(mac) if isinstance(mac, str) and core.valid_mac(mac) else ""
                valid = core.valid_factory_pair(pair)
                if norm and valid is not None:
                    clean_factory[norm] = list(valid)
        self.settings["factory_logins"] = clean_factory
        core.FACTORY_LOGINS_FOUND = clean_factory  # kept with the settings
        # MACs already credential-checked, so a scan checks each device at most once (a recheck re-tries)
        self._cred_checked = {core.norm_mac(m) for m in (self.settings.get("cred_checked") or [])
                              if isinstance(m, str) and core.valid_mac(m)}
        # ... with the address each had then and the logins sent to it: a known MAC is checked
        # again only at a new address or with signs of a factory reset (credprobe)
        raw_attempts = self.settings.get("cred_attempts")
        self._cred_attempts = {
            core.norm_mac(m): {"ip": str(r.get("ip") or ""), "attempts": int(r.get("attempts") or 0)}
            for m, r in (raw_attempts.items() if isinstance(raw_attempts, dict) else ())
            if isinstance(m, str) and core.valid_mac(m) and isinstance(r, dict)
            and isinstance(r.get("attempts", 0), int)}
        self.device_notes = records.Notes(self.paths.data)  # a note per device, by MAC (notes.json)
        if not self.caps["mobile"]:
            core.SUDO_ASKPASS = self._ask_password  # no terminal here, so the GUI asks
            # The temporary addresses kept for opening gear a scan reached through one (sudo -n: never
            # stops to ask a terminal that isn't there)
            self.kept = core.KeptAddresses(lambda m: self._from_worker(self._append_log, m))
        self.multicast_lock = self._android_multicast_lock()

        mobile = self.caps["mobile"]
        # Phones get screens of their own (phone.py) where a phone_<platform>.py gives the native parts.
        self.phone_ui = phone_ui = phone.supported(self.caps["platform"])
        self.mode = toga.Selection(items=[_(m[0]) for m in self.modes], on_change=self.on_mode,
                                   style=Pack(flex=1) if mobile else Pack(width=175))
        self.port_names = self._ports()  # what the Interface list shows -> the interface name
        self.port = toga.Selection(items=list(self.port_names), style=Pack(width=180))
        self.start_button = toga.Button(_("Start") if mobile else _("Scan"), on_press=self.on_start,
                                        style=Pack(width=90))
        self.stop_button = toga.Button(_("Stop"), on_press=self.on_stop, enabled=False,
                                       style=Pack(flex=1) if phone_ui else Pack(width=90))
        self.aliases = toga.Switch(_("Probe listed networks"), enabled=self.caps["aliases"])  # (temporary addresses)
        self.aliases_choice = None  # the switch as it was set, while a mode that needs it on is picked
        # the subnets of devices found outside this computer's, through temporary addresses too
        self.discovered = toga.Switch(_("Probe discovered networks"), enabled=self.caps["aliases"])
        # (desktops' options row is short of room: there it's the two words, and Details says the rest)
        self.check_default_login = toga.Switch(_("Check for Default Login"),
                                               value=phone_ui and bool(self.settings.get("check_default_login")))
        self.use_credentials = toga.Switch(_("Use credentials"), enabled=False,
                                           on_change=lambda widget, **kwargs: self._credential_options_changed())
        self.check_default_login.on_change = lambda widget, **kwargs: self._credential_options_changed()
        self.saved_login_selection = toga.Selection(items=[{"title": _("None"), "id": ""}], accessor="title",
                                                    style=Pack(width=180), enabled=False)
        self._refresh_saved_login_dropdown()
        self.deep = toga.Switch(_("Deep checks (ports, console API)") if mobile else _("Deep checks"),
                                value=phone_ui and bool(self.settings.get("deep_checks")))  # phones: in Settings
        # GTK draws − and + beside the number, so on Linux the box takes its own width (for "300")
        # instead of a fixed one, which pushed the + outside the box.
        gtk = self.caps["platform"] == "linux"
        self.listen = toga.NumberInput(min=5, max=300, step=5, value=20, style=Pack() if gtk else Pack(width=70))
        if gtk:
            self.listen._impl.native.set_width_chars(3)
        # Android sizes a label to its text on one line and never wraps it, so on phones the
        # description gets its own line and on_mode wraps it by hand.
        self.mode_help = toga.Label("", style=Pack(margin_left=2) if mobile else Pack(flex=1, margin_left=8))
        self.hidden_button = toga.Button("", on_press=self.on_hidden)
        self._update_hidden_button()
        # The search over the device list (records.filter_tree), above it; phones lay it out themselves.
        self.search = toga.TextInput(placeholder=_("Search: IP, MAC, model, name, firmware, status, via, note"),
                                     on_change=self.on_search, style=Pack(flex=1))
        self.search_count = toga.Label("")  # "3 of 25 shown" while searching

        self.find_buttons = []
        if mobile:
            if phone_ui:  # the address over the model and name, a row per device
                self.table = toga.DetailedList(accessors=("ip", "summary", "icon"), on_select=self.on_select,
                                               style=Pack(flex=1))
            else:
                self.table = toga.Table(columns=_headed(PHONE_COLUMNS), on_select=self.on_select,
                                        style=Pack(flex=1, font_size=16))
            # No right-click on a phone: the port finder's buttons act on the device last tapped.
            self.find_buttons = [toga.Button(text, id=action, on_press=self.on_find_button, enabled=False,
                                             style=Pack(flex=1))
                                 for action, text in (("find_http", "HTTP"), ("find_https", "HTTPS"),
                                                      ("find_ssh", "SSH"), ("all_ports", _("All ports")))]
        else:  # the columns View > Columns… has on, the name first
            shown = mainview.shown_columns(self.settings.get(mainview.COLUMNS_KEY), COLUMNS)
            self.table = toga.Table(columns=_headed(shown), on_select=self.on_select,
                                    on_activate=self.on_activate, style=Pack(flex=1, margin=_edge_room(self)))
            if self.sort and self.sort[0] not in self._shown():  # sorted by a column that's off now: not sorted
                self.settings.pop(records.SORT_KEY, None)
            self.dots = {level: toga.Icon(f"resources/dot-{level}") for level in mainview.DOT_LEVELS}
            self.system_dark = self._system_dark()
            self.theme_look = self._theme_look()
            self.dark = self._wants_dark()
        mono = Pack(flex=1, font_family="monospace", font_size=12 if mobile else 11)
        self.wire = toga.MultilineTextInput(readonly=True, placeholder=_("Sniff, Trunk VLANs and Direct show what "
                                            "they heard on the wire here."), style=mono)
        self.shown_packets = None  # (device, packets received, their text) the Packets tab shows
        self.notes = toga.MultilineTextInput(readonly=True, style=mono)
        self.log = toga.MultilineTextInput(readonly=True, style=mono)
        # Phones: a device's Details and Packets, as text, lead the tabs (titled in the app's language:
        # picked and compared as _("Details") and so on). Desktops show a device on its page beside the
        # list (devicepage), and the other tabs go in the drawer under the list.
        self.details = self.packets = self.tabs = None
        if mobile:
            self.details = toga.MultilineTextInput(readonly=True, placeholder=_("Select a device to see everything "
                                                   "it reported and what to check."), style=mono)
            self.packets = toga.MultilineTextInput(readonly=True, placeholder=_("Select a device to see the packets "
                                                   "it sent, decoded and checked for damage."), style=mono)
        tabs = [(_("Details"), self.details), (_("Packets"), self.packets)] if mobile else []
        lower = tabs
        self.notes_title = _("Notes") if mobile else _("Scan notes")
        self.term = None
        self.console = None  # iOS: the Tools tab's output
        if phone_ui:  # ping, the port finder and more, in place of On the wire (a phone hears no wire)
            tabs.append((_("Tools"), phone.tools(self)))
        elif not mobile:  # SSH and ping sessions to devices
            from opendisco import terminal
            self.term = terminal.TerminalPane(toga, Pack, dark=self.dark)  # light or dark with the app
            self.term.on_login_failed = self._ssh_login_failed
            lower.append((_("Terminal"), self.term.box))
        if not phone_ui:
            lower.append((_("On the wire"), self.wire))
        lower += [(self.notes_title, self.notes), (_("Log"), self.log)]
        self.networks = None  # the networks file's editor, in Settings while it's open
        if mobile:
            self.tabs = toga.OptionContainer(content=tabs, style=Pack(flex=1))
        else:
            self.drawer = toga.OptionContainer(content=lower, style=Pack(flex=1, margin=_edge_room(self)))
            self.device_page = devicepage.Pane(
                toga, Pack, self._page_said, on_tick=self._page_tick, showing=lambda: self.panes["pane"],
                dark=self.dark, log=lambda text: self._append_log(text, False), failed=self._page_failed)
            self.device_area = toga.Box(style=Pack(direction=COLUMN, flex=1), children=[self.device_page.view])

        self.spinner = toga.ActivityIndicator()
        self.status = toga.Label(_("Ready."), style=Pack(flex=1, margin_left=6))
        self.export_button = toga.Button(_("Export…"), on_press=self.on_export, enabled=False)
        self.recheck_button = toga.Button(_("Recheck credentials"), on_press=self.on_recheck_creds, enabled=False)
        self.hold_button = toga.Button(_("Keep addresses"), on_press=self.on_hold, enabled=False)

        # Phones' title bars have room for the short name only.
        title = f"{self.formal_name if mobile else FULL_NAME} {__version__}"
        self.main_window = toga.MainWindow(title=title, **self._first_frame())
        if phone_ui:  # the device list; each device gets a page of its own
            self.main_window.content = phone.main_screen(self)
        elif mobile:  # a phone without screens of its own: one column, no splitter
            controls = [toga.Label(_("Mode")), self.mode, self.start_button, self.stop_button]
            options = [self.deep]
            if self.offers_listening:
                options += [toga.Label(_("Listen (s)")), self.listen]
            footer = [self.spinner, self.status, self.export_button]
            if self.caps["aliases"]:
                footer.append(self.hold_button)

            row = Pack(direction=ROW, align_items="center", gap=8)
            searching = toga.Box(style=row, children=[self.search, self.search_count])
            finder = toga.Box(style=Pack(direction=ROW, align_items="center", gap=4),
                              children=[toga.Label(_("Find port")), *self.find_buttons])
            body = toga.Box(style=Pack(direction=COLUMN, flex=1, gap=6),
                            children=[searching, self.table, finder, self.tabs])
            self.main_window.content = toga.Box(style=Pack(direction=COLUMN, margin=10, gap=8), children=[
                toga.Box(style=row, children=controls),
                self.mode_help,
                toga.Box(style=row, children=options),
                body,
                toga.Box(style=row, children=footer),
            ])
        else:
            self.main_window.content = self._desktop_window()
        self.main_content = self.main_window.content
        self.on_exit = self.handle_exit
        if phone_ui:  # Settings, Export and the scan's Notes and Log are in the title bar
            phone.fit(self)
        if self.caps["platform"] != "ios":  # iOS shows no menus
            self._add_app_commands()
        if self.caps["platform"] == "android":
            if not phone_ui:
                self._fit_phone_table()
            self.back_callback = self._android_back()
        self.on_mode(self.mode)
        if not mobile:
            self._add_device_menu()
            self._apply_appearance()  # before the window shows, so it doesn't open light and turn dark
            self._refresh_device(settled=True)  # the device page's first words: its hint to select a device
        self.main_window.show()
        if not mobile:
            self._install_context_menu()
            self._install_status_tips()
            self._install_sorting()
            self._fit_desktop()
        # macOS re-centres the tab labels whenever it re-tiles the tab view (window resizes,
        # dragging the divider, tab changes, moving to another display), so snap a moment later.
        self.main_window.on_resize = self._schedule_resize
        for tabs in (self.tabs, self.drawer):
            if tabs is not None:
                tabs.on_select = lambda *args, **kwargs: self.loop.call_later(0.05, self._align_tab_labels)
        self._watch_tab_labels()
        self.loop.call_later(0.3, self._align_tab_labels)
        self.loop.call_later(0.3, self._fit_safe_area)
        self.loop.call_later(0.3, self._fit_search)
        if terms.agreed(self.paths.data):
            self._opened()
        else:
            self._ask_terms()

    def register_dialog_cancel(self, callback):
        """Track an open modal dialog's cancel callback so quitting closes every open modal."""
        self._cancel_dialogs.add(callback)

    def unregister_dialog_cancel(self, callback):
        self._cancel_dialogs.discard(callback)

    def _schedule_resize(self, *args, **kwargs):
        if self._resize_handle is not None:
            self._resize_handle.cancel()
        self._resize_handle = self.loop.call_later(0.08, self._on_resized)

    def _on_resized(self):
        self._resize_handle = None
        self._fit_search()
        self._align_tab_labels()
        self._size_columns()
        self._fit_safe_area()

    def _opened(self):
        """Once this version's terms of use are agreed to: the parts' outlines and the columns'
        first sizes, now that they're on screen, and the checks made when opening."""
        self.loop.call_later(0.3, self._outline_parts)
        self.loop.call_later(0.5, lambda: self._size_columns(first=True))
        self.loop.call_later(1.0, self._launch_checks)

    # -- terms of use -------------------------------------------------------
    def _ask_terms(self):
        """The first time each version opens (or its terms change), the terms of use, to be agreed
        to before anything else (terms.py keeps the record): in place of the main window's content, the app's own menu items and title-bar
        buttons off meanwhile (closing the window, Quit or Android's Back leaves); on iOS over
        everything, with I agree only, as an iOS app can't quit itself."""
        ios = self.caps["platform"] == "ios"
        self.terms_waiting = True
        own = [c for c in [*self.commands, *self.main_window.toolbar]
               if isinstance(c, toga.Command) and c.id not in self._toga_commands]
        held = {command: command.enabled for command in own}
        for command in own:
            command.enabled = False
        close = []

        reading, shown = self._terms_text()

        def agreed(widget, **kwargs):
            try:
                terms.record(self.paths.data, "app", self.caps["platform"], "beta" if ios else "github", shown())
            except OSError as e:  # accepted all the same: asked again next time
                self._append_log(f"The terms' acceptance couldn't be saved: {e}", False)
            self.terms_waiting = False
            for command, enabled in held.items():
                command.enabled = enabled
            if close:
                close[0]()
            else:
                self.main_window.content = self.main_content
            self._repaint()
            self._opened()
            self.loop.call_later(0.3, self._align_tab_labels)
            self.loop.call_later(0.3, self._fit_safe_area)

        agree = toga.Button(_(terms.AGREE), on_press=agreed)
        agree._phone_role = "primary"
        buttons = [agree]
        if not ios:  # in each system's order: Windows puts going ahead first
            leave = toga.Button(_(terms.QUIT), on_press=lambda widget, **kwargs: self.request_exit())
            buttons = [agree, leave] if self.caps["platform"] == "windows" else [leave, agree]
        buttons.insert(0, toga.Box(style=Pack(flex=1)))
        width = 46 if self.caps["mobile"] else 110
        try:  # a narrow window (a small screen at 150%): lines that fit it, so it can't be pushed wider
            width = max(46, min(width, (int(self.main_window.size[0]) - 60) // 8))
        except Exception:
            pass
        page = toga.Box(style=Pack(direction=COLUMN, flex=1, margin=14, gap=10), children=[
            toga.Label(_(terms.TITLE), style=Pack(font_weight="bold", font_size=18)),
            *reading,
            toga.Label(i18n.fill(i18n.sentences(_(terms.PROMPT), _(terms.IOS_NOTE) if ios else ""), width)),
            toga.Box(style=Pack(direction=ROW, gap=8), children=buttons)])
        if self.phone_ui:
            phone.fit_panel(self, page)
            phone.native(self).style_button(agree)
        if ios:  # once the window is on screen
            self.loop.call_later(0.1, lambda: close.append(phone.hook(self, "present")(self, page)))
        else:
            self.main_window.content = phone.middle(self, page) if self.phone_ui else page
            self._repaint()

    def _terms_text(self):
        """The terms in the app's language and, where that's a translation, a switch showing the
        English original (the text that binds, and the one accepted) in its place; and a function
        saying which language is showing."""
        translated = terms.translation()
        text = toga.MultilineTextInput(value=terms.shown(translated), readonly=True, style=Pack(flex=1))
        if translated is None:
            return [text], lambda: i18n.ENGLISH

        def switched(widget, **kwargs):
            text.value = terms.shown() if widget.value else terms.shown(translated)

        original = toga.Switch(_(terms.ORIGINAL), on_change=switched)
        return [text, original], lambda: i18n.ENGLISH if original.value else i18n.language

    def show_terms(self, *args, **kwargs):
        """Terms of Use… beside About (phones: in Settings): the terms agreed to, to read again."""
        self._show_text(_(terms.TITLE), self._terms_text()[0])

    def show_licenses(self, *args, **kwargs):
        """Open-source licenses… beside About (phones: in Settings): OpenDisco's notice, and the
        licenses of what each build bundles."""
        self._show_text(_("Open-source licenses"), terms.licenses())

    def _show_text(self, title, value):
        """A read-only text (or the widgets given, the terms with their switch) and Close."""
        shown = value if isinstance(value, list) else [
            toga.MultilineTextInput(value=value, readonly=True, style=Pack(flex=1))]
        done = toga.Button(_("Close"), on_press=lambda widget, **kwargs: closing())
        content = toga.Box(style=Pack(direction=COLUMN, flex=1, margin=14, gap=10), children=[
            *shown, toga.Box(style=Pack(direction=ROW), children=[toga.Box(style=Pack(flex=1)), done])])
        closing = self._show_panel(title, content, (760, 640), resizable=True)

    # -- set-up helpers -----------------------------------------------------
    def _load_settings(self) -> dict:
        try:
            text = self.settings_path.read_text(encoding="utf-8")
        except OSError:
            return {}
        except UnicodeDecodeError:
            settings = None
        else:
            try:
                settings = json.loads(text)
            except ValueError:
                settings = None
        if not isinstance(settings, dict):  # damaged: kept aside, not overwritten by the next save
            try:
                os.replace(self.settings_path, self.settings_path.with_name("settings.json.unreadable"))
            except OSError:
                pass
            return {}
        if i18n.SETTING in settings:  # a hand-edited list or object would stop startup and Settings
            settings[i18n.SETTING] = i18n.setting_value(settings[i18n.SETTING])
        return settings

    def _save_settings(self) -> OSError | None:
        """Writes settings.json; the OSError when it couldn't be (most callers carry on: the
        settings stay as they are while the app is open)."""
        try:
            settings = self.demo.saved_settings(self.settings) if self.demo else self.settings  # never the demo's
            with core.FACTORY_LOGINS_LOCK:
                snap = {
                    k: ({mk: list(mv) if isinstance(mv, list) else mv for mk, mv in v.items()}
                        if k == "factory_logins" and isinstance(v, dict) else v)
                    for k, v in settings.items() if k in SAVED_SETTINGS
                }
            # Unique temp file beside it, then swapped in: concurrent runs or a full disk can't corrupt it
            payload = json.dumps(snap, indent=1)
            util.atomic_write_text(self.settings_path, payload, encoding="utf-8")
        except OSError as e:
            return e
        return None

    def _private_data(self):
        """macOS and Linux: the data folder (config backups with password hashes and secrets,
        remembered device lists, notes) readable by this account only. Windows' is per-user."""
        if self.caps["platform"] in ("macos", "linux"):
            terms.private(self.paths.data)

    def _move_old_data(self):
        """Earlier versions kept their data in a folder named after the app's earlier names, app ID
        or publisher: bring it over once (datafolder.move_old_data). If that didn't finish, this
        opening uses the earlier folder, and the next one tries again."""
        new = Path(self.paths.data)
        use = datafolder.move_old_data(new)
        paths = getattr(self.paths, "_impl", None)
        if use != new and hasattr(paths, "get_data_path"):
            paths.get_data_path = lambda: use

    def _networks_file(self) -> Path:
        """The editable networks file lives in the app's data folder (the bundle is read-only)."""
        path = Path(self.paths.data) / "networks.txt"
        if not path.exists():
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(core.DEFAULT_NETWORKS_FILE, path)
            except OSError:  # a data folder that can't be written: the bundled file (Save then says why)
                return Path(core.DEFAULT_NETWORKS_FILE)
        return path

    def _ports(self) -> dict:
        """The Interface list: {what it shows: interface name}. Windows adapter names can have spaces
        ("Ethernet 2"), so the name is looked up rather than cut from what's shown."""
        try:
            links = core.hardware_links(core.local_interfaces())
        except Exception:
            links = []
        links = [l for l in links if l.active or not l.label.startswith("Ethernet Adapter (")]  # Apple's virtual ports
        return {_(ANY_PORT): None, **{f"{l.name} ({l.label})" if l.active
                                      else tr("{name} ({label}, no link)", name=l.name, label=l.label): l.name
                                      for l in links}}

    def _align_tab_labels(self, *args, **kwargs):
        """macOS centres the tab labels inside the tab view, which can leave them half a pixel
        off the Retina grid and blurry; snap them back onto whole pixels."""
        if self.caps["platform"] != "macos":
            return
        try:
            from rubicon.objc import NSPoint
            for view in self._tab_views():
                scale = view.window.backingScaleFactor if view.window else 2.0
                for sub in view.subviews:
                    if "Segmented" not in str(sub.className):
                        continue
                    origin = view.convertPoint_toView_(sub.frame.origin, None)  # in window coordinates
                    dx = round(origin.x * scale) / scale - origin.x
                    dy = round(origin.y * scale) / scale - origin.y
                    if dx or dy:
                        dy = -dy if view.isFlipped else dy
                        sub.setFrameOrigin(NSPoint(sub.frame.origin.x + dx, sub.frame.origin.y + dy))
        except Exception:
            pass  # purely cosmetic

    def _tab_views(self) -> list:
        """The native tab views: phones' tabs, or on desktops the drawer's."""
        return [tabs._impl.native for tabs in (self.tabs, self.drawer) if tabs is not None]

    # Each column's share of the list's spare width, by its heading (one that isn't here takes 1).
    # Firmware is the widest: it fits "8.7.11 (latest: 8.7.25)" at the window's first size.
    COLUMN_WEIGHTS = {"IP": 1.1, "VLAN": 0.45, "Vendor": 0.8, "MAC": 1.5, "Model": 1.0, "Name": 1.5, "Firmware": 1.9,
                      "Latency": 1.0, "Ethernet": 0.8, "HTTP": 0.55, "HTTPS": 0.6, "SSH": 0.5, "Uptime": 0.7, "Via": 0.7,
                      "Status": 1.3}

    # Linux: what each column typically holds, for its width (the heading's when wider). Names,
    # models and Via are free text: they share what's left, names the most.
    GTK_COLUMN_SAMPLES = {"IP": "192.168.10.200", "VLAN": "4094", "Vendor": "Ubiquiti", "MAC": "00:00:00:00:00:00",
                          "Firmware": "8.7.11 (latest: 8.7.25)", "Latency": "12 ms, 25%",
                          "Ethernet": "100M full \u26a0", "HTTP": "8080 ✓",
                          "HTTPS": "8443 ✓", "SSH": "2222 ✓", "Uptime": "100d23h", "Status": "Multiple issues (3)"}
    GTK_FLEXIBLE = {"Name": 1.4, "Model": 1.0, "Via": 0.6}

    def _first_frame(self) -> dict:
        """The main window's size, 1250×780: on Windows and Linux wider when the screen has room
        (up to 1500, centred), since 1250 cut a scan's names, firmware and statuses short there.
        Never bigger than the screen leaves free (_fit_size): on a short laptop screen (1920×1080
        at 150%) 780 put the bottom, and the Terms of Use page's I agree, under the taskbar. On
        Windows and Linux placed in the free area, since where the system puts a new window, a
        big one's edge (and I agree) could be off the screen."""
        area = self._work_area()
        if self.caps["platform"] not in ("windows", "linux"):
            return {"size": screenfit.fit_size((1250, 780), area, self.MAIN_MARGIN)}
        if area is None:
            try:
                screen = self.screens[0].size  # the primary screen, in CSS pixels
            except Exception:
                return {"size": (1250, 780)}
            area = (0, 0, screen.width, screen.height)
        width = max(1250, min(1500, area[2] - 80))
        size = screenfit.fit_size((width, 780), area, self.MAIN_MARGIN)
        return {"size": size, "position": screenfit.centred(size, area, self.MAIN_MARGIN)}

    def _column_texts(self, titles) -> list:
        """Each column's few longest texts in the list (they stand for the rest), by English heading."""
        def text(value):  # (the name's cell is its status dot and its text)
            return str((value[1] if isinstance(value, tuple) else value) or "")

        rows = list(self.table.data)[:300]
        return [sorted({text(getattr(r, title.lower(), "")) for r in rows}, key=len)[-5:] for title in titles]

    def _shown(self) -> list:
        """Desktops: the device list's columns as they stand, left to right, by accessor (View >
        Columns… switches them on and off)."""
        return [getattr(column, "accessor", None) for column in self.table.columns]

    def _column_weights(self) -> list:
        """COLUMN_WEIGHTS for the columns that show; one the weights don't know takes 1."""
        return [self.COLUMN_WEIGHTS.get(HEADINGS.get(accessor), 1.0) for accessor in self._shown()]

    def _size_columns(self, *args, first: bool = False, **kwargs):
        """Windows: toga sizes the table's columns once, before the window has its width, which left
        them as slivers with no headings. Each column gets the width its heading and longest text
        need, and what's left of the table's width is shared by weight; when the table is too narrow
        for that, the widest columns give up width first (mainview.column_widths). Runs as the rows change, but
        measures only when the table's width or a column's longest texts have changed. macOS: the
        columns start out equal, which cut the firmware short; weighted once at the start (macOS
        then resizes them evenly with the window, and keeps the widths dragged by hand). Linux:
        _size_columns_gtk."""
        if self.caps["platform"] == "linux":
            self._size_columns_gtk()
            return
        if self.caps["platform"] == "macos" and first:
            try:
                view = self.table._impl.native_table
                width = self.table._impl.native.contentSize.width
                columns = list(view.tableColumns)
                weights = self._column_weights()
                if width >= 200 and len(weights) == len(columns):
                    spacing = view.intercellSpacing.width * len(columns)
                    for column, weight in zip(columns, weights):
                        column.width = (width - spacing) * weight / sum(weights)
            except Exception:
                pass  # cosmetic
            return
        if self.caps["platform"] != "windows":
            return
        try:
            view = self.table._impl.native
            width = view.ClientSize.Width
            if width < 200:
                return
            titles = [HEADINGS[accessor] for accessor in self._shown()]
            texts = self._column_texts(titles)
            if getattr(self, "_columns_sized", None) == (width, texts):
                return
            self._columns_sized = (width, texts)
            from System.Windows.Forms import TextRenderer
            font, pad = view.Font, 16
            least = [TextRenderer.MeasureText(column.Text, font).Width + pad for column in view.Columns]
            need = [max(head, max((TextRenderer.MeasureText(t, font).Width for t in column if t), default=0) + pad)
                    for head, column in zip(least, texts)]
            need[0] += 20  # the first column leaves room for an icon
            least[0] += 20

            def letters(count):
                return TextRenderer.MeasureText("0" * count, font).Width + pad

            sizes = mainview.column_widths(need, least, width, self._column_weights(), titles,
                                           letters(NAME_CHARS) + 20, letters(OTHER_CHARS))
            for column, size in zip(view.Columns, sizes):
                column.Width = int(size)
        except Exception:
            pass  # cosmetic

    def _size_columns_gtk(self):
        """Linux: GTK sizes each column to what it holds and the table doesn't scroll sideways, so
        the last columns (Status among them) ended past the window's edge. Each column gets the
        width its heading or longest text takes in the table's font (typical texts while the list
        is empty) and the free-text ones share what's left; when the table is too narrow for that,
        the widest columns give up width first (mainview.column_widths), IP and MAC last, and longer text ends
        in "…". Measures only when the table's width or a column's longest texts have changed.
        Toga makes the columns again whenever the rows change (keeping only their widths), so
        _show_devices forgets the last sizing then."""
        if self.caps["platform"] != "linux":
            return
        try:
            from gi.repository import Gtk, Pango
            scroller, view = self.table._impl.native, self.table._impl.native_table
            width = scroller.get_allocated_width() - 24  # room for the vertical scroll bar
            if width < 200:
                return
            columns = view.get_columns()
            titles = [c.get_title() for c in columns]  # as headed, in the app's language
            english = {_(title): title for title in COLUMNS}
            names = [english.get(t, t) for t in titles]
            texts = (self._column_texts(names) if len(self.table.data)
                     else [[self.GTK_COLUMN_SAMPLES.get(t, "")] for t in names])
            if getattr(self, "_columns_sized", None) == (width, texts):
                return
            self._columns_sized = (width, texts)

            def measure(text):
                return view.create_pango_layout(text).get_pixel_size()[0]

            least = [measure(t) + 16 for t in titles]
            need = [max(head, max((measure(t) for t in column if t), default=0) + 10)
                    for head, column in zip(least, texts)]
            if "Name" in names:  # room for the status dot
                need[names.index("Name")] += 20
            widths = mainview.column_widths(need, least, width, [self.GTK_FLEXIBLE.get(t, 0) for t in names], names,
                                            measure("0" * NAME_CHARS) + 10 + 20, measure("0" * OTHER_CHARS) + 10)
            for column, w in zip(columns, widths):
                column.set_expand(False)
                column.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
                column.set_fixed_width(max(16, int(w)))
                for cell in column.get_cells():
                    if isinstance(cell, Gtk.CellRendererText):
                        cell.set_property("ellipsize", Pango.EllipsizeMode.END)
        except Exception:
            pass  # cosmetic

    def _watch_tab_labels(self):
        """Snap the tab labels after every frame change of the tab view or its label strip, and
        after the window moves to a display with another scale, whatever caused it."""
        if self.caps["platform"] != "macos":
            return
        try:
            from rubicon.objc import Block, ObjCClass, ObjCInstance
            center = ObjCClass("NSNotificationCenter").defaultCenter
            views = self._tab_views()
            pending = []

            def changed(note: ObjCInstance) -> None:
                if not pending:  # one snap per burst of layout changes
                    pending.append(self.loop.call_soon(snapped))

            def snapped():
                pending.clear()
                self._align_tab_labels()

            self._tab_label_block = Block(changed)  # keep the block and the observers alive
            strips = [sub for view in views for sub in view.subviews if "Segmented" in str(sub.className)]
            watched = [("NSViewFrameDidChangeNotification", v) for v in [*views, *strips]]
            watched.append(("NSWindowDidChangeBackingPropertiesNotification", views[0].window))
            self._tab_label_observers = []
            for name, obj in watched:
                if name == "NSViewFrameDidChangeNotification":
                    obj.postsFrameChangedNotifications = True
                self._tab_label_observers.append(
                    center.addObserverForName(name, object=obj, queue=None, usingBlock=self._tab_label_block))
        except Exception:
            pass  # purely cosmetic; the resize and tab-change hooks still snap

    def _android_multicast_lock(self):
        """Android drops broadcasts and multicast in Wi-Fi power save unless an app holds this."""
        if self.caps["platform"] != "android":
            return None
        try:
            from java import jclass  # Chaquopy, part of Briefcase's Android support
            context = self._impl.native.getApplicationContext()
            wifi = context.getSystemService(jclass("android.content.Context").WIFI_SERVICE)
            lock = wifi.createMulticastLock("opendisco")
            lock.setReferenceCounted(False)
            lock.acquire()
            return lock
        except Exception:
            return None

    def _android_back(self):
        """Android: the Back button and back gesture close the page on top (Settings, an update)
        the way a window's close button would, rather than leaving the app. With no page open,
        Back does what it always does."""
        try:
            from java import dynamic_proxy, jclass
            app = self

            class Pressed(dynamic_proxy(jclass("kotlin.jvm.functions.Function1"))):
                def invoke(self, callback):
                    app._back()

            activity = self._impl.native
            return jclass("androidx.activity.OnBackPressedDispatcherKt").addCallback(
                activity.getOnBackPressedDispatcher(), activity, False, Pressed())
        except Exception:
            self._append_log("Couldn't take over the Back button:\n" + traceback.format_exc(), status=False)
            return None

    def _back(self):
        if self._panels:
            self._panels[-1][1]()

    def _fit_phone_table(self):
        """Android: spread the columns over the screen's width and wrap a long name rather than
        push it off the edge, with a thin line between devices."""
        try:
            from java import jclass
            line = jclass("android.graphics.drawable.GradientDrawable")()
            line.setColor(0x33808080)
            line.setSize(1, 2)
            gap = jclass("android.graphics.drawable.InsetDrawable")(line, 0, 6, 0, 6)
            layout = self.table._impl.table_layout
            layout.setStretchAllColumns(True)
            layout.setShrinkAllColumns(True)
            layout.setDividerDrawable(gap)
            layout.setShowDividers(jclass("android.widget.LinearLayout").SHOW_DIVIDER_MIDDLE)
        except Exception:
            pass  # cosmetic

    def _fit_safe_area(self, *args, **kwargs):
        """Phones: keep the content clear of the screen's rounded corners, home bar and cutouts."""
        if self.phone_ui and not self.terms_waiting:  # (an iPad's layout changes after the terms)
            phone.native(self).fit_safe_area(self)

    def _over_main(self, size):
        """Where a window of this size sits centred over the main window, on whatever screen
        that's on (a new window otherwise opens on the primary screen), moved as far as it takes
        to be all on that screen (_work_area)."""
        try:
            (x, y), (width, height) = self.main_window.position, self.main_window.size
        except Exception:
            return None
        position = int(x + (width - size[0]) / 2), int(y + max(40, (height - size[1]) / 3))
        return screenfit.fit_position(position, size, self._work_area())

    def _show_over_main(self, window):
        self._repaint()
        window.show()
        position = self._over_main(tuple(window.size))  # its real size, now its content is laid out
        if position:
            window.position = position

    # -- keeping windows on the screen ---------------------------------------------------
    MAIN_MARGIN = 12  # the main window may come closer to the screen's edges than the rest

    def _work_area(self):
        """(x, y, width, height) of what the main window's screen (before there's a main window,
        the primary screen's) leaves free for windows, the taskbar, menu bar and Dock taken off,
        in the units window sizes and positions are in; None on phones, or when it can't be told,
        and then windows are sized and placed as asked. Windows: the screen's working area, in
        pixels, over its scale (its place over the primary screen's, as toga places windows);
        Linux: the monitor's work area; macOS: the screen's visible frame, turned top-down."""
        if self.caps["mobile"]:
            return None
        try:
            window = getattr(self, "main_window", None)
            screen = window._impl.get_current_screen() if window is not None else self.screens[0]._impl
        except Exception:
            try:
                screen = self.screens[0]._impl
            except Exception:
                return None
        try:
            platform = self.caps["platform"]
            if platform == "windows":
                area, primary = screen.native.WorkingArea, self.screens[0]._impl.dpi_scale
                return (area.X / primary, area.Y / primary, area.Width / screen.dpi_scale,
                        area.Height / screen.dpi_scale)
            if platform == "linux":
                area = screen.native.get_workarea()
                return area.x, area.y, area.width, area.height
            if platform == "macos":
                from rubicon.objc import ObjCClass
                screens = ObjCClass("NSScreen")
                top = screens.screens[0].frame.size.height
                area = (screen.native or screens.mainScreen).visibleFrame  # (no screen yet: the main one)
                return (area.origin.x, top - (area.origin.y + area.size.height), area.size.width,
                        area.size.height)
        except Exception:
            pass
        try:  # the whole screen, then
            origin, size = screen.interface.origin, screen.interface.size
            return origin.x, origin.y, size.width, size.height
        except Exception:
            return None

    def _fit_size(self, size):
        """size, made no bigger than the main window's screen leaves room for (screenfit.fit_size).
        Every new desktop window's size goes through this, mostly by way of _window_frame."""
        return screenfit.fit_size(size, self._work_area())

    def _window_frame(self, size, resizable=True) -> dict:
        """toga.Window's size, position and resizable for a window that would be this size: fitted
        to the screen (_fit_size), centred over the main window and all on its screen
        (_over_main), and resizable when it had to be made smaller, so what's cut off can be
        reached. Every new desktop window goes through this (toga.Window(title=…,
        **self._window_frame(size))), or through _show_panel, which does; one that's a column of
        fixed fields lays them out with _fit_content."""
        fitted = self._fit_size(size)
        return {"size": fitted, "position": self._over_main(fitted),
                "resizable": bool(resizable) or fitted != tuple(size)}

    def _fit_content(self, size, children, margin=14, gap=8):
        """A window's content, for a window that would be this size: children in a column, the last
        of them its row of buttons. When the screen is too short for that size (_fit_size), the
        rest scroll and the buttons stay in view under them. (Toga makes a window at least as big
        as its content needs, so a fixed column would otherwise push the buttons off the screen.)
        Not for content with a text area or table that already takes up the room left (flex)."""
        if self._fit_size(size)[1] >= size[1]:
            return toga.Box(style=Pack(direction=COLUMN, flex=1, margin=margin, gap=gap), children=children)
        *body, buttons = children
        buttons.style.margin = (gap, margin, margin, margin)
        return toga.Box(style=Pack(direction=COLUMN, flex=1), children=[
            toga.ScrollContainer(horizontal=False, style=Pack(flex=1), content=toga.Box(
                style=Pack(direction=COLUMN, margin=(margin, margin, 0, margin), gap=gap), children=body)),
            buttons])

    # -- the desktop main window -------------------------------------------------------
    def _desktop_window(self):
        """Desktops: a row of controls (the mode, the interface, Scan and Stop, the search, Export…,
        Settings and light/dark), the options the mode uses with what the mode does, the filters
        over the device list, the list with the drawer under it in a column on the left, the device
        page beside that column from top to bottom, and the status line."""
        row = Pack(direction=ROW, align_items="center", gap=8)
        self.start_button.style.font_weight = "bold"  # the button the window is for
        # The search box takes the bar's spare room, up to its most width (_fit_search); its count
        # sits before it, right-aligned, and takes the rest. The count and the status line give
        # way when the window is narrow (the count's numbers come first), so a long text can't
        # push the window off the screen.
        self.search_count.style.update(flex=0, text_align="right")
        self._at_least(self.search, mainview.SEARCH_WIDTHS[0])
        try:  # narrower lists in a window that opens narrow (a small screen)
            wide = self.main_window.size.width >= 1340
        except Exception:
            wide = False
        self.mode.style.width = 175 if wide else 160
        self.port.style.width = 180 if wide else 165
        self.saved_login_selection.style.width = 180 if wide else 165
        for label in (self.search_count, self.status):
            self._let_shrink(label)
        self._let_shrink(self.mode_help)
        for button in (self.start_button, self.stop_button):  # as wide as their words: the bar is short of room
            del button.style.width
        bar = [toga.Label(_("Mode")), self.mode, toga.Label(_("Interface")), self.port, self.start_button,
               self.stop_button, self.search_count, self.search, self.export_button, self.recheck_button,
               toga.Button(_("Settings"), on_press=lambda widget, **kwargs: self.preferences())]
        self.theme_button = toga.Button("", on_press=self.on_theme)
        bar.append(self.theme_button)
        self.listen_label = toga.Label(_("Listen (s)"))
        # The options the picked mode uses (on_mode fills them), on one row: the scan's options,
        # then the login check's; under them, on a line of its own, what the mode does. The row
        # keeps the height of its tallest option so the device list stays put across mode
        # switches (including Demo Mode).
        del self.mode_help.style.flex
        self.mode_help.style.margin_left = 0
        self.scan_options_row = toga.Box(style=Pack(direction=ROW, align_items="center", gap=8))
        self.cred_options_row = toga.Box(style=Pack(direction=ROW, align_items="center", gap=8, flex=1,
                                                    margin_left=8))
        self.options_row = self.scan_options_row
        tallest = toga.Box(style=Pack(width=0, height=self._tallest(self.deep, self.listen, self.check_default_login,
                                                                    self.saved_login_selection)))
        self.options_holder = toga.Box(style=Pack(direction=ROW, align_items="center"),
                                       children=[tallest, self.scan_options_row, self.cred_options_row])
        self.options_area = toga.Box(style=Pack(direction=COLUMN, gap=4),
                                     children=[self.options_holder, self.mode_help])
        self.filter_buttons = {
            name: toga.Button("", on_press=lambda widget, name=name, **kwargs: self._pick_filter(name))
            for name, _title in mainview.FILTERS}
        self._update_filter_buttons(())
        # Arrows that fold the drawer down (the whole list shows) and the device pane to the right
        self.drawer_button = toga.Button("", on_press=lambda widget, **kwargs: self._toggle_pane("drawer"))
        self.pane_button = toga.Button("", on_press=lambda widget, **kwargs: self._toggle_pane("pane"))
        filters = toga.Box(style=row, children=[*self.filter_buttons.values(), toga.Box(style=Pack(flex=1)),
                                                self.hidden_button, self.drawer_button, self.pane_button])
        self._update_fold_buttons()
        self.list_area = toga.Box(style=Pack(direction=COLUMN, flex=1), children=[self._start_screen()])
        self.drawer_area = toga.Box(style=Pack(direction=COLUMN, flex=1), children=[self.drawer])  # (its outline)
        # The left column: the device list, and the drawer (Terminal, On the wire, …) under it; the
        # device pane beside the column, from top to bottom. (Toga names a split by its divider:
        # VERTICAL is side by side.)
        self.left = toga.SplitContainer(
            content=[(pane, share) for pane, share in zip((self.list_area, self.drawer_area),
                                                          mainview.flex(self.panes["upper"]))],
            direction=toga.SplitContainer.HORIZONTAL, style=Pack(flex=1))
        self.body = toga.SplitContainer(
            content=[(pane, share) for pane, share in zip((self.left, self.device_area),
                                                          mainview.flex(self.panes["list"]))],
            direction=toga.SplitContainer.VERTICAL, style=Pack(flex=1))
        footer = [self.spinner, self.status]
        if self.caps["aliases"]:
            footer.append(self.hold_button)
        footer.append(toga.Label(_(COPYRIGHT)))
        return toga.Box(style=Pack(direction=COLUMN, margin=10, gap=8), children=[
            toga.Box(style=row, children=bar),
            self.options_area,
            filters,
            self.body,
            toga.Box(style=row, children=footer),
        ])

    def _let_shrink(self, label, lines=False):
        """A label that gives way: where the window is too narrow for its text, the text ends in
        "…" (or is cut at the label's edge) instead of setting the window's least width. A long
        status line (the demo's, in Spanish) made the window wider than a 1280 screen. The label
        needs flex in its row, which gives it the room that's left. lines: its text has several
        lines (only GTK ends each of those in "…")."""
        impl = label._impl
        hint = impl.rehint

        def shrinking():
            hint()
            width = label.intrinsic.width  # what its words need, kept for _fit_search
            label.natural_width = getattr(width, "value", width) or 0
            label.intrinsic.width = at_least(0)

        impl.rehint = shrinking
        try:
            if self.caps["platform"] == "linux":
                from gi.repository import Pango
                impl.native.set_ellipsize(Pango.EllipsizeMode.END)
            elif self.caps["platform"] == "macos" and not lines:
                impl.native.cell.lineBreakMode = 4  # NSLineBreakByTruncatingTail
            elif self.caps["platform"] == "windows" and not lines:
                impl.native.AutoEllipsis = True
        except Exception:
            pass  # cut at the label's edge, then

    @staticmethod
    def _at_least(widget, width):
        """A widget that is never narrower than width but takes more where its row gives it
        (flex), without its own size setting a larger least width for the window."""
        impl = widget._impl
        hint = getattr(impl, "rehint", None)
        if hint is not None:  # (a test backend may have none)
            def least():
                hint()
                widget.intrinsic.width = at_least(width)

            impl.rehint = least
        widget.style.flex = 1

    def _fit_search(self):
        """Desktops: the search box as wide as the bar's spare room allows, up to its most width
        (mainview.search_room), the count before it taking the rest. Asked again as the window
        is resized and the count changes. The window's least width doesn't change with it."""
        if self.caps["mobile"]:
            return
        try:
            spare = self.search.layout.content_width + self.search_count.layout.content_width
            need = getattr(self.search_count, "natural_width", 0) if self.search_count.text else 0
        except Exception:
            return  # not laid out yet
        width, count_flex = mainview.search_room(spare, need)
        if abs((self.search_count.style.flex or 0) - count_flex) > 0.005:
            self.search_count.style.flex = count_flex

    def _start_screen(self):
        """In the list's place until the first scan: what the app is for, and three ways to begin,
        each with what it does (the mode's own description)."""
        choices = []
        for mode, text in START_CHOICES:
            found = next((m for m in self.modes if m[0] == mode), None)
            if found is not None:
                button = toga.Button(_(text), style=Pack(width=170),
                                     on_press=lambda widget, mode=mode, **kwargs: self._start_mode(mode))
                choices.append(toga.Box(style=Pack(direction=ROW, align_items="center", gap=12),
                                        children=[button, toga.Label(i18n.fill(_(found[1]), 84))]))
        self.start_screen = toga.ScrollContainer(style=Pack(flex=1), content=toga.Box(
            style=Pack(direction=COLUMN, margin=24, gap=14), children=[
                toga.Label(_("Find the Ubiquiti gear on this network"), style=Pack(font_weight="bold", font_size=18)),
                toga.Label(i18n.fill(_("Pick a scan to begin. The devices it finds are listed here, each with "
                                       "what to check."), 100)),
                *choices]))
        return self.start_screen

    def _start_mode(self, mode):
        """A start screen button: its mode picked in the bar, and started."""
        if self.running or self.starting:
            return
        if "--demo" in next(m[2] for m in self.modes if m[0] == mode):
            self.try_demo()
            return
        self.mode.value = _(mode)
        asyncio.create_task(self.on_start(None))

    def _show_list(self):
        """Desktops: the device list in the start screen's place, from the first scan on."""
        if self.start_screen is None:
            return
        screen, self.start_screen = self.start_screen, None
        self.list_area.remove(screen)
        self.list_area.add(self.table)
        for wait in (0.1, 0.5):  # once it has its width (the rows are sized to it as they come, too)
            self.loop.call_later(wait, lambda: self._size_columns(first=True))

    def _mode_option_rows(self, mode) -> tuple[list, list]:
        """Desktops: (scan_row_widgets, cred_row_widgets) for the picked mode."""
        name, _description, flags, needs = mode
        if "--tunnel" in flags:  # its window asks what it needs
            return [], []
        if "--demo" in flags:  # the demo network is the same whatever is switched on: on_mode greys these
            return ([self.aliases, self.discovered] if self.caps["aliases"] else []) + [self.deep], \
                [self.check_default_login, self.use_credentials, self.saved_login_selection]
        scan_row = [self.aliases, self.discovered] if self.caps["aliases"] and name != "Quick" else []
        if "--listen" not in flags:
            scan_row.append(self.deep)
        if self.offers_listening and needs in ("listen", "vlans"):
            scan_row += [self.listen_label, self.listen]
        cred_row = ([] if "--listen" in flags
                    else [self.check_default_login, self.use_credentials, self.saved_login_selection])
        return scan_row, cred_row

    def _mode_options(self, mode) -> list:
        """Desktops: the options a mode uses, as a flat list."""
        scan_row, cred_row = self._mode_option_rows(mode)
        return [*scan_row, *cred_row]

    @staticmethod
    def _tallest(*widgets) -> float:
        """The height of the tallest of some widgets, as each says it needs before any window has
        laid it out; 0 if none can say."""
        heights = []
        for widget in widgets:
            try:
                widget._impl.rehint()
                heights.append(float(getattr(widget.intrinsic.height, "value", widget.intrinsic.height)))
            except Exception:
                pass
        return max(heights, default=0)

    def _fit_desktop(self):
        """Once the main window is up: Scan as the button to press, the dots drawn smoothly, and
        the device pane and the drawer hidden if that's how they were left."""
        try:
            if self.caps["platform"] == "linux":
                self.start_button._impl.native.get_style_context().add_class("suggested-action")
                from gi.repository import Gtk  # the list scrolls sideways when it's too narrow (Toga: never)
                self.table._impl.native.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
                # and its scroll bars stay in view while there's more to scroll to (GTK's overlay
                # bars hide until the pointer moves: nothing showed more columns to the right)
                self.table._impl.native.set_overlay_scrolling(False)
            elif self.caps["platform"] == "windows":  # (256 colours otherwise: ragged edges)
                from System.Windows.Forms import ColorDepth
                self.table._impl.native.SmallImageList.ColorDepth = ColorDepth.Depth32Bit
        except Exception:
            pass  # cosmetic
        for which in ("pane", "drawer"):
            if not self.panes[which]:  # after the first layout has placed the dividers
                self.loop.call_later(0.3, self._set_collapsed, which, True)
        self._watch_list_width()

    def _watch_list_width(self):
        """Dragging a divider, or hiding the device pane, changes the list's width while the
        window keeps its own: the columns are fitted to it again (_size_columns), a moment later
        and once per burst. Linux and Windows; macOS's table resizes its columns itself."""
        waiting = []

        def fit():
            waiting.clear()
            self._size_columns()

        def changed(*args):
            if not waiting:
                waiting.append(self.loop.call_later(0.05, fit))

        try:
            if self.caps["platform"] == "linux":
                self.table._impl.native.connect("size-allocate", changed)
            elif self.caps["platform"] == "windows":
                self.table._impl.native.Resize += changed
                self._list_width_handler = changed  # (kept alive)
        except Exception:
            pass  # the columns are still fitted as the rows change and the window is resized

    # -- the filters over the list -----------------------------------------------------
    def _update_filter_buttons(self, listed) -> dict:
        """Each filter button's count: the listed devices it finds, within the search typed (the
        rule the rows follow: mainview.filter_counts). The one picked is ticked and bold. Returns
        the counts."""
        counts = mainview.filter_counts(listed, self.search.value or "")
        for name, button in self.filter_buttons.items():
            picked = name == self.filter
            text = tr("{filter} ({count})", filter=_(mainview.filter_title(name)), count=counts[name])
            text = f"✓ {text}" if picked else text
            if button.text != text:
                button.text = text
            weight = "bold" if picked else "normal"
            if button.style.font_weight != weight:
                button.style.font_weight = weight
        return counts

    def _pick_filter(self, name):
        self.filter = name
        self._show_devices(self._all_devices(), check_firmware=False)

    # -- the device pane and the drawer --------------------------------------------------
    def _split_of(self, which):
        """The split whose second pane is the device pane ("pane") or the drawer ("drawer"), and
        the setting that keeps its divider's place."""
        return (self.body, "list") if which == "pane" else (self.left, "upper")

    def _split_place(self, split):
        """Where a split's divider is: (its first pane's share of the split, the split's length in
        pixels or None where that isn't asked for); None when the place can't be told (Toga's
        splits don't say: each platform's own widget is asked)."""
        try:
            impl, platform = split._impl, self.caps["platform"]
            across = split.direction == toga.SplitContainer.VERTICAL  # side by side
            length = None
            if platform == "linux":
                length = impl.native.get_allocated_width() if across else impl.native.get_allocated_height()
                share = impl.native.get_position() / length
            elif platform == "windows":
                share = impl.get_position()
                length = impl.native.Width if across else impl.native.Height  # (for the 2-pixel rule)
            elif platform == "macos":
                first, whole = impl.sub_containers[0].native.frame.size, impl.native.frame.size
                length = whole.width if across else whole.height
                share = (first.width if across else first.height) / length
            else:
                return None
        except Exception:
            return None
        return (float(share), float(length) if length else None) if 0 < share < 1 else None

    @property
    def panes(self) -> dict:
        """The main window's layout: the dividers' places and which parts show (mainview.layout).
        It's settings.json's own entry, the one place it's kept; _set_layout changes it."""
        return mainview.layout(self.settings.get(mainview.LAYOUT_KEY))

    def _set_layout(self, **changes):
        self.settings[mainview.LAYOUT_KEY] = mainview.layout({**self.panes, **changes})

    def _remember_layout(self):
        """Note where the dividers are (those of the parts that show) for settings.json. One that
        is still where its saved place put it keeps that place to the digit (mainview.kept_share):
        read back from the window it's a pixel off, which made every quit save it anew."""
        if self.body is None or self.main_window.content is not self.main_content:  # (the terms are showing)
            return
        panes, shares = self.panes, {}
        for which in ("pane", "drawer"):
            split, key = self._split_of(which)
            place = self._split_place(split) if panes[which] else None
            if place is not None:
                shares[key] = mainview.kept_share(panes[key], *place)
        self._set_layout(**shares)

    def _set_collapsed(self, which, hidden: bool) -> bool:
        """Hide or show the device pane or the drawer, the platform's own way: the rest of the
        split takes its room, and it comes back where its divider was."""
        split, key = self._split_of(which)
        try:
            impl, platform = split._impl, self.caps["platform"]
            if platform == "linux":
                second = impl.sub_containers[1]
                second.set_no_show_all(hidden)  # (or the next show_all() brings it back)
                second.set_visible(not hidden)
            elif platform == "windows":
                impl.native.Panel2Collapsed = hidden
                impl.resize_content()
            elif platform == "macos":
                # (setHidden:, not .hidden =: rubicon takes that as a Python attribute, and nothing hides)
                impl.sub_containers[1].native.setHidden(hidden)
                impl.native.adjustSubviews()
                if not hidden:  # (it comes back with no size of its own)
                    whole = impl.native.frame.size
                    across = split.direction == toga.SplitContainer.VERTICAL
                    impl.native.setPosition(self.panes[key] * (whole.width if across else whole.height),
                                            ofDividerAtIndex=0)
                # Toga lays out what a split holds when the split itself is resized, not when a pane
                # beside it is hidden: once Cocoa has moved the panes, every split in it lays out its
                # panes' content again.
                def relayout():
                    for widget in mainview.widgets(split):
                        if isinstance(widget, toga.SplitContainer):
                            for container in widget._impl.sub_containers:
                                if container.content:
                                    container.content.interface.refresh()
                self.loop.call_later(0.05, relayout)
            else:
                return False
        except Exception:
            self._append_log("Couldn't change the window's layout:\n" + traceback.format_exc(), False)
            return False
        return True

    def _toggle_pane(self, which):
        """View > Show or hide the device pane / the drawer; remembered in settings.json."""
        if self.body is None or self.terms_waiting:
            return
        showing = self.panes[which]
        if showing:
            self._remember_layout()  # where its divider is, to come back to
        if not self._set_collapsed(which, showing):
            self.status.text = _("That part of the window can't be hidden here.")
            return
        self._set_layout(**{which: not showing})
        self._save_settings()
        self._update_fold_buttons()

    def _update_fold_buttons(self):
        """The arrows point the way their part goes: down to fold the drawer away, up to bring it
        back; right to fold the device pane away, left to bring it back."""
        if self.drawer_button is None:
            return
        shown = self.panes
        self.drawer_button.text = "▾" if shown["drawer"] else "▴"
        self.pane_button.text = "▸" if shown["pane"] else "◂"
        self._set_tip(self.drawer_button, _("Hide the drawer") if shown["drawer"] else _("Show the drawer"))
        self._set_tip(self.pane_button, _("Hide the device pane") if shown["pane"] else _("Show the device pane"))

    def _show_tab(self, title):
        """Bring a tab to the front by its title as shown, in the device pane or, on desktops, the
        drawer, which opens if it was hidden (a new SSH session would be out of sight)."""
        for which, tabs in (("pane", self.tabs), ("drawer", self.drawer)):
            if tabs is not None and any(tab.text == title for tab in tabs.content):
                tabs.current_tab = title
                if self.body is not None and not self.panes[which]:
                    self._toggle_pane(which)
                return

    # -- light and dark ----------------------------------------------------------------
    def _system_dark(self) -> bool:
        """Linux: whether the desktop asks for dark: GTK's own setting as the app opens, or
        GNOME's colour scheme, which GTK 3 doesn't follow by itself."""
        if self.caps["platform"] != "linux":
            return False
        try:
            from gi.repository import Gio, Gtk
            if Gtk.Settings.get_default().get_property("gtk-application-prefer-dark-theme"):
                return True
            source = Gio.SettingsSchemaSource.get_default()  # (asking for a schema that isn't there ends the app)
            schema = source.lookup("org.gnome.desktop.interface", True) if source else None
            if schema is not None and schema.has_key("color-scheme"):
                return Gio.Settings.new("org.gnome.desktop.interface").get_string("color-scheme") == "prefer-dark"
        except Exception:
            pass
        return False

    def _theme_look(self):
        """Linux: True (dark) or False where the theme decides the look whatever the app asks, else
        None. With GTK_THEME set GTK takes no notice of the app's wish, and a theme that is dark by
        its name has no light side to turn to: the app then goes by what shows, so the Terminal's
        page isn't white in a dark window (or dark in a light one)."""
        if self.caps["platform"] != "linux":
            return None
        try:
            forced = os.environ.get("GTK_THEME")
            if forced:
                return mainview.dark_by_name(forced)
            from gi.repository import Gtk
            if mainview.dark_by_name(Gtk.Settings.get_default().get_property("gtk-theme-name")):
                return True
        except Exception:
            pass
        return None

    def _wants_dark(self) -> bool:
        """Whether the app is to show dark: Settings' Appearance, or with "System" the system's
        (on Windows light: its dark look is the app's own painting, not tried on a PC yet, so
        nobody gets it without picking Dark)."""
        saved = self.settings.get(mainview.APPEARANCE_KEY)
        if self.caps["platform"] in PAINTS_APPEARANCE:  # painted only when asked for by name: System is light there
            return mainview.wants_dark(saved, False, follows_system=False)
        if self.caps["platform"] == "linux":
            if self.theme_look is not None:  # the theme's own look, which the app can't change
                return self.theme_look
            return mainview.wants_dark(saved, self.system_dark)
        try:
            return mainview.wants_dark(saved, bool(self.dark_mode))
        except Exception:
            return mainview.wants_dark(saved, False)

    def _apply_appearance(self):
        """The whole app light or dark, as Settings' Appearance or the bar's button last chose,
        each platform's own way: macOS's app appearance, GTK's prefer-dark setting; on Windows,
        whose controls have neither, the app's own colours (_paint). The Terminal's page turns
        with it."""
        platform = self.caps["platform"]
        choice = mainview.appearance(self.settings.get(mainview.APPEARANCE_KEY))
        try:
            if platform in PAINTS_APPEARANCE:
                self._paint(self._wants_dark())
            elif platform == "macos":
                from rubicon.objc import ObjCClass
                name = {"light": "NSAppearanceNameAqua", "dark": "NSAppearanceNameDarkAqua"}.get(choice)
                ObjCClass("NSApplication").sharedApplication.appearance = (
                    ObjCClass("NSAppearance").appearanceNamed(name) if name else None)  # None: the system's
            elif platform == "linux":
                from gi.repository import Gtk
                Gtk.Settings.get_default().set_property("gtk-application-prefer-dark-theme", self._wants_dark())
        except Exception:
            self._append_log("Couldn't switch between light and dark:\n" + traceback.format_exc(), False)
        self.dark = self.painted if platform in PAINTS_APPEARANCE else self._wants_dark()
        if platform not in PAINTS_APPEARANCE:
            for root in self._paint_roots():
                self._own_colours(root, self.dark)
        # the bar's button, a sun or a moon: the look it switches to, named when hovered over
        self.theme_button.text = "☀" if self.dark else "☾"
        self._set_tip(self.theme_button, _("Light") if self.dark else _("Dark"))
        if self.term:
            self.term.set_theme(self.dark)
        if self.device_page:
            self.device_page.set_theme(self.dark)
        self._outline_parts()
        if self.close_settings and self.look_picker is not None:  # Settings is open: its list says the same
            shown = _(mainview.APPEARANCES[choice])
            if self.look_picker.value != shown:
                self.look_picker.value = shown

    # Windows only (PAINTS_APPEARANCE), and not tried on a Windows PC yet: every step is guarded, and
    # a failure leaves the light look.
    def _paint(self, dark: bool):
        """Windows: the app's own dark colours (DARK) on its own widgets, through Toga's styles:
        windows' and boxes' backgrounds, labels, buttons, text boxes, the device list and the
        drawer's text panes (the device page and the Terminal turn by themselves: set_theme); and
        back to the system's. With them, where Windows has a way: a dark title bar, dark scroll
        bars on the lists and text panes, and the menu bar's colours (_paint_native). If the painting fails part-way, the light look is put back.
        Until dark is first painted nothing is touched, natively either: the light look is the
        one Windows gives, as before there was a dark one."""
        if not dark and not self.ever_painted:
            return
        self.ever_painted = True
        self.painted = False
        try:
            for root in self._paint_roots():
                self._paint_tree(root, dark)
            self.painted = dark
        except Exception:
            self._append_log("Couldn't paint the dark look:\n" + traceback.format_exc(), False)
            for root in self._paint_roots():
                try:
                    self._paint_tree(root, False)
                except Exception:
                    pass
        self._paint_native(self.painted)

    def _outline_parts(self):
        """macOS: the device list and the drawer get the same thin, rounded outline as the device
        page draws round itself (devicepage.EDGE), in place of their own different borders (the
        list's square frame, the tab view's grey box); its colour turns with the look. The outline
        is the border of the box each is in, which keeps it a pixel clear (_edge_room). Elsewhere the platform's own
        borders stay. (rubicon's setters by name: assigning some properties does nothing.)"""
        if self.caps["platform"] != "macos" or self.drawer_area is None:
            return
        try:
            import ctypes
            colour = devicepage.EDGE["dark" if self.dark else "light"]
            if colour not in self._edge_colours:  # (made once each, and kept: a layer doesn't own it)
                graphics = ctypes.CDLL("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics")
                graphics.CGColorCreateSRGB.restype = ctypes.c_void_p
                graphics.CGColorCreateSRGB.argtypes = [ctypes.c_double] * 4
                self._edge_colours[colour] = graphics.CGColorCreateSRGB(
                    *(int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)), 1.0)
            tab_layer = self.drawer._impl.native.layer
            if tab_layer is None:  # (not on screen yet: done again once it is, _opened)
                return
            for box in (self.list_area, self.drawer_area):
                view = box._impl.native
                view.setWantsLayer(True)
                layer = view.layer
                layer.setBorderWidth(1.0)
                layer.setCornerRadius(6.0)
                layer.setMasksToBounds(True)
                layer.setBorderColor(ctypes.cast(self._edge_colours[colour], type(layer.borderColor)))
            # what's inside is rounded too, a pixel less, so its square corners don't cover the
            # outline's curve
            inner = [self.drawer._impl.native]
            if isinstance(self.table, toga.Table):
                inner.append(self.table._impl.native)
            for view in inner:
                view.setWantsLayer(True)
                view.layer.setCornerRadius(5.0)
                view.layer.setMasksToBounds(True)
            for layer in list(tab_layer.sublayers or ()):  # the tab view's grey box
                if str(layer.name) == "NSTabViewBezel":
                    layer.setHidden(True)
            if isinstance(self.table, toga.Table):
                self.table._impl.native.setBorderType(0)  # NSNoBorder
                # full width, as it was: without its frame, "automatic" turns to inset rows
                self.table._impl.native_table.setStyle(1)  # NSTableViewStyleFullWidth
        except Exception:
            self._append_log("Couldn't outline the window's parts:\n" + traceback.format_exc(), False)

    def _paint_roots(self) -> list:
        """What gets painted: every window's content, and the main window's parts that are held
        while they don't show (the device list behind the start screen, the options a mode
        doesn't use, the main content behind the terms of use)."""
        held = [getattr(self, name, None) for name in ("main_content", "table", "start_screen", "aliases",
                                                       "discovered", "deep", "listen", "listen_label",
                                                       "check_default_login", "use_credentials",
                                                       "saved_login_selection", "scan_options_row",
                                                       "cred_options_row")]
        held += getattr(self, "settings_pages", [])  # Settings' sections not shown at the moment
        contents = [window.content for window in self.windows if not window.closed]
        return [widget for widget in [*contents, *held] if widget is not None]

    def _paint_tree(self, root, dark: bool):
        for widget in mainview.widgets(root):
            kind = type(widget).__name__
            # (own_colours: a widget that has colours of its own, a tool window's warning band and grey lines)
            own = getattr(widget, "own_colours", False)
            if isinstance(own, dict):
                self._set_own_colours(widget, own, dark)
            if kind in DARK_SKIPPED or own:
                continue
            if not dark:  # the system's own again (the app sets no colours anywhere else)
                del widget.style.background_color
                del widget.style.color
            else:
                widget.style.color = DARK["text"]
                if kind != "Label":  # (a label shows what's behind it)
                    widget.style.background_color = (DARK["field"] if kind in DARK_FIELDS else
                                                     DARK["button"] if kind == "Button" else DARK["window"])

    @staticmethod
    def _set_own_colours(widget, colours: dict, dark: bool) -> None:
        background, text = colours[dark]
        if background:
            widget.style.background_color = background
        if text:
            widget.style.color = text

    def _own_colours(self, root, dark: bool) -> None:
        """Where the app doesn't paint (macOS, Linux: the system turns the rest), the widgets with
        colours of their own for light and dark (a tool window's warning band) turn with the look."""
        for widget in mainview.widgets(root):
            own = getattr(widget, "own_colours", False)
            if isinstance(own, dict):
                self._set_own_colours(widget, own, dark)

    def _paint_native(self, dark: bool):
        """Windows' own dark touches, each tried by itself: the title bar (DWM's immersive dark
        mode), the window's own background, the menu bar's colours, and dark scroll bars on lists
        and text panes (the DarkMode_Explorer theme)."""
        try:
            import ctypes
            from System.Drawing import Color, SystemColors
        except Exception:
            return
        for window in self.windows:
            try:
                if window.closed:
                    continue
                handle = ctypes.c_void_p(int(window._impl.native.Handle.ToString()))
                value = ctypes.c_int(1 if dark else 0)
                for attribute in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (19 before Windows 10 2004)
                    if ctypes.windll.dwmapi.DwmSetWindowAttribute(handle, attribute, ctypes.byref(value),
                                                                  ctypes.sizeof(value)) == 0:
                        break
            except Exception:
                pass
            try:  # the window itself, which shows around its content
                window._impl.native.BackColor = Color.FromArgb(0x20, 0x20, 0x20) if dark else SystemColors.Control
            except Exception:
                pass
            try:
                strip = window._impl.native.MainMenuStrip
                if strip is not None:
                    strip.BackColor = Color.FromArgb(0x20, 0x20, 0x20) if dark else SystemColors.Control
                    strip.ForeColor = Color.FromArgb(0xF0, 0xF0, 0xF0) if dark else SystemColors.ControlText
            except Exception:
                pass
        for root in self._paint_roots():
            self._theme_scroll_bars(root, dark, ctypes)

    def _theme_scroll_bars(self, root, dark: bool, ctypes):
        for widget in mainview.widgets(root):
            if type(widget).__name__ in ("Table", "Tree", "MultilineTextInput"):
                try:
                    handle = ctypes.c_void_p(int(widget._impl.native.Handle.ToString()))
                    ctypes.windll.uxtheme.SetWindowTheme(handle, "DarkMode_Explorer" if dark else "Explorer", None)
                except Exception:
                    pass

    def _repaint(self):
        """Windows: a window or a page made while the dark look is on gets it too."""
        if self.painted:
            self._paint(True)

    def _set_tip(self, widget, text):
        """A widget's hover text, where the platform's widget takes one (Toga has none of its own)."""
        try:
            if self.caps["platform"] == "linux":
                widget._impl.native.set_tooltip_text(text)
            elif self.caps["platform"] == "macos":
                widget._impl.native.toolTip = text
            elif self.caps["platform"] == "windows":
                if getattr(self, "_tips", None) is None:
                    from System.Windows.Forms import ToolTip
                    self._tips = ToolTip()
                self._tips.SetToolTip(widget._impl.native, text)
        except Exception:
            pass

    def on_theme(self, widget, **kwargs):
        """The bar's light/dark button: the other of what shows now, kept in the settings."""
        self.settings[mainview.APPEARANCE_KEY] = "light" if self.dark else "dark"
        self._save_settings()
        self._apply_appearance()

    # -- the list's columns (View > Columns…) --------------------------------------------
    def show_columns(self, *args, **kwargs):
        """View > Columns…: a switch per column, the list changing as they're flipped. Exports
        carry every column whatever shows here."""
        if self._already_open(self.close_columns):
            return
        hidden = mainview.hidden_columns(self.settings.get(mainview.COLUMNS_KEY), COLUMNS)
        switches = [toga.Switch(_(heading), value=heading.lower() not in hidden,
                                on_change=lambda widget, accessor=heading.lower(), **kwargs:
                                self._column_switched(accessor, widget.value))
                    for heading in mainview.column_order(COLUMNS) if heading.lower() != mainview.FIXED_COLUMN]

        def closed():
            self.close_columns = None

        def done(widget, **kwargs):
            close, self.close_columns = self.close_columns, None
            if close:
                close()

        content = toga.Box(style=Pack(direction=COLUMN, flex=1, margin=14, gap=8), children=[
            toga.Label(self._wrap(_("The columns the device list shows. Name, with the status dot, always "
                                    "shows. Exports always have every column."))),
            toga.ScrollContainer(horizontal=False, style=Pack(flex=1), content=toga.Box(
                style=Pack(direction=COLUMN, gap=6), children=switches)),
            toga.Box(style=Pack(direction=ROW), children=[toga.Box(style=Pack(flex=1)),
                                                          toga.Button(_("Done"), on_press=done)])])
        # (_show_panel fits it to the screen; the switches scroll when it's shorter than they need)
        self.close_columns = self._show_panel(_("Columns"), content, (420, 480), on_close=closed, resizable=True)

    def _column_switched(self, accessor, shown: bool):
        hidden = mainview.hidden_columns(self.settings.get(mainview.COLUMNS_KEY), COLUMNS)
        (hidden.discard if shown else hidden.add)(accessor)
        self.settings[mainview.COLUMNS_KEY] = sorted(hidden)
        self._save_settings()
        self._apply_columns()

    def _apply_columns(self):
        """Make the table's columns the ones switched on, in the list's order; the sorting, its
        arrow and the widths follow what shows (_shown)."""
        wanted = [heading.lower() for heading in
                  mainview.shown_columns(self.settings.get(mainview.COLUMNS_KEY), COLUMNS)]
        selected = getattr(self.table.selection, "key", None)
        try:
            for accessor in [a for a in self._shown() if a not in wanted]:
                self.table.remove_column(self._shown().index(accessor))
            for index, accessor in enumerate(wanted):
                if accessor not in self._shown():
                    self.table.insert_column(index, AccessorColumn(_(HEADINGS[accessor]), accessor))
        except Exception:
            self._append_log("Couldn't change the list's columns:\n" + traceback.format_exc(), False)
            self.status.text = _("The columns change the next time OpenDisco opens.")
        if self.sort and self.sort[0] not in self._shown():  # sorted by a column that's gone: the usual order
            self.settings.pop(records.SORT_KEY, None)
            self._save_settings()
            self._show_devices(self._all_devices())
        self._reselect(selected)  # (Linux makes the rows again with the columns)
        self._columns_sized = None
        if self.caps["platform"] == "linux":
            self._sorting_gtk()
        self._show_sort_arrow()
        self._size_columns(first=True)

    # -- talking to the worker thread ------------------------------------------
    def _from_worker(self, fn, *args):
        self.loop.call_soon_threadsafe(fn, *args)

    def _start_log(self, first: str):
        """A scan's start empties the Log: its first line, the time and what was started. The device
        page's lines that stay true follow it (devicepage.Pane.lasting: why it gave way to text;
        on Windows, that navigation couldn't be closed), so they're still there to read after the
        next scan."""
        if getattr(self, "_log_flush_handle", None) is not None:
            self._log_flush_handle.cancel()
            self._log_flush_handle = None
        if hasattr(self, "_log_pending"):
            self._log_pending.clear()
        self.log.value = f"{time.strftime('%H:%M:%S')}  {first}\n"
        for line in (self.device_page.lasting if self.device_page is not None else self.page_lasting):
            self.log.value += line + "\n"
        self._log_full = [self.log.value]

    def _write_log_chunk(self, chunk: str):
        """Append `chunk` to the Log widget, trimming the display to LOG_KEEP while preserving
        _start_log as the sole ast.Assign to self.log.value."""
        current = self.log.value or ""
        if len(current) + len(chunk) <= LOG_KEEP:
            self.log.value += chunk
        else:
            combined = current + chunk
            cut = len(combined) - LOG_KEEP
            nl = combined.find("\n", cut)
            trimmed = combined[nl + 1:] if nl != -1 else combined[cut:]
            setattr(self.log, "value", trimmed)
        self.log.scroll_to_bottom()

    def _flush_log(self):
        self._log_flush_handle = None
        if not self._log_pending:
            return
        chunk = "".join(self._log_pending)
        self._log_pending.clear()
        self._write_log_chunk(chunk)

    def _full_log(self) -> str:
        """Full untrimmed log text for exports (flushing any buffered lines first)."""
        self._flush_log()
        return "".join(self._log_full) if getattr(self, "_log_full", None) else (self.log.value or "")

    def _append_log(self, msg, status=True):
        line = msg.rstrip("\n") + "\n"
        if not hasattr(self, "_log_full"):
            self._log_full = []
        if not hasattr(self, "_log_pending"):
            self._log_pending = []
        self._log_full.append(line)
        if msg.strip() and status:
            self.status.text = msg.strip().splitlines()[-1][:140]
        loop = getattr(self, "loop", None)
        if loop is None or not loop.is_running():
            self._write_log_chunk(line)
            return
        if getattr(self, "_log_flush_handle", None) is None:
            self._write_log_chunk(line)
            self._log_flush_handle = loop.call_later(0.1, self._flush_log)
        else:
            self._log_pending.append(line)

    def _ask_password(self, reason: str):
        """Called from the worker thread by core.authorize_sudo: ask on the UI thread and wait."""
        answer, done = {}, threading.Event()

        def show():
            box = util.no_password_autofill(toga.PasswordInput(style=Pack(flex=1)))

            def finish(value):
                if done.is_set():
                    return
                self.cancel_password = None
                answer["password"] = value
                window.close()
                done.set()

            box.on_confirm = lambda widget: finish(box.value)
            window = toga.Window(title=_("Administrator password"), closable=False,
                                 **self._window_frame((460, 170), resizable=False))
            window.content = self._fit_content((460, 170), [
                toga.Label(reason),
                toga.Label(_("It's passed straight to sudo and not stored.")),
                box,
                toga.Box(style=Pack(direction=ROW, gap=8), children=[
                    toga.Box(style=Pack(flex=1)),
                    toga.Button(_("Cancel"), on_press=lambda w: finish(None)),
                    toga.Button(_("OK"), on_press=lambda w: finish(box.value))])], gap=10)
            self._show_over_main(window)
            box.focus()
            self.cancel_password = lambda: finish(None)  # quitting must not leave the scan waiting

        self._from_worker(show)
        done.wait()
        return answer.get("password")

    # -- scanning --------------------------------------------------------------
    def _selected_mode(self):
        """The mode picked, by its English name (the list shows each in the app's language)."""
        return next(m for m in self.modes if _(m[0]) == self.mode.value)

    def on_mode(self, widget, **kwargs):
        name, description, flags, needs = self._selected_mode()
        self.mode_help.text = i18n.fill(_(description), 44) if self.caps["mobile"] else _(description)
        forced = needs == "vlans"  # these always probe through temporary addresses
        if self.caps["aliases"]:
            # Turned on for these modes only: leaving them sets the switch back, or the next Full
            # scan would add addresses (and ask for a password) nobody asked for.
            if forced and self.aliases_choice is None:
                self.aliases_choice = self.aliases.value
            elif not forced and self.aliases_choice is not None:
                self.aliases.value, self.aliases_choice = self.aliases_choice, None
            self.aliases.enabled = not forced and name != "Quick" and "--demo" not in flags
            if forced:
                self.aliases.value = True
            self.discovered.enabled = name != "Quick" and "--demo" not in flags
        if self.listen.value in (20, 45):  # a time set by hand stays
            self.listen.value = 45 if name == "Direct to a device" else 20
        if self.scan_options_row is not None and self.cred_options_row is not None:
            scan_wanted, cred_wanted = self._mode_option_rows(self._selected_mode())
            for target_row, wanted in ((self.scan_options_row, scan_wanted), (self.cred_options_row, cred_wanted)):
                if wanted != list(target_row.children):
                    for child in list(target_row.children):
                        target_row.remove(child)
                    if wanted:
                        target_row.add(*wanted)
            # The Demo network shows them all, greyed out, so the row doesn't go empty
            demo = "--demo" in flags
            self.deep.enabled = self.check_default_login.enabled = not demo
            if demo:
                self.use_credentials.enabled = self.saved_login_selection.enabled = False
            else:
                self._credential_options_changed()
            # a mode with no options: what it does comes first, not under an empty row
            first = self.options_holder if (scan_wanted or cred_wanted) else self.mode_help
            if self.options_area.children[0] is not first:
                self.options_area.remove(first)
                self.options_area.insert(0, first)

    def _refresh_saved_login_dropdown(self):
        """Populate the 'Use credentials' dropdown with ID-backed saved login entries."""
        try:
            entries = savedlogins.entries(self.settings)
            items = [{"title": _("None"), "id": ""}] + [
                {"title": savedlogins.title(e), "id": e["id"]} for e in entries]
            picked_id = getattr(self.saved_login_selection.value, "id", "")
            self.saved_login_selection.items = items
            match = next((row for row in self.saved_login_selection.items if getattr(row, "id", "") == picked_id), None)
            if match is not None:
                self.saved_login_selection.value = match
        except Exception:
            self.saved_login_selection.items = [{"title": _("None"), "id": ""}]

    def _credential_options_changed(self):
        """Use credentials and its picker only count with the default-login check on (the probe
        tries the picked login alongside the factory ones), so they follow its switch."""
        checking = self.check_default_login.value
        self.use_credentials.enabled = checking
        if checking and self.use_credentials.value:
            self._refresh_saved_login_dropdown()  # (logins saved since the window opened)
        self.saved_login_selection.enabled = checking and self.use_credentials.value

    def _selected_saved_login_entries(self, for_recheck: bool = False) -> list:
        """Return the selected saved-login metadata entry (no keyring I/O on the UI thread)."""
        use = getattr(self, "use_credentials", None)
        if not use or not use.value:
            return []
        if not for_recheck:
            if not use.enabled:
                return []
            check = getattr(self, "check_default_login", None)
            if not check or not check.value:
                return []
        try:
            picked = self.saved_login_selection.value
            entry_id = getattr(picked, "id", "")
            if not entry_id:
                return []
            entry = savedlogins.find(self.settings, entry_id)
            return [entry] if entry is not None else []
        except Exception:
            return []

    def _selected_saved_logins(self) -> list:
        """Resolve the chosen saved login's (user, password) pair from the credential store."""
        entries = self._selected_saved_login_entries()
        if not entries:
            return []
        try:
            from opendisco import credprobe, credstore
            return credprobe.load_saved_logins(entries, credstore)
        except Exception:
            return []

    def _args(self) -> list:
        name, _description, flags, needs = self._selected_mode()
        args = list(flags) + ["--networks", str(self.networks_path), "--no-color"]
        if self.aliases.value and self.caps["aliases"] and name != "Quick" and needs != "vlans":
            args.append("-a")
        if self.discovered.value and self.caps["aliases"] and name != "Quick" and "--demo" not in flags:
            args.append("--discovered")
        if self.deep.value and "--listen" not in flags:
            args.append("--deep")
        if (getattr(self, "check_default_login", None) and self.check_default_login.value
                and "--listen" not in flags and "--demo" not in flags):
            args.append("--check-default-login")
        if not self.caps["mobile"] and self.settings.get("save_device_credentials", True):
            args.append("--save-device-credentials")
        else:
            args.append("--no-save-device-credentials")
        subnets = self._subnets_per_vlan()
        if subnets != core.SUBNETS_PER_VLAN:
            args += ["--max-subnets", str(subnets)]
        if needs in ("listen", "vlans"):
            args += ["--vlan-listen", str(int(self.listen.value or 20))]
        port = self.port_names.get(self.port.value)
        if port:
            args += ["-i", port]
        if self.caps["mobile"]:  # a phone app can't read the ARP table; mDNS and SSDP work (iOS: the
            args.append("--no-arp")  # multicast entitlement; Android: the multicast lock, and unicast replies)
        if name != "Direct to a device":  # Settings' routed and VPN subnets (Direct is about one device)
            args += records.sweep_targets(self.settings.get(records.SWEEP_KEY))
        return args

    def _subnets_per_vlan(self) -> int:
        """Settings' subnets probed per VLAN through temporary addresses (Trunk VLANs, Direct, Probe
        discovered networks)."""
        try:
            return max(1, min(64, int(self.settings.get(SUBNETS_KEY, core.SUBNETS_PER_VLAN))))
        except (TypeError, ValueError):
            return core.SUBNETS_PER_VLAN

    async def _windows_ready(self) -> bool:
        """Windows: Npcap for the listening modes, administrator rights for temporary addresses.
        Offers to get each; False when the scan can't start yet."""
        from opendisco import winnet
        _name, _description, _flags, needs = self._selected_mode()
        if needs in ("listen", "vlans") and not self.caps["listen"]:
            if not await self.main_window.dialog(toga.QuestionDialog(
                    _("Npcap is needed"),
                    _("Sniffing, Trunk VLANs and Direct capture packets through Npcap, which isn't installed. "
                      "Install it now? This downloads the official installer from npcap.com, checks that it's "
                      "signed by the Nmap Project, and starts it (Windows asks for permission first). "
                      "Npcap's free license covers 5 computers."))):
                return False
            self.status.text = _("Installing Npcap: follow its installer…")
            self.spinner.start()
            error = await asyncio.get_running_loop().run_in_executor(None, winnet.install_npcap)
            self.spinner.stop()
            self.caps["listen"] = winnet.npcap() is not None
            self.caps["vlans"] = self.caps["aliases"] and self.caps["listen"]
            if error:
                self.status.text = f"Npcap: {error}"
                return False
            self.status.text = _("Npcap is installed.")
        if ({"-a", "--discovered"} & set(self._args()) or needs == "vlans") and not winnet.is_admin():
            if await self.main_window.dialog(toga.QuestionDialog(
                    _("Administrator rights needed"),
                    _("Temporary addresses change a network adapter's settings, which Windows only lets "
                      "administrators do. Restart OpenDisco as administrator? Windows asks first; then "
                      "start the scan again."))):
                if winnet.relaunch_as_admin(["-m", "opendisco"]):
                    self.request_exit()
            return False
        return True

    async def on_start(self, widget, **kwargs):
        if self.running or self.starting:
            return
        if "--demo" in self._selected_mode()[2]:
            await self._show_demo()
            return
        if "--tunnel" in self._selected_mode()[2]:
            if self.demo is not None and self.demo.busy():
                self.status.text = tr("The demo network's {task} is still running: scan once it has finished.",
                                      task=self.demo.busy())
                return
            from opendisco import devicegui
            await devicegui.tunnel_flow(self)
            return
        if self.demo is not None:  # a real scan ends the demo
            busy = self.demo.busy()
            if busy:
                self.status.text = tr("The demo network's {task} is still running: scan once it has finished.",
                                      task=busy)
                return
        self.starting = True  # (a second click while this one waits starts nothing)
        try:
            if self.caps["platform"] == "windows" and not await self._windows_ready():
                return
            said = io.StringIO()
            try:
                with contextlib.redirect_stderr(said):  # (argparse prints why, then exits with code 2)
                    opts = core.parse_args(self._args())
            except SystemExit as e:
                reason = said.getvalue().strip().rsplit("\n", 1)[-1]
                reason = reason.split(": error: ", 1)[-1] if ": error: " in reason else reason
                await self.main_window.dialog(toga.ErrorDialog(_("Can't start"), reason or str(e.code)))
                return
            # A scan of this network: the last tunnel's logins are no longer used for what it lists
            self.tunnel_logins.clear()
            self.tunnel_keys.clear()
            # The demo ends first (nothing after parse_args can call the scan off): while it's open,
            # known_hosts, the checked set and the saved logins are its own, not the real ones.
            if self.demo is not None:
                self.demo.end()
                self.demo = None
            opts.selected_login_entries = self._selected_saved_login_entries()
            opts.selected_logins = []  # resolved on the worker thread to avoid blocking UI on keyring unlock
            opts.save_device_credentials = False if self.caps["mobile"] else self.settings.get("save_device_credentials", True)
            opts.known_hosts = self.known_hosts
            opts.cred_checked = set(self._cred_checked)  # snapshot: mutated only on worker, merged in _finished
            opts.cred_attempts = {m: dict(r) for m, r in self._cred_attempts.items()}  # the same
            opts.probe_saved_logins = {}
            opts.recheck_targets = None
        finally:
            self.starting = False
        self.running, self.result, self.live_inv = True, None, None
        self.shown_packets = None
        self._show_list()
        self.table.data = []
        self._clear_device()
        self.wire.value = self.notes.value = ""
        self._start_log(f"{self._selected_mode()[0]}: {' '.join(self._args())}")
        self.start_button.enabled, self.stop_button.enabled = False, True
        self.export_button.enabled = self.hold_button.enabled = self.recheck_button.enabled = False
        self.spinner.start()
        self._update_find_buttons()
        threading.Thread(target=self._scan, args=(opts,), daemon=True).start()
        asyncio.create_task(self._refresh_while_running())

    async def _show_demo(self):
        """The demo network (demo.py): made-up gear, listed at once, with nothing sent on the network.
        Starting it again lists the made-up devices as they are now."""
        from opendisco import demo
        if self.demo is None:  # it stands in for the device tools' parts: not while real ones use them
            busy = self._real_tools_busy()
            if busy:
                self.status.text = tr("The demo network opens once {what} has finished or is closed.", what=busy)
                return
        if self.demo is None:
            self.demo = demo.Demo(self)
        self.result = self.live_inv = self.shown_packets = None
        self._show_list()
        self.table.data = []
        self._clear_device()
        self.wire.value = self.notes.value = ""
        self._start_log(f"{_(demo.MODE)}: {demo.note()}")
        self._finished(self.demo.scan(), None)
        self.status.text = self.demo.status(self.result)

    def _real_tools_busy(self) -> str:
        """What's running or open on real devices (the demo's stand-ins would take their place)."""
        job = getattr(self, "device_job", None)
        if job:  # (the phones' device tools)
            from opendisco import demo
            return _(demo.PHONE_JOBS.get(job["name"], job["name"]))
        if not self.caps["mobile"]:
            from opendisco import devicegui
            busy = devicegui.busy_snapshot()
            if busy:
                return ", ".join(sorted({_(doing) for doing in busy.values()}))
            others = [w for w in self.windows if w is not self.main_window and not w.closed
                      and w.title != _("Settings")]
            if others:
                return tr("the {title} window", title=others[0].title)
        return ""

    def try_demo(self, *args, **kwargs):
        """Help > Try the demo network (phones: Settings, or the button over an empty list)."""
        if self.running or self.rescanning or self.finding:
            self.status.text = _("The demo network opens once the scan has finished.")
            return
        self.mode.value = next(_(m[0]) for m in self.modes if "--demo" in m[2])
        asyncio.create_task(self.on_start(None))

    def on_stop(self, widget, **kwargs):
        core.STOP.set()
        self.status.text = _("Stopping…")

    def _scan(self, opts):
        """The worker thread."""
        def progress(elapsed, total, inv=None):
            if elapsed is not None:
                self._from_worker(setattr, self.status, "text",
                                  tr("Scanning… {elapsed:.0f}/{total:.0f}s", elapsed=elapsed, total=total))

        def keep(inv):
            self.live_inv = inv

        result, error = None, None
        try:
            entries = getattr(opts, "selected_login_entries", None)
            if entries and not self.caps["mobile"]:
                try:
                    from opendisco import credprobe, credstore
                    opts.selected_logins = credprobe.load_saved_logins(entries, credstore)
                except Exception:
                    opts.selected_logins = []
            result = core.run_scan(opts, lambda m: self._from_worker(self._append_log, m), progress, keep)
        except SystemExit as e:
            error = str(e.code)
        except Exception as e:
            error = f"{type(e).__name__}: {e}"
            self._from_worker(self._append_log, traceback.format_exc())
        self._from_worker(self._finished, result, error, opts)

    async def _refresh_while_running(self):
        while self.running:
            try:
                if self.live_inv is not None:
                    self._show_devices(core.sorted_devices(self.live_inv))
                    if self.shown_packets:
                        self._show_packets(self.shown_packets[0])
            except Exception:
                self._append_log("Couldn't refresh live scan view:\n" + traceback.format_exc(), False)
            await asyncio.sleep(1.0)

    def _show_packets(self, d, force=False):
        """Fill the Packets tab for a device; while scanning, only when it has sent more."""
        if force or (self.shown_packets or ())[:2] != (d, d.ubnt_packets):
            res = self.result
            text = core.render_packets(d, res.inv if res else self.live_inv, res.counters if res else None)
            self.shown_packets = (d, d.ubnt_packets, text)
            if self.device_page is None:
                self.packets.value = text
            else:
                self._refresh_device()

    def _show_devices(self, devices, check_firmware: bool = True):
        """Fill the table, minus hidden devices and those the search and, on desktops, the filter
        picked over the list leave out. Rows change in place when the same devices are listed, so
        the selection stays put while a scan or a rescan updates them."""
        if devices:  # (a scan from an address lists devices before any scan)
            self._show_list()
        if check_firmware:
            self._check_firmware(devices)
        row = self._phone_row if self.caps["mobile"] else (lambda d: dict(zip(ACCESSORS, core.device_row(d))))
        self.device_notes.apply(devices)
        listed = [d for d in devices if d.key not in self.hidden]
        rows = []
        # Found through another device: indented under it, which a search keeps in view
        tree = mainview.filter_tree(listed, self.search.value or "", self.filter)
        counts = self._update_filter_buttons(listed) if self.filter_buttons else {}  # as the devices are now
        if self.sort and not self.caps["mobile"]:  # a column's heading was clicked
            tree = records.sort_tree(tree, *self.sort)
        for d, depth in tree:
            values = row(d)
            if self.caps["mobile"]:
                values["ip"] = core.nested_ip(d, depth)
                if health.latency_cell(d):  # "192.168.1.20 · 8 ms"
                    values["ip"] += f" · {health.latency_cell(d)}"
                if d.note:
                    for attr in ("name", "summary"):
                        if attr in values:
                            values[attr] = f"{values[attr]} {records.NOTE_MARK}".lstrip()
            else:
                # the name's column always shows: it says which device this is (its MAC or address
                # when it has no name) and which it was found through; the newer firmware is said
                # shortly, the list being beside the device pane
                values["name"] = mainview.name_text(d, depth)
                values["firmware"] = mainview.firmware_text(d)
            if self.dots:  # its status dot, beside the name (and it says what core's exclamation mark does)
                values["name"] = (self.dots[mainview.dot_level(d)], values["name"])
                values["status"] = mainview.status_text(values["status"])
            rows.append((d.key, values))
        shown_count = self.search_count.text
        if not ((self.search.value or "").strip() or self.filter != mainview.ALL):
            self.search_count.text = ""
        elif self.caps["mobile"]:
            self.search_count.text = tr("{shown} of {count} shown", shown=len(rows), count=len(listed))
        else:  # beside the search box in the bar, which is short of room: the picked filter's own count
            self.search_count.text = tr("{shown} of {count}", shown=counts.get(self.filter, len(rows)),
                                        count=len(listed))
        if self.search_count.text != shown_count:
            self.loop.call_later(0.05, self._fit_search)  # once the bar is laid out with the new count
        data = self.table.data
        selected = getattr(self.table.selection, "key", None)
        if [key for key, _ in rows] == [getattr(row, "key", None) for row in data]:
            for row, (_, values) in zip(data, rows):
                for attr, value in values.items():
                    if mainview.cell_changed(getattr(row, attr), value):
                        setattr(row, attr, value)
        else:
            self.table.data = [dict(values, key=key) for key, values in rows]
            if not self.caps["mobile"]:
                self._reselect(selected)
            self._columns_sized = None  # Linux: new columns, to be sized again
        if self.caps["platform"] in ("windows", "linux"):
            self._size_columns()  # to what the rows hold now
        if self.phone_ui:  # iOS forgets the tapped row whenever a row changes
            phone.keep_selection(self, selected)

    def _reselect(self, key):
        """After the rows were replaced: the device that was selected, selected again by its key
        (or none). macOS's table keeps the selected row's position, which can be another device by
        now, while Details still showed the first: the Device menu would have acted on the other
        one. Linux's drops the selection with the rows (every filter click replaces them), and
        takes it back once GTK is idle (as the right-click menu does: selecting runs the app's
        handler, and Toga runs GTK's pending events while it does). Selecting it again changes
        nothing on screen: on_select leaves a device it already shows as it is."""
        if getattr(self.table.selection, "key", None) == key:
            return
        index = next((i for i, row in enumerate(self.table.data) if getattr(row, "key", None) == key), None)
        native = getattr(self.table._impl, "native_table", None)
        try:
            if self.caps["platform"] == "macos" and native is not None:
                if index is None:
                    native.deselectAll(None)
                else:
                    from rubicon.objc import ObjCClass
                    native.selectRowIndexes(ObjCClass("NSIndexSet").indexSetWithIndex(index), byExtendingSelection=False)
            elif self.caps["platform"] == "linux" and native is not None and index is not None:
                from gi.repository import GLib, Gtk

                def select():
                    at = next((i for i, row in enumerate(self.table.data) if getattr(row, "key", None) == key), None)
                    if at is not None and getattr(self.table.selection, "key", None) != key:
                        native.get_selection().select_path(Gtk.TreePath.new_from_indices([at]))
                    return False

                GLib.idle_add(select)
                return
            elif self.caps["platform"] == "windows":
                lv = getattr(self.table._impl, "native", None)
                if lv is not None:
                    lv.SelectedIndices.Clear()
                    if index is not None:
                        lv.SelectedIndices.Add(index)
        except Exception:
            pass
        if getattr(self.table.selection, "key", None) != key:  # where it can't be: Details follows what's selected
            self.on_select(self.table)

    def on_search(self, widget, **kwargs):
        self._show_devices(self._all_devices(), check_firmware=False)

    @staticmethod
    def _phone_row(d) -> dict:
        """A device as a phone lists it: address, model and name (Details has the rest). iOS
        lists the model and name under the address, and the newer firmware that's out ("↑ 8.7.25")
        once the check has answered; _show_devices adds the latency to the address's line."""
        model, name = d.model or "?", d.name or d.mac or ""
        fw = d.health.get("firmware") or {}
        return {"ip": d.ip or "-", "model": model, "name": name,
                "summary": " · ".join(x for x in (model, name, f"↑ {fw['latest']}" if fw.get("newer") else "") if x)}

    def _all_devices(self) -> list:
        if self.result:
            return self.result.devices
        return core.sorted_devices(self.live_inv) if self.live_inv else []

    def _finished(self, result, error, opts=None):
        self.running = False
        self.spinner.stop()
        self.start_button.enabled, self.stop_button.enabled = True, False
        if opts is not None and self.demo is None:
            checked = getattr(opts, "cred_checked", None)
            if checked:
                self._cred_checked.update(checked)
            attempts = getattr(opts, "cred_attempts", None)
            if isinstance(attempts, dict):
                self._cred_attempts.update(attempts)
            saved_logins = getattr(opts, "probe_saved_logins", None)
            if isinstance(saved_logins, dict) and saved_logins:
                logins = self.settings.setdefault("device_logins", {})
                for mac, info in saved_logins.items():
                    logins[mac] = dict(info)
            if checked or (isinstance(saved_logins, dict) and saved_logins):
                self._persist_cred_checked()  # a stopped or failed scan's checks count too
        if error:
            self.recheck_button.enabled = bool(self.result and self.result.devices)
            self.status.text = error.removeprefix("error: ")
            asyncio.create_task(self.main_window.dialog(toga.ErrorDialog(_("Scan failed"), self.status.text)))
            return
        if not isinstance(result, core.ScanResult):
            self.recheck_button.enabled = bool(self.result and self.result.devices)
            self.status.text = _("Done.")
            return
        self.result = result
        self._show_devices(result.devices)
        self.wire.value = result.wire_text(verbose=True)
        self.notes.value = "\n\n".join(f"[{_level(level)}] {msg}" for level, msg in result.notes)
        heard = sum(1 for d in result.devices if d.ubnt_packets)
        hidden = sum(1 for d in result.devices if d.key in self.hidden)
        self.status.text = (tr("{count} device(s), {heard} answered UBNT discovery, {seconds:.0f}s",
                               count=len(result.devices) - hidden, heard=heard, seconds=result.elapsed)
                            + (tr(", {hidden} hidden", hidden=hidden) if hidden else "")
                            + (_(" (stopped early)") if result.interrupted else ""))
        if not result.devices and not result.trunks and self.demo is None:  # no gear here: the demo shows what it does
            self.status.text = (tr("{status}. No gear here? Try the demo network shows made-up devices.",
                                   status=self.status.text) if self.phone_ui else
                                tr("{status}. No gear here? Help › Try the demo network shows made-up devices.",
                                   status=self.status.text))
        self.export_button.enabled = bool(result.devices or result.trunks)
        self.recheck_button.enabled = bool(result.devices)
        self._persist_cred_checked()
        self._update_find_buttons()
        if self.kept is not None:
            self.kept.learn(result.devices)
        self._update_hold_button()
        if self.shown_packets:  # now with the interface counters and the final checks
            self._show_details(self.shown_packets[0])
            self._show_packets(self.shown_packets[0], force=True)
        if result.trunks:
            self._show_tab(_("On the wire"))
        if (self.kept is not None and self.settings.get("keep_addresses", True) and result.mgr
                and any(self.kept.wanted(d) for d in result.devices if d.key not in self.hidden)):
            self._keep(result, then=self._measure_latency)  # (pinged through them)
        else:
            self._measure_latency()

    def _device(self, key):
        return next((d for d in self._all_devices() if d.key == key), None)

    def _selected_device(self):
        row = self.table.selection
        return self._device(getattr(row, "key", None)) if row is not None else None

    def on_select(self, widget, **kwargs):
        """A device was selected, by hand or again after its row was replaced (a filter click, a scan
        listing more): it shows as it is now. Shown again, nothing jumps: the device page takes
        only what changed, and the Terminal leaves the session picked in it (show_device)."""
        d = self._selected_device()
        self._update_find_buttons()
        if d is None:  # (desktops: the device page says to select one)
            self._refresh_device()
            return
        self._show_details(d)
        self._show_packets(d, force=True)
        if self.term:  # its session, if it has one; the others keep running
            self.term.show_device(d.key, d.ip or d.mac or _("this device"))
        if self.phone_ui:  # its own page
            phone.show_device(self, d)
        elif self.tabs is not None and self.tabs.current_tab.text not in (_("Details"), _("Packets")):
            self.tabs.current_tab = _("Details")

    # -- what's known about the selected device: phones' Details tab, the desktops' device page --
    def _show_details(self, d, front=False):
        """Show a device's details as they are now. front: bring them into view too (a tool has
        just read something new into them)."""
        if self.device_page is None:
            self.details.value = core.render_details(d)
            if front:
                self._show_tab(_("Details"))
            return
        self._refresh_device()
        if front and self._selected_device() is d:
            if not self.panes["pane"]:  # hidden: opened again, as a new session opens the drawer
                self._toggle_pane("pane")
            self.device_page.front("overview")

    def _clear_device(self):
        """A new scan is starting: nothing is listed, so no device shows."""
        self.shown_packets = None
        if self.device_page is None:
            self.details.value = self.packets.value = ""
        else:
            self._refresh_device()

    def _refresh_device(self, settled=False):
        """Desktops: the device page as the selected device is now, with each button as the
        right-click menu would have it; with nothing selected, its hint to select one. Rows are
        replaced as the list changes, which drops the selection for a moment (_reselect puts it
        back): the hint waits for that (settled), so the page doesn't blink."""
        if self.device_page is None:
            return
        d = self._selected_device()
        if d is None and not settled and self.device_page.wanted.get("key"):
            self.loop.call_later(0.3, lambda: self._refresh_device(settled=True))
            return
        try:
            packets = self.shown_packets[2] if self.shown_packets and self.shown_packets[0] is d else ""
            self.device_page.show(devicepage.model(d, self._menu_state(d) if d is not None else None, packets))
        except Exception:  # a bug here mustn't stop the scan that's listing its devices
            error = traceback.format_exc()
            if error != self.page_error:  # (said once, not at every refresh)
                self.page_error = error
                self._append_log("Couldn't show the device page:\n" + error, False)

    def _page_tick(self):
        """About once a second while the device page shows a device: refresh buttons only while
        dynamic operations (scan, rescan, port search, device tool, or live terminal session) are
        active so idle sessions do zero redundant work."""
        busy = False
        if not self.caps["mobile"]:
            from opendisco import devicegui
            busy = bool(devicegui.busy_snapshot())
        active_term = bool(self.term and any(getattr(s, "alive", False) for s in self.term.sessions.values()))
        now_busy = bool(self.running or self.rescanning or self.finding or busy or active_term)
        # Once more on the tick after it all went quiet (a closed terminal session tells no one).
        if now_busy or getattr(self, "_tick_busy", True):
            self._refresh_device(settled=True)
        self._tick_busy = now_busy

    def _page_said(self, kind, name, key):
        """A click on the device page: one of the menu's actions, done as the menu does it, or a
        CVE to read about on its NVD page. key is the device the page showed when it was clicked:
        an action is done only while that device is still the one selected (the app hears of a
        click a moment later, and Copy IP address, Hide device and the rest act on the selection).
        Anything else the page says is ignored."""
        try:
            d = self._selected_device()
            if kind == "act" and name in devicepage.action_names(DEVICE_ACTIONS):
                if d is not None and d.key == key:
                    self._device_action(name)
                    self.loop.call_later(0.1, lambda: self._refresh_device(settled=True))
            elif kind == "cve" and devicepage.CVE_ID.fullmatch(name):
                webbrowser.open(vulns.nvd_url(name))
        except Exception:  # (the page goes on taking clicks)
            self._append_log(traceback.format_exc())

    def _page_failed(self):
        """The web view can't run the device page here (it never came up, or kept going away): the
        device shows as text instead, in the Details and Packets tabs the pane had before the
        page, as phones show it."""
        if self.device_page is None:
            return
        mono = Pack(flex=1, font_family="monospace", font_size=11)
        self.details = toga.MultilineTextInput(readonly=True, placeholder=_("Select a device to see everything "
                                               "it reported and what to check."), style=mono)
        self.packets = toga.MultilineTextInput(readonly=True, placeholder=_("Select a device to see the packets "
                                               "it sent, decoded and checked for damage."), style=mono)
        self.tabs = toga.OptionContainer(content=[(_("Details"), self.details), (_("Packets"), self.packets)],
                                         style=Pack(flex=1))
        self.page_lasting = list(self.device_page.lasting)  # (the Log says them again each time it's emptied)
        view, self.device_page = self.device_page.view, None
        try:
            self.device_area.remove(view)
            self.device_area.add(self.tabs)
        except Exception:
            self._append_log("Couldn't put the device's details in the page's place:\n" + traceback.format_exc(), False)
            return
        self._repaint()
        d = self._selected_device()
        if d is not None:
            self._show_details(d)
            self._show_packets(d, force=True)

    # -- device actions: right-click menu and the Device menu --------------------
    def _add_device_menu(self):
        group = toga.Group(_("Device"), order=50)
        section = 0
        for order, entry in enumerate(DEVICE_ACTIONS):
            if entry is None:
                section += 1
                continue
            name, title = entry
            self.commands.add(toga.Command(lambda command, name=name, **kwargs: self._device_action(name),
                                           text=_(title), group=group, section=section, order=order))
        self.commands.add(toga.Command(lambda command, **kwargs: self._measure_latency(),
                                       text=_("Measure latency to all devices"), group=group, section=section + 1))
        self.commands.add(toga.Command(lambda command, **kwargs: self._back_up_all(),
                                       text=_("Back up all configs…"), group=group, section=section + 1, order=1))

    def _install_context_menu(self):
        try:
            if self.caps["platform"] == "macos":
                self._context_menu_macos()
            elif self.caps["platform"] == "windows":
                self._context_menu_windows()
            elif self.caps["platform"] == "linux":
                self._context_menu_gtk()
        except Exception:  # the Device menu still offers everything
            self._append_log("Couldn't add the right-click menu:\n" + traceback.format_exc())

    def _context_menu_macos(self):
        from rubicon.objc import SEL, ObjCClass
        NSMenu, NSMenuItem = ObjCClass("NSMenu"), ObjCClass("NSMenuItem")
        self._menu_target = _menu_target_class().alloc().init()  # the menu holds it weakly
        self._menu_target.app = self
        menu = NSMenu.alloc().initWithTitle(_("Device"))
        menu.autoenablesItems = False
        menu.delegate = self._menu_target
        self._menu_items = {}
        for tag, entry in enumerate(DEVICE_ACTIONS):
            if entry is None:
                menu.addItem(NSMenuItem.separatorItem())
                continue
            item = NSMenuItem.alloc().initWithTitle(_(entry[1]), action=SEL("pick:"), keyEquivalent="")
            item.target, item.tag = self._menu_target, tag
            menu.addItem(item)
            self._menu_items[entry[0]] = item
        self.table._impl.native_table.menu = menu

    def _context_menu_windows(self):
        import System.Windows.Forms as WinForms
        view = self.table._impl.native
        strip = WinForms.ContextMenuStrip()
        self._menu_items = {}
        for entry in DEVICE_ACTIONS:
            if entry is None:
                strip.Items.Add(WinForms.ToolStripSeparator())
                continue
            item = WinForms.ToolStripMenuItem(_(entry[1]))
            item.Click += lambda sender, event, name=entry[0]: self._device_action(name)
            strip.Items.Add(item)
            self._menu_items[entry[0]] = item

        def opening(sender, event):
            hit = view.HitTest(view.PointToClient(WinForms.Cursor.Position)).Item
            if hit is None:
                event.Cancel = True
                return
            view.SelectedIndices.Clear()
            view.SelectedIndices.Add(hit.Index)
            self._update_menu_items(self._device(getattr(self.table.data[hit.Index], "key", None)))

        strip.Opening += opening
        view.ContextMenuStrip = strip
        self._menu_strip = strip

    def _context_menu_gtk(self):
        from gi.repository import Gdk, GLib, Gtk
        view = self.table._impl.native_table  # a Gtk.TreeView
        menu = Gtk.Menu()
        self._menu_items = {}
        for entry in DEVICE_ACTIONS:
            if entry is None:
                menu.append(Gtk.SeparatorMenuItem())
                continue
            item = Gtk.MenuItem(label=_(entry[1]))
            item.connect("activate", lambda widget, name=entry[0]: self._device_action(name))
            menu.append(item)
            self._menu_items[entry[0]] = item
        menu.show_all()

        def pressed(widget, event):
            if event.type != Gdk.EventType.BUTTON_PRESS or event.button != Gdk.BUTTON_SECONDARY:
                return False
            hit = widget.get_path_at_pos(int(event.x), int(event.y))
            if hit is None:
                return True
            index, trigger = hit[0].get_indices()[0], event.copy()

            def show():
                # Not in the press handler itself: selecting refreshes Details, and Toga flushes
                # GTK's pending events while it does, which would include this press, forever.
                widget.get_selection().select_path(Gtk.TreePath.new_from_indices([index]))
                self._update_menu_items(self._device(getattr(self.table.data[index], "key", None)))
                menu.popup_at_pointer(trigger)
                return False

            GLib.idle_add(show)
            return True

        view.connect("button-press-event", pressed)
        self._menu_gtk = menu

    def _context_menu_opening(self):
        """macOS, just before the menu shows: select the row that was right-clicked."""
        from rubicon.objc import ObjCClass
        view = self.table._impl.native_table
        row = int(view.clickedRow)
        if 0 <= row != int(view.selectedRow):
            view.selectRowIndexes(ObjCClass("NSIndexSet").indexSetWithIndex(row), byExtendingSelection=False)
        d = self._device(getattr(self.table.data[row], "key", None)) if row >= 0 else None
        self._update_menu_items(d)

    def _update_menu_items(self, d):
        """Name each item for this device (the URL, the SSH port) and grey out what it can't do."""
        for name, (title, enabled) in self._menu_state(d).items():
            item = self._menu_items.get(name)
            if item is None:
                continue
            if self.caps["platform"] == "windows":
                item.Text, item.Enabled = title, enabled
            elif self.caps["platform"] == "linux":
                item.set_label(title)
                item.set_sensitive(enabled)
            else:
                item.title, item.enabled = title, enabled

    def _menu_state(self, d) -> dict:
        titles = {name: _(title) for name, title in filter(None, DEVICE_ACTIONS)}  # in the app's language
        if d is None:
            return {name: (title, False) for name, title in titles.items()}
        ip = bool(d.ip)
        ssh = self.term.find(d.key, "ssh") if self.term else None
        ping = self.term.find(d.key, "ping") if self.term else None
        idle = ip and bool(self.result) and not (self.running or self.rescanning or self.finding)
        finds = {}
        for name, kind in FINDS.items():
            ports = ", ".join(str(p) for p, k in sorted(d.services.items()) if k == kind)
            finds[name] = (tr("{action}  (answers on {ports})", action=titles[name], ports=ports) if ports
                           else titles[name], idle)
        return {
            "web": (tr("Open Web UI  ({url})", url=core.web_url(d, fallback=True)) if ip else titles["web"], ip),
            "ssh": (_("Show SSH session") if ssh else tr("Open SSH…  (port {port})", port=d.port("ssh")), ip),
            "ping": (_("Show ping") if ping and ping.alive else titles["ping"], ip),
            "latency": (titles["latency"] + (f"  ({health.latency_cell(d)})" if health.latency_cell(d) else ""), ip),
            "rescan": (titles["rescan"], idle),
            "issues": (tr("Show issues ({count})…", count=len(d.issues)) if d.issues else titles["issues"],
                       bool(d.issues)),
            **finds,
            "note": (_("Edit note…") if d.note else titles["note"], True) if d.mac
                    else (tr("{action}  (no MAC to keep it under)", action=titles["note"]), False),
            "export_device": (titles["export_device"], True),
            "copy_ip": (tr("Copy IP address  ({ip})", ip=d.ip) if ip else titles["copy_ip"], ip),
            "copy_mac": (tr("Copy MAC address  ({mac})", mac=d.mac) if d.mac else titles["copy_mac"], bool(d.mac)),
            "forget": (titles["forget"], ip),
            "hide": (titles["hide"], True),
            **self._device_tools_state(d, titles),
        }

    def _device_tools_state(self, d, titles) -> dict:
        """The SSH device tools, and devices behind others (desktop only: phones have no ssh)."""
        if self.caps["mobile"]:
            return {}
        from opendisco import devicegui
        return devicegui.menu_state(self, d, titles)

    @staticmethod
    def _on_my_network(d) -> bool:
        """Whether this computer (or phone) has an address in d's subnet."""
        try:
            nets = [i.network for i in core.local_interfaces()]
        except Exception:
            return True  # can't tell: open it as before
        return any(core._in_any(ip, nets) for ip in d.ips)

    async def _reach(self, d, name):
        """Add a temporary address in d's subnet (kept while OpenDisco is open), then do `name`."""
        self.status.text = tr("Adding a temporary address to reach {ip}…", ip=d.ip)
        busy = {ip for x in self._all_devices() for ip in x.ips}

        def work():
            try:
                lines, error = self.kept.keep([d], busy), None
            except SystemExit as e:
                lines, error = [], str(e.code).removeprefix("error: ")
            except Exception as e:
                lines, error = [], f"{type(e).__name__}: {e}"
            return lines, error, self.kept.covers(d) or self._on_my_network(d)

        lines, error, ok = await asyncio.get_running_loop().run_in_executor(None, work)
        self._update_hold_button()
        if lines:
            self._append_log(_("Keeping these addresses for working on the gear (Release addresses removes them):")
                             + "\n" + "\n".join(lines), status=False)
        if ok:
            if self.kept:
                self._watch_kept()
            self._device_action(name, reached=True)
            return
        why = error or tr("Couldn't add a temporary address to reach {ip}.", ip=d.ip)
        self.status.text = why
        await self.main_window.dialog(toga.ErrorDialog(_("Can't reach this device"), i18n.sentences(
            why, core.manual_address_hint(d, self._all_devices(), phone=False))))

    async def _hint_then_open(self, d, hint):
        """Phones: how to reach a device off the phone's network by hand, then its web UI anyway."""
        await self.main_window.dialog(toga.InfoDialog(_("Not on this phone's network"), hint))
        self._device_action("web", reached=True)

    def _back_up_all(self):
        """Device > Back up all configs… (desktops: devicegui.back_up_all)."""
        if self.caps["mobile"]:
            return
        from opendisco import devicegui
        asyncio.create_task(devicegui._guarded(self, None, lambda app, d: devicegui.back_up_all(app)))

    def _device_action(self, name, reached=False):
        d = self._selected_device()
        if d is None and name == "scan_from" and not self.caps["mobile"]:  # from a device given by its address
            from opendisco import devicegui
            asyncio.create_task(devicegui.scan_address(self))
            return
        if d is None:
            self.status.text = _("Select a device first.")
            return
        if name == "web" and self.demo is not None:
            from opendisco import demo
            self.status.text = _(demo.NO_WEB_UI)
            return
        title, enabled = self._menu_state(d)[name]
        if enabled and not self.caps["mobile"]:
            from opendisco import devicegui
            if devicegui.handles(self, d, name):  # the device tools, and devices behind others
                devicegui.act(self, d, name)
                return
        if not enabled:
            # (Scan from device… with no reason beside it waits for the scan)
            waits = name == "rescan" or name in FINDS or (name == "scan_from" and title == _("Scan from device…"))
            self.status.text = (_("Works once a scan has finished, one device at a time.") if waits
                                else tr("{action}: not available for this device.", action=title))
            return
        if name in ("web", "ssh", "ping") and not reached and self.demo is None:
            # Reached through a temporary address that's gone: put one back first
            if self.kept is not None and not self.running and self.kept.wanted(d):
                asyncio.create_task(self._reach(d, name))
                return
            if self.caps["mobile"] and name == "web" and d.key not in self.hinted and not self._on_my_network(d):
                hint = core.manual_address_hint(d, self._all_devices())
                if hint:
                    self.hinted.add(d.key)
                    asyncio.create_task(self._hint_then_open(d, hint))
                    return
        if name == "web" and d.key in (self.tunnel_logins or {}) and len(d.ips) > 1:
            # a tunnel's own device: its web UI through its own SSH (its public address is the router's)
            from opendisco import tunnelgui
            asyncio.create_task(tunnelgui.open_from_list(self, "HTTPS", d, 443, self.tunnel_logins[d.key],
                                                         ip=tunnelgui.lan_ip(d)))
        elif name == "web":
            url = core.web_url(d, fallback=True)
            webbrowser.open(url)
            self.status.text = tr("Opened {url}", url=url)
        elif name == "ssh":
            asyncio.create_task(self._open_ssh(d))
        elif name == "ping":
            self._open_ping(d)
        elif name == "latency":
            self._measure_latency([d])
        elif name == "rescan":
            self._rescan(d)
        elif name in FINDS:
            asyncio.create_task(self._find_after_warning(d, FINDS[name]))
        elif name == "issues":
            self._show_issues(d)
        elif name == "note":
            self._edit_note(d)
        elif name == "export_device":
            asyncio.create_task(self._export_device(d))
        elif name == "copy_ip":
            self._copy(d.ip, _("IP address"))
        elif name == "copy_mac":
            self._copy(d.mac, _("MAC address"))
        elif name == "forget":
            from opendisco import credprobe, terminal
            alias = terminal.host_key_alias(d.mac, d.ip)
            gone = terminal.forget_host_key(alias, self.known_hosts)
            extra_files = []
            probe_kh = getattr(credprobe, "PROBE_KNOWN_HOSTS", None)
            if probe_kh is not None:
                extra_files.append(Path(probe_kh))
            legacy_kh = Path.home() / ".opendisco" / "known_hosts"
            extra_files.append(legacy_kh)
            seen_paths = {Path(self.known_hosts)}
            for kh_path in extra_files:
                if kh_path in seen_paths or not kh_path.is_file():
                    continue
                seen_paths.add(kh_path)
                if terminal.forget_host_key(alias, kh_path):
                    gone = True
                if d.mac and core.valid_mac(d.mac):
                    if terminal.forget_host_key(core.norm_mac(d.mac), kh_path):
                        gone = True
            self.status.text = (tr("Forgot the saved SSH key for {ip}: the next connection trusts its new one.",
                                   ip=d.ip) if gone else tr("No SSH key saved for {ip}.", ip=d.ip))
        elif name == "hide":
            self.hidden[d.key] = {"mac": d.mac or "", "ip": d.ip, "vendor": d.vendor, "model": d.model,
                                  "name": d.name}
            self._save_settings()
            self._update_hidden_button()
            self._show_devices(self._all_devices())
            self.status.text = tr("Hid {device}. Hidden devices… brings it back.", device=d.ip or d.mac)

    # -- a device's note and its own export ------------------------------------------
    def _edit_note(self, d):
        """Write or change a device's note (where it's mounted, the site, who looks after it): kept
        by its MAC through rescans, restarts and updates, until deleted."""
        who = f"{d.ip or d.mac}  {d.name or d.model or ''}".strip()
        text = toga.MultilineTextInput(value=d.note,
                                       placeholder=_("Where it's mounted, the site, who looks after it…"),
                                       style=Pack(flex=1))

        def finish(keep):
            typed = text.value  # before closing: Windows empties a window's text boxes as it closes it
            close()
            if keep is None:
                return
            try:
                self.device_notes.set(d, typed if keep else "")
            except OSError as e:
                self.status.text = tr("Couldn't save the note: {error}", error=e.strerror or e)
                return
            self._notes_changed(d)
            self.status.text = (tr("Saved the note on {device}.", device=d.ip or d.mac) if d.note
                                else tr("No note on {device} now.", device=d.ip or d.mac))

        cancel_btn = toga.Button(_("Cancel"), on_press=lambda w, **kw: finish(None))
        cancel_btn._phone_role = "gray"
        save_btn = toga.Button(_("Save"), on_press=lambda w, **kw: finish(True))
        save_btn._phone_role = "primary"
        buttons = [cancel_btn, save_btn]
        if d.note:
            delete_btn = toga.Button(_("Delete note"), on_press=lambda w, **kw: finish(False))
            delete_btn._phone_role = "danger"
            buttons.insert(0, delete_btn)
        if not self.caps["mobile"]:
            buttons.insert(1 if d.note else 0, toga.Box(style=Pack(flex=1)))
        kept = (tr("Kept with {mac} in OpenDisco's data on {here}, through rescans, restarts and updates; Details, the "
                   "search and the exports include it.", mac=d.mac, here=self._here()) if self.demo is None
                else tr("Kept with {mac} by the demo network until it ends; Details, the search and the exports include "
                        "it.", mac=d.mac))
        content = toga.Box(style=Pack(direction=COLUMN, flex=1, margin=14, gap=8), children=[
            toga.Label(self._wrap(kept)),
            text, toga.Box(style=Pack(direction=ROW, gap=8), children=buttons)])
        close = self._show_panel(tr("Note: {device}", device=who), content, (560, 300), resizable=True)
        text.focus()

    def _here(self) -> str:
        """What the app's text calls the device it runs on: this computer, or on phones the platform's
        own word where phone_<platform> has here() ("this iPhone", "this iPad"), else "this phone"."""
        if not self.caps["mobile"]:
            return _("this computer")
        here = getattr(phone.native(self), "here", None) if self.phone_ui else None
        return here(self) if here else _("this phone")

    def _notes_changed(self, d):
        """After a note changed: its ✎ in the list, and Details if it's the device shown."""
        self._show_devices(self._all_devices())
        if self._selected_device() is d:
            self._show_details(d)
        if self.phone_ui:
            phone.update_tools(self)

    async def _export_device(self, d):
        """Save one device's report (records.device_report): HTML, or with its saved config
        backups a .zip."""
        who = f"{d.ip or d.mac}  {d.name or d.model or ''}".strip()
        backups = records.backups_for(d)
        packed = bool(backups) and await self.main_window.dialog(toga.QuestionDialog(
            _("Export device"), tr("{device} has {count} saved config backup(s). Include them? Yes saves a .zip with "
                                   "the report and the backups; No saves the report alone (.html).",
                                   device=who, count=len(backups))))
        ext = ".zip" if packed else ".html"
        noted = self.device_notes.entry(d).get("updated", "")
        await self._save_export(records.device_file_name(d, ext), tr("Export {device}", device=who), [ext[1:]],
                                lambda path: records.write_device_export(path, d, self.result,
                                                                         backups if packed else (), noted))

    # -- SSH and ping ----------------------------------------------------------------
    def _show_terminal(self, session):
        self._show_tab(_("Terminal"))
        self.term.show(session)

    async def _open_ssh(self, d, problem: str = ""):
        """Open SSH: the login window checks the login first, and only one that works gets a
        session in the Terminal tab. problem: why the last one stopped working (the window says so)."""
        from opendisco import devicegui, devicetools, terminal
        session = self.term.find(d.key, "ssh")
        if session:  # already logged in: just show it
            self._show_terminal(session)
            return
        if not devicegui.ssh_here():
            self.status.text = _("Open SSH… needs an ssh client on this computer (OpenSSH's).")
            return
        login = await self._ssh_login(d, problem)
        if not login:
            return
        user, password, port = login
        self.settings["ssh_user"] = user
        if password:
            await devicegui.remember_login(self, d.mac, user, password, port)
        self._save_settings()
        alias = terminal.host_key_alias(d.mac, d.ip)
        who = f"{user}@" if user else ""
        title = tr("{ip}  SSH {user}port {port}", ip=d.ip, user=who, port=port) + (
            f"  {d.name or d.model}" if d.name or d.model else "")
        if devicetools.OWN_SSH:  # no ssh here: the app's own SSH client, in the Terminal tab all the same
            own = devicetools.sshrun.Login(d.ip, port, user, password, alias, self.known_hosts)
            self._show_terminal(self.term.open_own(d.key, "ssh", title, own))
            return
        argv = terminal.ssh_argv(d.ip, port, user, alias, self.known_hosts)
        if not terminal.in_app_terminals():
            terminal.open_console_window(argv)
            self.status.text = tr("SSH to {ip} opened in its own window.", ip=d.ip)
            return
        limits = devicetools.sshrun.Login(d.ip, port, user, password, alias, self.known_hosts)
        self._show_terminal(self.term.open(d.key, "ssh", title, argv, password, limits))

    def _ssh_login_failed(self, session):
        """A Terminal session's login stopped working (ssh asked for the password again): it's
        closed, and the login window opens again saying so, to try another username or password."""
        self.term.close(session)
        d = next((x for x in (self.result.devices if self.result else ()) if x.key == session.device_key), None)
        if d is None:
            self.status.text = _("Login failed.")
            return
        asyncio.create_task(self._open_ssh(d, _("Login failed: the device didn't take the password.")))

    async def _ssh_login(self, d, problem_text: str = ""):
        """Ask for the username and password (and confirm the port), then log in once to check
        them, as the device tools do: a login that doesn't work says why here, to try again. Gives
        (user, password, port); None when cancelled."""
        from opendisco import credstore, devicegui, devicetools, terminal
        own = devicetools.OWN_SSH
        answer = self.loop.create_future()
        said = d.said_ports("ssh")
        found = sorted(p for p, k in d.services.items() if k == "ssh")
        where = (tr("It says SSH is on {ports}",
                    ports=", ".join(f"{p} ({_(core.PORT_SOURCES[s])})" for s, p in said.items()))
                 if said else _("It doesn't say which port SSH is on"))
        if found:
            where += tr("; SSH answers on {ports}.", ports=", ".join(map(str, found)))
        elif d.ports is not None:
            where += _("; a deep check found no SSH answering.")
        else:
            where = i18n.stop(where)
        # The device's own remembered login, else the default saved login (Settings), else the
        # last username typed
        known_user, known_password, chosen = await devicegui.login_to_fill(self, d)
        kept = devicegui._remembered(self, d) if chosen is None else None
        user = toga.TextInput(value=known_user, placeholder=_("e.g. ubnt or admin"), style=Pack(flex=1))
        password = util.no_password_autofill(toga.PasswordInput(value=known_password,
                                                                placeholder=_("empty: use an SSH key"),
                                                                style=Pack(flex=1)))
        picker = devicegui.saved_login_picker(self, user, password, chosen)
        port = toga.TextInput(value=str((kept or {}).get("port") or d.port("ssh")), style=Pack(width=80))
        problem = devicegui._status(devicegui._fill(problem_text, 44))
        connect = toga.Button(_("Connect"), on_press=lambda w: finish(True))

        async def check(user_val, password_val, port_val):
            """Log in and out once; the window closes only on a login that works."""
            login = devicegui.sshrun.Login(d.ip, port_val, user_val, password_val,
                                             terminal.host_key_alias(d.mac, d.ip), self.known_hosts)
            problem.text = tr("Logging in to {where}…", where=login.where)
            connect.enabled = False
            try:
                await devicegui._work(devicegui.sshrun.check_login, login)
            except devicegui.sshrun.SSHError as e:
                if not answer.done():
                    problem.text = devicegui._fill(tr("Login failed: {reason}", reason=e), 44)
                    connect.enabled = True
                return
            if answer.done():  # (cancelled meanwhile)
                return
            answer.set_result((user_val, password_val, port_val))
            if picker:
                picker.close()
            window.close()

        def finish(ok):
            if answer.done() or (ok and not connect.enabled):  # (a check is under way)
                return
            if ok:
                user_val = user.value.strip()
                if user_val and not sshcommon.valid_user(user_val):
                    problem.text = devicegui._fill(_("A username can't have spaces, quotes or line breaks."), 44)
                    return
                text = port.value.strip()
                if not text.isdigit() or not 0 < int(text) < 65536:
                    problem.text = devicegui._fill(_("The port is a number from 1 to 65535."), 44)
                    return
                if picker and picker.busy():
                    problem.text = devicegui._fill(_("Wait a moment: the saved login is still being filled in."), 44)
                    return
                asyncio.create_task(check(user_val, password.value, int(text)))
                return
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

        password.on_confirm = lambda widget: finish(True)
        user.on_confirm = lambda widget: password.focus()
        label = Pack(width=80)
        size = (520, 320 if picker else 280)
        window = toga.Window(title=tr("SSH to {ip}", ip=d.ip), on_close=closing,
                             **self._window_frame(size, resizable=False))
        window.content = self._fit_content(size, [
            toga.Label(f"{d.ip}  {d.name or d.model or d.mac or ''}".strip()),
            toga.Label(where),
            *([picker.row] if picker else []),
            toga.Box(style=Pack(direction=ROW, align_items="center", gap=8),
                     children=[toga.Label(_("Username"), style=label), user]),
            toga.Box(style=Pack(direction=ROW, align_items="center", gap=8),
                     children=[toga.Label(_("Password"), style=label), password]),
            toga.Box(style=Pack(direction=ROW, align_items="center", gap=8),
                     children=[toga.Label(_("Port"), style=label), port]),
            toga.Label(self._wrap(i18n.sentences(
                _("The password goes only to the device.") if own else _("The password goes only to ssh."),
                tr("Remembered logins are kept in {store}, never in a file.", store=credstore.store_name()))
                if devicegui.remembers_logins(self) and d.mac and credstore.available() else
                _("The password goes only to the device, and is kept in memory to log in again if the "
                  "connection drops. It isn't stored.") if own
                else _("The password goes only to ssh, and is kept in memory to log in again if the "
                       "connection drops. It isn't stored."))),
            toga.Box(style=Pack(direction=ROW, align_items="center", gap=8), children=[
                problem,
                toga.Button(_("Cancel"), on_press=lambda w: finish(False)),
                connect])])
        self._show_over_main(window)
        (password if user.value else user).focus()
        cancel_cb = lambda: finish(False)  # noqa: E731
        self.register_dialog_cancel(cancel_cb)
        try:
            return await answer
        finally:
            self.unregister_dialog_cancel(cancel_cb)

    def _open_ping(self, d):
        from opendisco import terminal
        session = self.term.find(d.key, "ping")
        if session:
            if not session.alive:
                session.type(b"\r")  # start it again
            self._show_terminal(session)
            return
        argv = terminal.ping_argv(d.ip)
        if not terminal.in_app_terminals():
            terminal.open_console_window(argv)
            self.status.text = tr("Pinging {ip} in its own window.", ip=d.ip)
            return
        title = f"{d.ip}  ping" + (f"  {d.name or d.model}" if d.name or d.model else "")
        self._show_terminal(self.term.open(d.key, "ping", title, argv))

    # -- rescanning one device -------------------------------------------------------
    def _rescan(self, d):
        self._tool_said(tr("Rescanning {ip}…", ip=d.ip), begins=True)
        asyncio.create_task(self.reread(d))

    async def reread(self, d):
        """Rescan d as a device tool's last step (after a firmware update, say): (the device as found
        again, whether it answered discovery). None when a scan, a rescan or a port search is busy."""
        result = self.result
        if not result or self.running or self.rescanning or self.finding:
            return None
        self.rescanning = True
        self._update_find_buttons()
        self.spinner.start()
        error = None
        try:
            dev, answered = await self.loop.run_in_executor(
                None, core.rescan_device, result, d, lambda m: self._from_worker(self._append_log, m))
        except Exception as e:
            dev, answered, error = d, False, f"{type(e).__name__}: {e}"
        self._rescanned(result, dev, answered, error)
        return dev, answered

    def _rescanned(self, result, d, answered, error):
        self.rescanning = False
        self.spinner.stop()
        self._update_find_buttons()
        if result is not self.result:  # a new scan started meanwhile
            return
        self._show_devices(result.devices)
        if self._selected_device() is d:
            self._show_details(d)
            self._show_packets(d, force=True)
        if error:
            self._tool_said(tr("Rescan of {ip} failed: {error}", ip=d.ip, error=error))
            return
        ports = ", ".join(f"{p} {k}" for p, k in sorted(d.services.items())) or _("no management ports open")
        self._tool_said(tr("Rescanned {ip}: answered discovery; {ports}.", ip=d.ip, ports=ports) if answered
                        else tr("Rescanned {ip}: no discovery reply; {ports}.", ip=d.ip, ports=ports))

    # -- health: the latest firmware and latency (health.py) ---------------------------
    firmware = None  # health.Firmware: the latest releases for the platforms found
    measuring = None  # the scan whose devices' latency is being measured

    def _check_firmware(self, devices):
        """Give each device the latest firmware for its platform, as far as it's known, and look up
        the rest in the background (Settings: "Check firmware versions during scans")."""
        if not self.settings.get("check_firmware", True):
            return
        if self.firmware is None:
            self.firmware = health.Firmware(self.paths.data, on_found=lambda: self._from_worker(self._health_changed),
                                            log=lambda m: self._from_worker(self._append_log, m, False))
        self.firmware.add(devices)

    def _health_changed(self):
        """New firmware answers or latency: shown in the list and in Details."""
        self._show_devices(self._all_devices())
        d = self._selected_device()
        if d is not None:
            self._show_details(d)

    def _measure_latency(self, devices=None):
        """Ping devices a few times each, in the background: all of them after a scan (or from
        Device > Measure latency to all devices), or the ones given."""
        res = self.result
        if res is None:
            self.status.text = _("Latency is measured once a scan has finished.")
            return
        if self.measuring is res:
            self.status.text = _("Measuring latency already…")
            return
        asked = devices is not None
        devices = [d for d in (devices if asked else res.devices)
                   if d.ip and (asked or (d.key not in self.hidden and health.pingable(d, self._kept_for(d))))]
        if not devices:
            return
        self.measuring = res
        self._append_log(tr("Measuring latency to {ip}…", ip=devices[0].ip) if len(devices) == 1
                         else tr("Measuring latency to {count} devices…", count=len(devices)), status=asked)

        def work():
            error = None
            try:
                health.measure(devices)
            except OSError as e:
                error = str(e)
            except Exception as e:
                error = f"{type(e).__name__}: {e}"
                self._from_worker(self._append_log, traceback.format_exc(), False)
            self._from_worker(self._measured, res, devices, asked, error)

        threading.Thread(target=work, daemon=True).start()

    def _measured(self, res, devices, asked, error):
        if self.measuring is res:
            self.measuring = None
        if res is not self.result:  # a new scan started meanwhile
            return
        if error:
            self._append_log(tr("Latency not measured: {error}", error=error), status=asked)
            return
        if res.diag_args:  # flags high latency and loss
            core.diagnose(res.inv, *res.diag_args)
            res.devices = core.sorted_devices(res.inv)
        self._health_changed()
        self._append_log(health.summary(devices), status=asked)

    # -- chasing one device's ports ---------------------------------------------------
    async def _find_after_warning(self, d, kind):
        if self.settings.get("skip_port_warning") or self.port_warning_accepted or await self._port_warning(d):
            self._find(d, kind)

    async def _port_warning(self, d) -> bool:
        """Say what a port search can set off, and ask to go ahead (phones once a run; elsewhere
        until "Don't warn again" is ticked)."""
        text = _(PORT_SEARCH_WARNING).format(ip=d.ip)
        if self.caps["mobile"]:  # phones have no extra windows: a plain question
            text = text.replace(_("this computer"),
                                phone.hook(self, "here")(self) if self.phone_ui else _("this phone"))
            ok = await self.main_window.dialog(toga.QuestionDialog(_("Port search"),
                                                                   i18n.sentences(text, _("Go ahead?"))))
            self.port_warning_accepted = bool(ok)
            return bool(ok)
        answer = self.loop.create_future()
        quiet = toga.Switch(_("Don't warn again"))
        ticked = []  # read before the window closes (Windows empties its widgets as it goes)

        def finish(ok):
            if not answer.done():
                ticked.append(quiet.value)
                answer.set_result(ok)
                window.close()

        def closing(widget, **kwargs):
            if not answer.done():
                answer.set_result(False)
            return True

        window = toga.Window(title=tr("Port search on {ip}", ip=d.ip), on_close=closing,
                             **self._window_frame((540, 240), resizable=False))
        window.content = self._fit_content((540, 240), [
            toga.Label(i18n.fill(text, 78)),
            quiet,
            toga.Box(style=Pack(direction=ROW, gap=8), children=[
                toga.Box(style=Pack(flex=1)),
                toga.Button(_("Cancel"), on_press=lambda w: finish(False)),
                toga.Button(_("Search ports"), on_press=lambda w: finish(True))])], gap=10)
        self._show_over_main(window)
        cancel_cb = lambda: finish(False)  # noqa: E731
        self.register_dialog_cancel(cancel_cb)
        try:
            ok = await answer
        finally:
            self.unregister_dialog_cancel(cancel_cb)
        if ok and ticked and ticked[0]:
            self.settings["skip_port_warning"] = True
            self._save_settings()
        return ok

    def _find(self, d, kind):
        """Look for one device's SSH, HTTPS or HTTP port, or every open port ("all"): the deep
        check, then all 65535 TCP ports until it turns up. Stop ends it."""
        if self.running or self.rescanning or self.finding or self.result is None \
                or self.result.inv.devices.get(d.key) is not d:  # (started while the warning was up)
            self.status.text = _("Works once the scan has finished.")
            return
        self.finding = True
        self.start_button.enabled, self.stop_button.enabled = False, True
        self._update_find_buttons()
        self.spinner.start()
        name = _(core.SERVICE_NAMES[kind])  # HTTPS, HTTP, SSH or "services"
        self._tool_said(tr("Looking for every open port on {ip}…", ip=d.ip) if kind == "all"
                        else tr("Looking for {service} on {ip}…", service=name, ip=d.ip), begins=True)
        result = self.result

        def progress(done, total, found):
            self._from_worker(setattr, self.status, "text",
                              tr("{ip}: checked {done:,} of {total:,} TCP ports for {service}, {found} open…",
                                 ip=d.ip, done=done, total=total, service=name, found=found))

        def work():
            error, ports = None, []
            try:
                ports = core.find_ports(result, d, kind, lambda m: self._from_worker(self._append_log, m), progress)
            except Exception as e:
                error = f"{type(e).__name__}: {e}"
            self._from_worker(self._found_ports, result, d, kind, ports, error)

        threading.Thread(target=work, daemon=True).start()

    def _found_ports(self, result, d, kind, ports, error):
        self.finding = False
        if not self.running:  # (a scan started meanwhile keeps its Stop)
            self.spinner.stop()
            self.start_button.enabled, self.stop_button.enabled = True, False
        self._update_find_buttons()
        if result is None or result is not self.result:
            return
        self._show_devices(result.devices)
        if self._selected_device() is d:
            self._show_details(d)
            self._show_packets(d, force=True)
        if error:
            self._tool_said(tr("Port search on {ip} failed: {error}", ip=d.ip, error=error))
            return
        name = core.SERVICE_NAMES[kind]
        search = d.port_search
        everything = ", ".join(f"{p} {d.services[p]}" for p in d.ports or []) or _("none")
        if kind == "all":
            self._tool_said(tr("{ip}: open TCP ports: {ports}", ip=d.ip, ports=everything)
                            + (_(" (stopped early)") if search.get("stopped") else ""))
        elif ports:
            self._tool_said(tr("{service} on {ip}: port {ports}.", service=name, ip=d.ip,
                               ports=", ".join(map(str, ports))))
        elif not search.get("stopped"):
            self._tool_said(tr("No {service} on {ip} in any of the 65,535 TCP ports. Open: {ports}.",
                               service=name, ip=d.ip, ports=everything))
        else:
            self._tool_said(tr("No {service} on {ip} in the {checked:,} ports checked before stopping. Open: {ports}.",
                               service=name, ip=d.ip, checked=search["checked"], ports=everything))

    def _tool_said(self, text, begins=False):
        """The status line; on iOS also the Tools console, which keeps what the tools found (a
        blank line before each tool's run)."""
        self.status.text = text
        if self.console is not None:
            phone.say(self, ("\n" if begins and self.console.value else "") + text)

    def _update_find_buttons(self):
        """Phones: the Find buttons act on the device last tapped, once a scan has finished. (iOS:
        all of Tools.)"""
        if self.phone_ui:
            phone.update_tools(self)
            return
        if not self.find_buttons:
            return
        d = self._selected_device()
        idle = bool(d and d.ip and self.result) and not (self.running or self.rescanning or self.finding)
        for button in self.find_buttons:
            button.enabled = idle

    def on_find_button(self, widget, **kwargs):
        if self.finding and self.phone_ui:  # the button of the search reads Stop
            self.on_stop(widget)
            return
        d = self._selected_device()
        if d is not None:
            self.find_from = widget.id
            self._device_action(widget.id)

    # -- a device's issues: the Status column's hover text and list ------------------
    @staticmethod
    def _issue_text(d, width=None) -> str:
        lines = []
        for level, tag, msg in d.issues:
            line = f"{core.status_label(tag)} ({_level(level)}): {msg}"
            if width and i18n.width(line) > len(line):  # Japanese: no spaces for textwrap to break at
                line = i18n.fill(line, width).replace("\n", "\n    ")
            elif width:
                line = textwrap.fill(line, width, subsequent_indent="    ")
            lines.append(line)
        return "\n".join(lines)

    def on_activate(self, widget, row=None, **kwargs):
        d = self._device(getattr(row, "key", None)) if row is not None else None
        if d is not None and d.issues:
            self._show_issues(d)

    def _show_issues(self, d):
        """Every finding for one device, with its public write-ups (CVE pages) one click away."""
        links = core.issue_links(d)
        text = toga.MultilineTextInput(readonly=True, value=self._issue_text(d),
                                       style=Pack(flex=1, font_family="monospace", font_size=11))
        rows = [toga.Box(style=Pack(flex=1)), toga.Button(_("Close"), on_press=lambda w: window.close())]
        if links:
            pick = toga.Selection(items=[name for name, _ in links], style=Pack(width=200))
            rows[:0] = [toga.Label(_("Read about")), pick,
                        toga.Button(_("Open"), on_press=lambda w: webbrowser.open(dict(links)[pick.value]))]
        title = f"{d.ip or d.mac}  {d.name or d.model or ''}".strip()
        window = toga.Window(title=tr("Issues: {device}", device=title), **self._window_frame((720, 360)))
        window.content = toga.Box(style=Pack(direction=COLUMN, margin=12, gap=8), children=[
            text, toga.Box(style=Pack(direction=ROW, align_items="center", gap=8), children=rows)])
        self._show_over_main(window)

    def _tip(self, index) -> str:
        """Hover text for a table row: its device's issues, or nothing."""
        try:
            d = self._device(getattr(self.table.data[index], "key", None))
        except IndexError:
            return ""
        if d is None or not d.issues:
            return ""
        return self._issue_text(d, 90) + "\n\n" + (_("Double-click for the list and CVE pages.") if core.issue_links(d)
                                                   else _("Double-click for the list."))

    def _install_status_tips(self):
        """Hovering over a device lists its issues (Toga's tables have no tooltips of their own)."""
        try:
            if self.caps["platform"] == "macos":
                self._status_tips_macos()
            elif self.caps["platform"] == "windows":
                view = self.table._impl.native
                view.ShowItemToolTips = True

                def retrieve(sender, e):  # runs after Toga's own handler has made the row
                    if e.Item is not None:
                        e.Item.ToolTipText = self._tip(e.ItemIndex)

                view.RetrieveVirtualItem += retrieve
                self._tip_handler = retrieve
            elif self.caps["platform"] == "linux":
                view = self.table._impl.native_table

                def query(widget, x, y, keyboard, tooltip):
                    found, _x, _y, _model, path, _iter = widget.get_tooltip_context(x, y, keyboard)
                    text = self._tip(path.get_indices()[0]) if found and path else ""
                    if not text:
                        return False
                    tooltip.set_text(text)
                    widget.set_tooltip_row(tooltip, path)
                    return True

                view.set_has_tooltip(True)
                view.connect("query-tooltip", query)
        except Exception:  # cosmetic: Show issues… and Details still have it all
            self._append_log("Couldn't add the hover lists:\n" + traceback.format_exc())

    def _status_tips_macos(self):
        """macOS: each row's cells carry the hover text, set as the table makes them."""
        from rubicon.objc import NSInteger, ObjCInstance, objc_id, objc_method, send_super
        from rubicon.objc.runtime import libobjc
        native = self.table._impl.native_table
        table_class = native.objc_class
        app = self

        global _TIP_TABLE
        if _TIP_TABLE is None:
            class OpenDiscoTipTable(table_class):
                @objc_method
                def tableView_viewForTableColumn_row_(self, table, column, row: int):
                    view = send_super(__class__, self, "tableView:viewForTableColumn:row:", table, column, row,
                                      argtypes=[objc_id, objc_id, NSInteger], restype=objc_id)
                    if not view:
                        return None
                    view = ObjCInstance(view)
                    view.toolTip = app._tip(row) or None
                    return view

            _TIP_TABLE = OpenDiscoTipTable
        libobjc.object_setClass(native, _TIP_TABLE)

    # -- sorting by a column -------------------------------------------------------
    @property
    def sort(self):
        """(column, descending) the device list is sorted by, or None: settings.json's own entry,
        the one place it's kept. A heading's click writes it there; hiding its column, or finding
        it hidden when the app opens, takes it out, so it can't come back with the column."""
        return mainview.saved_sort(self.settings.get(records.SORT_KEY), ACCESSORS)

    def _sort_by(self, column):
        """A column's heading was clicked: the list sorted by that column, smallest first, or the
        other way round when it already was. Devices found through another stay under it."""
        if column not in ACCESSORS:
            return
        descending = self.sort is not None and self.sort[0] == column and not self.sort[1]
        self.settings[records.SORT_KEY] = [column, descending]
        self._save_settings()
        self._show_devices(self._all_devices())
        self._show_sort_arrow()

    def _install_sorting(self):
        """Clicking a column's heading sorts the list by it (Toga's tables don't sort)."""
        try:
            if self.caps["platform"] == "macos":
                self._sorting_macos()
            elif self.caps["platform"] == "windows":
                import System.Windows.Forms as WinForms
                view = self.table._impl.native
                view.HeaderStyle = WinForms.ColumnHeaderStyle.Clickable

                def clicked(sender, e):
                    shown = self._shown()
                    if 0 <= e.Column < len(shown):
                        self._sort_by(shown[e.Column])

                view.ColumnClick += clicked
                self._sort_handler = clicked
            elif self.caps["platform"] == "linux":
                # Toga makes the columns again whenever the rows are replaced
                self.table._impl.native_table.connect("columns-changed", lambda view: self._sorting_gtk())
                self._sorting_gtk()
            self._show_sort_arrow()
        except Exception:  # the list keeps its usual order
            self._append_log("Couldn't make the columns sortable:\n" + traceback.format_exc())

    def _sorting_macos(self):
        """macOS: the table tells its delegate (itself) about clicks on a heading."""
        from rubicon.objc import objc_method
        from rubicon.objc.runtime import libobjc
        native = self.table._impl.native_table
        app = self

        global _SORT_TABLE
        if _SORT_TABLE is None:
            class OpenDiscoSortTable(native.objc_class):
                @objc_method
                def tableView_didClickTableColumn_(self, table, column) -> None:
                    # By position: newer Toga names its columns after nothing the app knows
                    index = table.columnWithIdentifier(column.identifier)
                    shown = app._shown()
                    if 0 <= index < len(shown):
                        app._sort_by(shown[index])

            _SORT_TABLE = OpenDiscoSortTable
        libobjc.object_setClass(native, _SORT_TABLE)
        native.allowsColumnSelection = False  # a click on a heading sorts; it doesn't select the column
        native.delegate = None  # the table asks its delegate what it answers to only when it's set
        native.delegate = native

    def _sorting_gtk(self):
        """Linux: each column's heading clickable, as the columns are made (Toga makes new ones
        whenever the rows are replaced, unclickable)."""
        try:
            for column, accessor in zip(self.table._impl.native_table.get_columns(), self._shown()):
                if not column.get_clickable():  # new: not yet connected
                    column.set_clickable(True)
                    column.connect("clicked", lambda widget, accessor=accessor: self._sort_by(accessor))
            self._show_sort_arrow()
        except Exception:
            pass

    def _show_sort_arrow(self):
        """The arrow on the heading of the column the list is sorted by (▲ smallest first)."""
        column, descending = self.sort or (None, False)
        try:
            if self.caps["platform"] == "macos":
                from rubicon.objc import ObjCClass
                view = self.table._impl.native_table
                arrow = ObjCClass("NSImage").imageNamed("NSDescendingSortIndicator" if descending
                                                        else "NSAscendingSortIndicator")
                shown = None
                for native, accessor in zip(view.tableColumns, self._shown()):
                    view.setIndicatorImage(arrow if accessor == column else None, inTableColumn=native)
                    shown = native if accessor == column else shown
                view.highlightedTableColumn = shown
            elif self.caps["platform"] == "windows":
                view = self.table._impl.native
                for native, accessor in zip(view.Columns, self._shown()):
                    text = _(HEADINGS[accessor]) + (SORT_ARROWS[descending] if accessor == column else "")
                    if native.Text != text:
                        native.Text = text
            elif self.caps["platform"] == "linux":
                from gi.repository import Gtk
                order = Gtk.SortType.DESCENDING if descending else Gtk.SortType.ASCENDING
                for native, accessor in zip(self.table._impl.native_table.get_columns(), self._shown()):
                    native.set_sort_indicator(accessor == column)
                    native.set_sort_order(order)
        except Exception:
            pass  # cosmetic

    # -- clipboard and hidden devices -----------------------------------------------
    def _copy(self, text, what):
        try:
            if self.caps["platform"] == "macos":
                from rubicon.objc import ObjCClass
                board = ObjCClass("NSPasteboard").generalPasteboard
                board.clearContents()
                board.setString(text, forType="public.utf8-plain-text")
            elif self.caps["platform"] == "windows":
                import System.Windows.Forms as WinForms
                WinForms.Clipboard.SetText(text)
            elif self.caps["platform"] == "linux":
                from gi.repository import Gdk, Gtk
                board = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
                board.set_text(text, -1)
                board.store()
            elif self.phone_ui:
                phone.native(self).copy_text(text)
            else:
                raise NotImplementedError
            self.status.text = tr("Copied {what} {value}", what=what, value=text)
        except Exception:
            self.status.text = tr("{what}: {value} (copying isn't supported here)", what=what, value=text)

    def _update_hidden_button(self):
        self.hidden_button.text = tr("Hidden devices ({count})…", count=len(self.hidden))

    def on_hidden(self, widget, **kwargs):
        def rows():
            return [{"mac": info.get("mac") or _("(no MAC)"), "ip": info.get("ip", ""),
                     "vendor": info.get("vendor", ""), "model": info.get("model", ""), "name": info.get("name", ""),
                     "key": key}
                    for key, info in sorted(self.hidden.items(), key=lambda kv: kv[1].get("ip", ""))]

        table = toga.Table(columns=_headed([N_("MAC"), N_("IP"), N_("Vendor"), N_("Model"), N_("Name")]), data=rows(),
                           multiple_select=True, style=Pack(flex=1))

        def unhide(keys):
            for key in keys:
                self.hidden.pop(key, None)
            self._save_settings()
            self._update_hidden_button()
            self._show_devices(self._all_devices())
            table.data = rows()

        window = toga.Window(title=_("Hidden devices"), **self._window_frame((700, 380)))
        window.content = toga.Box(style=Pack(direction=COLUMN, margin=12, gap=8), children=[
            toga.Label(_("These are left out of the table, by MAC address, in every scan until unhidden. "
                         "Exports still include them.")),
            table,
            toga.Box(style=Pack(direction=ROW, gap=8), children=[
                toga.Box(style=Pack(flex=1)),
                toga.Button(_("Unhide selected"), on_press=lambda w: unhide([r.key for r in table.selection])),
                toga.Button(_("Unhide all"), on_press=lambda w: unhide(list(self.hidden))),
                toga.Button(_("Close"), on_press=lambda w: window.close())])])
        self._show_over_main(window)

    # -- exports and holding addresses ---------------------------------------------
    async def on_export(self, widget, **kwargs):
        """The Site Report; on desktops, first a choice of it, the scan's data or the extras
        (records.SITE_EXPORTS). (Phones: the Site Report; their Export offers the rest through _export.)"""
        if not self.result:
            return
        if self.caps["mobile"]:
            await self._export("scan")
            return
        self._export_chooser()

    def _export_chooser(self):
        """Export: the Site Report first, for the site named above it (kept for next time), then the
        scan's data and the site-wide extras."""
        backups = records.all_backups()
        notes = len(self.device_notes.items)
        state = {"backups": (bool(backups), tr("{files} file(s) from {devices} device(s)",
                                               files=sum(len(p) for _, p in backups), devices=len(backups))
                             if backups else _("none saved yet")),
                 "notes": (bool(notes), tr("{count} note(s)", count=notes) if notes else _("none written yet")),
                 "full": (True, fullexport.chooser_extra(self._all_devices(), self.paths.cache))}
        choices = []
        for kind, button, text, types in [records.SCAN_EXPORT, records.DATA_EXPORT, *records.SITE_EXPORTS,
                                          records.FULL_EXPORT]:
            enabled, extra = state.get(kind, (True, ""))
            saved = types[:1] if self.caps["mobile"] else types  # phones save the first type only
            text = records.choice_text(_(text), saved, extra)
            if kind == "full":  # (it holds the config backups)
                text = i18n.sentences(text, _(fullexport.PRIVATE))
            choices.append((kind, _(button), text, enabled))
        firmware = toga.Switch(_("With the downloaded firmware"), value=True)
        site = toga.TextInput(value=self.settings.get(records.SITE_KEY, ""), placeholder=_(SITE_EXAMPLE),
                              style=Pack(flex=1))

        def pick(kind):
            if kind == "scan":  # before closing: Windows empties a window's text boxes as it closes it
                self._remember_site(site.value)
            with_firmware = firmware.value
            close()
            asyncio.create_task(self._export(kind, with_firmware))

        rows = [toga.Box(style=Pack(direction=ROW, align_items="center", gap=10), children=[
                    toga.Button(button, enabled=enabled, on_press=lambda w, kind=kind, **kw: pick(kind),
                                style=Pack(width=170)),
                    toga.Label(i18n.fill(text, 58), style=Pack(flex=1))])
                for kind, button, text, enabled in choices]
        if fullexport.firmware_files(self.paths.cache):  # under the Full Export's line
            rows.append(toga.Box(style=Pack(direction=ROW, gap=10),
                                 children=[toga.Box(style=Pack(width=170)), firmware]))
        content = toga.Box(style=Pack(direction=COLUMN, margin=14, gap=10), children=[
            toga.Box(style=Pack(direction=ROW, align_items="center", gap=10), children=[
                toga.Label(_("Site name:"), style=Pack(width=170, text_align="right")), site]),
            *rows, toga.Box(style=Pack(direction=ROW), children=[
                toga.Box(style=Pack(flex=1)), toga.Button(_("Close"), on_press=lambda w, **kw: close())])])
        close = self._show_panel(_("Export"), content, (640, 460))

    async def _export(self, kind: str, firmware: bool = True):
        """Save the Site Report ("scan"), the scan's data ("data"), one of records.SITE_EXPORTS or the
        Full Export ("full", with the downloaded firmware or without), named for now. On phones the
        Site Report asks for the site's name first."""
        stamp = time.strftime("%Y%m%d-%H%M")
        devices = self._all_devices()
        if kind == "full":
            await self._full_export(devices, firmware)
            return
        if kind == "scan":
            if self.caps["mobile"]:  # (desktops ask in Export's choices)
                self._ask_site_name()
            else:
                await self._save_site_report()
            return
        if kind == "data":
            res = self.result
            await self._save_export(f"opendisco-scan-{stamp}.csv",
                                    _("Export: Scan data (.csv for a spreadsheet, .json)"),
                                    records.DATA_EXPORT[3], lambda path: core.write_export(res, path))
            return
        _kind, button, _text, types = next(e for e in records.SITE_EXPORTS if e[0] == kind)
        names = {"security": "security", "backups": "config-backups", "notes": "notes", "log": "log"}
        log = self._full_log()
        await self._save_export(f"opendisco-{names[kind]}-{stamp}.{types[0]}",
                                tr("Export: {what}", what=_(button).rstrip("…")), types,
                                lambda path: records.write_site_export(kind, path, devices, self.device_notes, log))

    async def _full_export(self, devices, firmware: bool):
        """Save the Full Export (fullexport.py), written in a worker thread: with firmware it can be
        hundreds of MB."""
        res, site, log = self.result, self.settings.get(records.SITE_KEY, ""), self._full_log()
        extras = {"devices": devices, "hidden": set(self.hidden), "activity": fullexport.activity(self),
                  "settings": dict(self.settings), "data": self.paths.data, "cache": self.paths.cache,
                  "firmware": firmware}
        say = lambda text: self._from_worker(setattr, self.status, "text", text)  # noqa: E731
        title = tr("Export: {what}", what=_(records.FULL_EXPORT[1]).rstrip("…"))
        await self._save_export(fullexport.file_name(site), title, records.FULL_EXPORT[3],
                                lambda path: fullexport.write_full_export(path, res, self.device_notes, log, site,
                                                                          extras, self.demo is not None, say),
                                slow=True)

    async def _save_site_report(self):
        """Save the Site Report (records.site_report) for the site last named."""
        res, site = self.result, self.settings.get(records.SITE_KEY, "")
        await self._save_export(records.report_file_name(site), _("Save the Site Report"), ["html"],
                                lambda path: core.write_export(res, path, site, demo=self.demo is not None))

    def _remember_site(self, name: str):
        """The Site Report's site name, offered again next time."""
        name = " ".join(name.split())
        if name != self.settings.get(records.SITE_KEY, ""):
            self.settings[records.SITE_KEY] = name
            self._save_settings()

    def _ask_site_name(self):
        """Phones: the site the Site Report is for (kept for next time), then the report saved and
        shared."""
        site = toga.TextInput(value=self.settings.get(records.SITE_KEY, ""), placeholder=_(SITE_EXAMPLE),
                              style=Pack(flex=1))

        def save(widget, **kwargs):
            if self.phone_ui:
                phone.hook(self, "end_editing")(self)  # so the name has its last character
            self._remember_site(site.value)
            close()
            asyncio.create_task(self._save_site_report())

        save_btn = toga.Button(_("Save"), on_press=save)
        save_btn._phone_role = "primary"
        content = toga.Box(style=Pack(direction=COLUMN, margin=14, gap=10), children=[
            toga.Label(self._wrap(_("The site this report is for, named in its heading (kept for the next one); "
                                    "leave it empty for none."))),
            site, toga.Box(style=Pack(direction=ROW), children=[save_btn])])
        close = self._show_panel(_("Site Report"), content, (440, 170))
        site.focus()

    async def _save_export(self, name: str, title: str, file_types: list, write, slow: bool = False):
        """Save an export where this platform keeps files: a save dialog on desktops; on phones, the
        share sheet (iOS) or Downloads (Android). write(path) writes it in the format its
        extension names; slow: in a worker thread (the Full Export)."""
        if self.demo is not None:  # named and stamped as the demo's
            from opendisco import demo
            name, made = demo.file_name(name), write
            write = lambda path: (made(path), demo.stamp_file(path))  # noqa: E731

        async def written(path):
            if slow:
                await asyncio.get_running_loop().run_in_executor(None, write, path)
            else:
                write(path)
        try:
            if self.caps["mobile"]:  # Toga has no save dialog there
                folder = Path(self.paths.cache) / "exports"  # in place of the last one: shared already, or not wanted
                shutil.rmtree(folder, ignore_errors=True)
                folder.mkdir(parents=True)
                path = _safe_export_path(folder, name)
                await written(str(path))
                share = getattr(phone.native(self), "share", None) if self.phone_ui else None
                if share is not None:  # iOS: Files, Mail, AirDrop…
                    share(self, path)
                    return
                if self.caps["platform"] == "android":
                    try:
                        saved = await asyncio.get_running_loop().run_in_executor(
                            None, self._save_to_downloads, name, path)
                    finally:
                        shutil.rmtree(folder, ignore_errors=True)
                    self.status.text = tr("Saved {path}", path=saved)
                    return
                self.status.text = tr("Saved {path}", path=path)
                return
            path = await self.main_window.dialog(toga.SaveFileDialog(title, name, file_types=file_types))
            if not path:
                return
            await written(str(path))
        except Exception as e:  # a read-only folder, a full disk, Android refusing...
            self.status.text = tr("Couldn't save the export: {error}", error=getattr(e, "strerror", None) or e)
            return
        self.status.text = tr("Saved {path}", path=path)

    def _save_to_downloads(self, name: str, source) -> str:
        """Android: save a report (Path streamed in chunks, or text/bytes) where a file manager or
        browser can open it, the Downloads folder (Android 10 and later; earlier, the app's folder
        on shared storage)."""
        import mimetypes
        from java import jclass
        if not name or "/" in name or "\\" in name or "\x00" in name or name in (".", "..") or Path(name).name != name:
            raise ValueError(f"Invalid export filename: {name!r}")
        context = self._impl.native.getApplicationContext()
        if jclass("android.os.Build$VERSION").SDK_INT < 29:
            dst = _safe_export_path(Path(str(context.getExternalFilesDir(None))), name)
            if isinstance(source, Path):
                shutil.copyfile(source, dst)
            else:
                data = source.encode("utf-8") if isinstance(source, str) else bytes(source)
                dst.write_bytes(data)
            return str(dst)
        columns = jclass("android.provider.MediaStore$MediaColumns")
        values = jclass("android.content.ContentValues")()
        values.put(columns.DISPLAY_NAME, name)
        values.put(columns.MIME_TYPE, mimetypes.guess_type(name)[0] or "application/octet-stream")
        values.put(columns.RELATIVE_PATH, jclass("android.os.Environment").DIRECTORY_DOWNLOADS)
        resolver = context.getContentResolver()
        uri = resolver.insert(jclass("android.provider.MediaStore$Downloads").EXTERNAL_CONTENT_URI, values)
        if uri is None:
            raise OSError(_("Android couldn't create the file in Downloads."))
        stream = None
        try:
            stream = resolver.openOutputStream(uri)
            if stream is None:
                raise OSError(_("Android couldn't open the file in Downloads."))
            if isinstance(source, Path):
                with open(source, "rb") as fh:
                    while True:
                        chunk = fh.read(256 * 1024)
                        if not chunk:
                            break
                        stream.write(chunk)
            else:
                data = source.encode("utf-8") if isinstance(source, str) else bytes(source)
                stream.write(data)
        except BaseException:
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass
                stream = None
            try:
                resolver.delete(uri, None, None)
            except Exception:
                pass
            raise
        finally:
            if stream is not None:
                stream.close()
        try:  # Android adds " (1)" when the folder already has that name: say what it's called
            cursor = resolver.query(uri, [columns.DISPLAY_NAME], None, None, None)
            if cursor is not None:
                try:
                    if cursor.moveToFirst():
                        name = cursor.getString(0) or name
                finally:
                    cursor.close()
        except Exception:
            pass
        return tr("{name} in Downloads", name=name)

    def _kept_for(self, d) -> bool:
        return self.kept is not None and self.kept.covers(d)

    def _update_hold_button(self):
        """Release addresses while some are kept; Keep addresses once a scan reached gear through one."""
        kept = bool(self.kept)
        self.hold_button.text = _("Release addresses") if kept else _("Keep addresses")
        self.hold_button.enabled = not self.running and (kept or (
            self.kept is not None and bool(self.result) and bool(self.result.mgr)
            and any(self.kept.wanted(d) for d in self.result.devices)))

    async def on_hold(self, widget, **kwargs):
        if self.kept:
            await self._release_hold()
            return
        if self.result:
            self._keep(self.result, manual=True)

    def _keep(self, res, then=None, manual=False):
        """Keep an address in each subnet the scan reached gear through (in a worker: sudo may ask)."""
        # Until the addresses are in place: a scan started meanwhile could put its own in those subnets
        self.hold_button.enabled = self.start_button.enabled = False
        devices = [d for d in res.devices if d.key not in self.hidden]
        busy = {ip for d in res.devices for ip in d.ips}

        def work():
            try:
                lines = self.kept.keep(devices, busy)  # sudo on macOS and Linux; on Windows, administrator rights
            except SystemExit as e:
                lines = [f"[error] {str(e.code).removeprefix('error: ')}"]
            except Exception as e:
                lines = [f"[error] {type(e).__name__}: {e}"]
            self._from_worker(self._held, lines, then, manual)

        threading.Thread(target=work, daemon=True).start()

    def _held(self, lines, then=None, manual=False):
        self.start_button.enabled = not self.running
        self._update_hold_button()
        if lines:
            self._append_log(_("Keeping these addresses for working on the gear (Release addresses removes them):")
                             + "\n" + "\n".join(lines), status=False)
        if not self.kept:
            if manual:
                self.notes.value += "\n\n" + ("\n".join(lines) or _("Nothing was reached through an address to keep."))
        else:
            if lines:
                self.notes.value = (_("Keeping these addresses for working on the gear (Release addresses removes "
                                      "them):") + "\n" + "\n".join(lines) + "\n\n" + self.notes.value)
            if manual:
                self._show_tab(self.notes_title)
            self._watch_kept()
        if then:
            then()

    def _watch_kept(self):
        if not self.watching_kept:
            self.watching_kept = True
            asyncio.create_task(self._check_kept())

    async def _check_kept(self):
        """Every minute while addresses are kept: sudo stays authorised (so removing them later needs
        no password), and each address is checked: put back if it went, moved or let go if it clashes.
        Not during a scan, which may be using them."""
        try:
            while self.kept:
                await asyncio.sleep(60)
                if not self.kept or self.running:
                    continue
                busy = {ip for d in self._all_devices() for ip in d.ips}

                def work():
                    try:
                        self.kept.mgr.keepalive()
                        return self.kept.check(busy)
                    except Exception as e:  # (the next minute tries again)
                        return [f"Checking the kept addresses failed: {type(e).__name__}: {e}"]

                for msg in await asyncio.get_running_loop().run_in_executor(None, work):
                    self._append_log(msg)
                self._update_hold_button()
        finally:
            self.watching_kept = False

    async def _release_hold(self):
        if not self.kept:
            return
        self.hold_button.enabled = False
        await asyncio.get_running_loop().run_in_executor(None, self.kept.release)
        self._update_hold_button()
        self.status.text = _("Temporary addresses removed.")

    # -- networks file (in Settings) ---------------------------------------------------
    def _networks_problem(self) -> str:
        """What's wrong with Settings' networks list as it's typed: the first line that can't be
        used, or "" when it can be saved."""
        try:
            for n, line in enumerate(self.networks.value.splitlines(), 1):
                line = line.split("#", 1)[0].strip()
                if line:
                    core.parse_alias_spec(line)
        except ValueError as e:
            return tr("Networks line {line}: {error}", line=n, error=e)
        return ""

    def on_save_networks(self, widget=None, **kwargs) -> bool:
        """Check Settings' networks list and save it; False, with the line that's wrong on the
        status line, when it can't be used."""
        problem = self._networks_problem()
        if problem:
            self.status.text = problem
            return False
        try:
            self.networks_path.write_text(self.networks.value, encoding="utf-8")
        except OSError as e:
            self.status.text = tr("Couldn't save {path}: {error}", path=self.networks_path, error=e.strerror or e)
            return False
        self.status.text = tr("Saved {path}", path=self.networks_path)
        return True

    def on_reset_networks(self, widget=None, **kwargs):
        try:
            self.networks.value = Path(core.DEFAULT_NETWORKS_FILE).read_text(encoding="utf-8")
        except OSError as e:
            self.status.text = tr("Couldn't read default networks: {error}", error=e.strerror or e)

    # -- settings and updates -------------------------------------------------------
    def _add_app_commands(self):
        """Settings… where each system keeps it (macOS: the app menu; Windows: File; Linux: the
        app's menu) and a check for updates (macOS: under About; Windows, Linux: Help). Android
        has no standard place for either: the check goes in its ⋮ menu, and Settings too unless
        it's in the title bar (phone_android)."""
        platform = self.caps["platform"]
        group = {"macos": toga.Group.APP, "android": toga.Group.COMMANDS}.get(platform, toga.Group.HELP)
        check = toga.Command(lambda command, **kwargs: self._check_for_update(quiet=False),
                             text=_("Check for OpenDisco updates…"), group=group,
                             section=-1 if platform == "macos" else 0, order=1)
        self.commands.add(check)
        if not self.caps["mobile"]:  # beside About (phones: in Settings)
            section = -1 if platform == "macos" else 0
            self.commands.add(
                toga.Command(self.show_terms, text=_("Terms of Use…"), group=group, section=section, order=2),
                toga.Command(self.show_licenses, text=_("Open-source licenses…"), group=group, section=section,
                             order=3))
        if not self.caps["mobile"]:  # (phones: in Settings, and over an empty list)
            self.commands.add(toga.Command(self.try_demo, text=_("Try the demo network"), group=toga.Group.HELP,
                                           section=-2 if platform == "macos" else 1))
        if not self.caps["mobile"]:  # the main window's parts and the list's columns
            self.commands.add(
                toga.Command(lambda command, **kwargs: self._toggle_pane("pane"),
                             text=_("Show or hide the device pane"), group=toga.Group.VIEW, section=0, order=0),
                toga.Command(lambda command, **kwargs: self._toggle_pane("drawer"),
                             text=_("Show or hide the drawer"), group=toga.Group.VIEW, section=0, order=1),
                toga.Command(self.show_columns, text=_("Columns…"), group=toga.Group.VIEW, section=1))
        if not self.phone_ui:
            settings = toga.Command.standard(self, toga.Command.PREFERENCES, text=_("Settings…"))
            self.commands.add(settings or toga.Command(lambda command, **kwargs: self.preferences(),
                                                       text=_("Settings…")))

    def _show_panel(self, title, content, size, on_close=None, resizable=False):
        """A small window over the main one; on phones, which have one window, a page shown in
        place of the main window's content (iOS: pushed over it, with a back button). Returns what
        closes it. on_close runs when it's closed from its title bar."""
        if self.phone_ui:  # with the phone's looks
            return phone.push_panel(self, title, content, on_close, fit=True)
        if self.caps["mobile"]:
            page = toga.Box(style=Pack(direction=COLUMN, margin=12, gap=10), children=[
                toga.Label(title, style=Pack(font_weight="bold", font_size=18)), content])
            return self._push_page(page, title, on_back=on_close)
        closed = []

        def closing(widget, **kwargs):
            if closed:
                return True
            closed.append(True)
            if on_close:
                on_close()
            return True

        def close():
            if not closed:
                closed.append(True)
                window.close()

        window = toga.Window(title=title, on_close=closing, **self._window_frame(size, resizable))
        window.content = content
        self._show_over_main(window)
        self._fit_window(window)
        close.window = window  # (to bring it to the front)
        return close

    def _already_open(self, close) -> bool:
        """Whether a panel _show_panel opened is open still (close: what _show_panel returned for
        it, or None): its window is then brought back to the front, and there's nothing to open.
        One that isn't an open window (a phone's page; a window that was closed) is closed, to be
        made again."""
        if not close:
            return False
        window = getattr(close, "window", None)
        if window is not None and not window.closed:
            window.show()
            return True
        close()
        return False

    def _push_page(self, page, title, subtitle="", on_back=None):
        """Android: show a page in place of the main window's content, over what was there (a
        page shown already comes to the top). Returns what takes it away; Back and Up do that,
        then on_back, as a window's close button would."""
        self._pop_page(page, show_next=False)

        def back():
            self._pop_page(page)
            if on_back:
                on_back()

        self._panels.append((page, back, title, subtitle))
        self.main_window.content = page
        self._top_changed()
        return lambda: self._pop_page(page)

    def _pop_page(self, page, show_next=True):
        shown = [entry for entry in self._panels if entry[0] is page]
        if not shown:
            return
        on_top = self._panels[-1] is shown[0]
        self._panels.remove(shown[0])
        if on_top and show_next:
            self.main_window.content = self._panels[-1][0] if self._panels else self.main_content
            self._top_changed()

    def _top_changed(self):
        """Android: Back closes a page while one is open, and otherwise leaves the app; the title
        bar shows what's on top."""
        if self.back_callback is not None:
            self.back_callback.setEnabled(bool(self._panels))
        if self.phone_ui and self.caps["platform"] == "android":
            phone.native(self).show_bar(self)

    def _fit_window(self, window):
        """macOS: Toga grows a window to fit its content by comparing the content with the whole
        window, title bar included, which can leave the bottom of the content under the edge.
        Make the area inside at least as big as the content needs."""
        if self.caps["platform"] != "macos":
            return
        try:
            from rubicon.objc import NSSize
            layout, native = window.content.layout, window._impl.native
            inside = native.contentView.frame.size
            width, height = max(inside.width, layout.min_width), max(inside.height, layout.min_height)
            if (width, height) != (inside.width, inside.height):
                native.setContentSize(NSSize(width, height))
        except Exception:
            pass  # cosmetic

    def _wrap(self, text: str) -> str:
        """Labels don't wrap by themselves: a long line would run past the window's edge."""
        width = 40 if self.caps["mobile"] else 68
        return "\n".join(i18n.fill(part, width) for part in text.split("\n"))

    def preferences(self, *args, **kwargs):
        """Settings. Desktops: a window in sections (_settings_window). Phones: one page with the
        language, the switches and the subnets every scan also sweeps, each kept as it's changed
        (the list by its Save, or by Done). Toga's standard Settings… command calls this."""
        if self._already_open(self.close_settings):  # (closing it lost what was typed and not saved yet)
            return
        if not self.caps["mobile"]:  # desktops: in sections
            self._settings_window()
            return
        mono = Pack(flex=1, font_family="monospace", font_size=12)
        sweep = toga.MultilineTextInput(value="\n".join(map(str, self.settings.get(records.SWEEP_KEY) or [])),
                                        placeholder=_("10.20.0.0/24   # a subnet or an address a line"), style=mono)
        sweep_said = toga.Label("", style=Pack(flex=1))
        saved = {"sweep": sweep.value}
        swept = records.sweep_targets(self.settings.get(records.SWEEP_KEY))
        if swept:
            sweep_said.text = self._wrap(tr("Every scan also sweeps {targets}.",
                                            targets=records.describe_targets(swept)))

        def save_sweep(*args, **kwargs) -> bool:
            targets, problems = records.parse_sweep_list(sweep.value)
            if problems:
                sweep_said.text = self._wrap(problems[0])
                return False
            self.settings[records.SWEEP_KEY] = [line.rstrip() for line in sweep.value.strip().splitlines()]
            self._save_settings()
            saved["sweep"] = sweep.value
            sweep_said.text = self._wrap(tr("Saved: every scan also sweeps {targets}.",
                                            targets=records.describe_targets(targets))
                                         if targets else _("Saved: no extra subnets."))
            return True

        def save_changed() -> bool:
            return sweep.value == saved["sweep"] or save_sweep()

        def done(*args, **kwargs):
            if not save_changed():  # stays open, saying what's wrong
                return
            close, self.close_settings = self.close_settings, None
            if close:
                close()

        def closed():  # Back: what can be saved is
            self.close_settings = None
            if not save_changed():
                self.status.text = _("Settings: a list with a mistake wasn't saved.")

        def changed(widget, key, **kwargs):
            self.settings[key] = widget.value
            self._save_settings()

        # The language, from the next start: the windows and menus are made in it at startup
        names = {i18n.SYSTEM: _("System"), **i18n.LANGUAGES}
        later = N_("A new language takes effect the next time OpenDisco opens.")
        language_said = toga.Label(self._wrap(_(later)), style=Pack(font_size=10))

        def language_changed(widget, **kwargs):
            code = next(code for code, name in names.items() if name == widget.value)
            self.settings[i18n.SETTING] = code
            self._save_settings()
            coming = i18n.choose(code)
            said = [_(later)] + ([i18n.catalog(coming).get(later, later)] if coming != i18n.language else [])
            language_said.text = self._wrap("\n".join(dict.fromkeys(said)))

        language = toga.Selection(items=list(names.values()),
                                  value=names[i18n.setting_value(self.settings.get(i18n.SETTING))],
                                  style=Pack(flex=1))
        language.on_change = language_changed
        languages = [toga.Box(style=Pack(direction=ROW, align_items="center", gap=8), children=[
                         toga.Label(_("Language")), language]), language_said]

        switches = [toga.Switch(_(text), value=self.settings.get(key, True),
                                on_change=lambda widget, key=key, **kwargs: changed(widget, key))
                    for key, text in SETTINGS.items() if self._offers_setting(key)]
        if self.phone_ui:  # the scan buttons there have no options beside them
            def deep(widget, **kwargs):
                self.deep.value = widget.value
                changed(widget, "deep_checks")

            def default_login(widget, **kwargs):
                self.check_default_login.value = widget.value
                changed(widget, "check_default_login")

            switches.insert(0, toga.Switch(self.check_default_login.text, value=self.check_default_login.value,
                                           on_change=default_login))
            switches.insert(0, toga.Switch(self.deep.text, value=self.deep.value, on_change=deep))
        heading = Pack(font_weight="bold", margin_top=6)
        save_sweep_btn = toga.Button(_("Save"), on_press=save_sweep)
        save_sweep_btn._phone_role = "primary"
        lists = [toga.Label(_("Also sweep these subnets"), style=heading),
                 toga.Label(self._wrap(tr("Routed or VPN subnets that every scan also probes with UBNT discovery, so "
                                          "gear there turns up from here: a subnet or an address a line, # starts a "
                                          "comment. Up to {limit:,} addresses in all, about {seconds:.0f}{unit} more "
                                          "per scan.", limit=records.SWEEP_LIMIT,
                                          seconds=records.sweep_seconds(records.SWEEP_LIMIT), unit=records.SECONDS))),
                 sweep,
                 toga.Box(style=Pack(direction=ROW, align_items="center", gap=8), children=[
                     sweep_said, save_sweep_btn])]
        if self.caps["updates"]:
            switches.append(toga.Label(self._update_summary(), style=Pack(font_size=10)))
        options = [*languages, *switches, toga.Label(i18n.fill(_(vulns.NVD_NOTICE), 60), style=Pack(font_size=10)),
                   *lists]
        finish = toga.Box(style=Pack(direction=ROW), children=[toga.Box(style=Pack(flex=1)),
                                                              toga.Button(_("Done"), on_press=done)])
        options.append(toga.Button(_("Try the demo network"),  # (desktops: beside About)
                                   on_press=lambda widget, **kwargs: (done(), self.try_demo())))
        reading = [toga.Button(_("Terms of Use"), on_press=self.show_terms),
                   toga.Button(_("Open-source licenses"), on_press=self.show_licenses)]
        if getattr(self, "wide", False):  # an Android tablet: beside Done, or in landscape Done is off the page
            finish.style.gap = 8
            for button in reversed(reading):
                finish.insert(0, button)
        elif i18n.width(_("Terms of Use") + _("Open-source licenses")) > 34:  # too long side by side (es, pt-BR)
            options += [toga.Box(style=Pack(direction=ROW), children=[button]) for button in reading]
        else:
            options.append(toga.Box(style=Pack(direction=ROW, gap=8), children=reading))
        size = (560, 530)
        content = self._fit_content(size, [*options, finish])  # (phones have no work area: a plain column)
        self.close_settings = self._show_panel(_("Settings"), content, size, on_close=closed, resizable=True)

    def _settings_window(self):
        """Desktops' Settings: the sections listed on the left (settingsview.py says what is in
        which), the chosen one beside the list, Cancel and Save under both. Nothing changes until
        Save, which checks the two lists first and then applies what was changed in every section
        at once; Cancel leaves everything as it was. Saved logins is the exception, as it always
        was: its list is kept as it's edited, each change through its own window. Closed from the
        title bar, it's as Cancel: nothing is saved."""
        from opendisco import devicegui
        changes = {}  # settings.json's key -> what Save puts there (only what was changed here)
        parts = {}  # settingsview's name for a thing offered -> its widgets, top to bottom
        row = Pack(direction=ROW, align_items="center", gap=8)
        heading, small = Pack(font_weight="bold", margin_top=6), Pack(font_size=10)

        # General: the language (from the next start: the windows and menus are made in it at
        # startup), light or dark, and the checks made when opening
        names = {i18n.SYSTEM: _("System"), **i18n.LANGUAGES}
        later = N_("A new language takes effect the next time OpenDisco opens.")
        language_said = toga.Label(self._wrap(_(later)), style=small)

        def language_changed(widget, **kwargs):
            code = next(code for code, name in names.items() if name == widget.value)
            changes[i18n.SETTING] = code
            coming = i18n.choose(code)
            said = [_(later)] + ([i18n.catalog(coming).get(later, later)] if coming != i18n.language else [])
            language_said.text = self._wrap("\n".join(dict.fromkeys(said)))

        language = toga.Selection(items=list(names.values()), style=Pack(width=220),
                                  value=names[i18n.setting_value(self.settings.get(i18n.SETTING))])
        language.on_change = language_changed
        parts["language"] = [toga.Box(style=row, children=[toga.Label(_("Language")), language]), language_said]
        looks = {code: _(name) for code, name in mainview.APPEARANCES.items()}

        def appearance_changed(widget, **kwargs):
            changes[mainview.APPEARANCE_KEY] = next(code for code, name in looks.items() if name == widget.value)

        look = toga.Selection(items=list(looks.values()), style=Pack(width=160),
                              value=looks[mainview.appearance(self.settings.get(mainview.APPEARANCE_KEY))])
        look.on_change = appearance_changed
        self.look_picker = look  # (the bar's button changes it too: _apply_appearance)
        parts["appearance"] = [toga.Box(style=row, children=[toga.Label(_("Appearance")), look])]
        for key, text in SETTINGS.items():  # the switches: when opening (General), during scans (Scanning)
            if self._offers_setting(key):
                parts[key] = [toga.Switch(_(text), value=self.settings.get(key, True),
                                          on_change=lambda widget, key=key, **kwargs:
                                          changes.__setitem__(key, widget.value))]
        parts["nvd_notice"] = [toga.Label(i18n.fill(_(vulns.NVD_NOTICE), 60), style=small)]

        # Scanning: the subnets every scan also sweeps, and how many subnets a VLAN is probed for
        sweep = toga.MultilineTextInput(value="\n".join(map(str, self.settings.get(records.SWEEP_KEY) or [])),
                                        placeholder=_("10.20.0.0/24   # a subnet or an address a line"),
                                        style=Pack(flex=1, font_family="monospace", font_size=11))
        sweep_said, networks_said = toga.Label("", style=Pack(flex=1)), toga.Label("", style=Pack(flex=1))
        save_said = toga.Label("", style=Pack(flex=1))  # beside Cancel and Save: settings.json couldn't be written
        opened = {"sweep": sweep.value, "networks": None}  # the lists as they were, to tell a change
        swept = records.sweep_targets(self.settings.get(records.SWEEP_KEY))
        if swept:
            sweep_said.text = self._wrap(tr("Every scan also sweeps {targets}.",
                                            targets=records.describe_targets(swept)))
        parts["sweep_subnets"] = [
            toga.Label(_("Also sweep these subnets"), style=heading),
            toga.Label(self._wrap(tr("Routed or VPN subnets that every scan also probes with UBNT discovery, so "
                                     "gear there turns up from here: a subnet or an address a line, # starts a "
                                     "comment. Up to {limit:,} addresses in all, about {seconds:.0f}{unit} more "
                                     "per scan.", limit=records.SWEEP_LIMIT,
                                     seconds=records.sweep_seconds(records.SWEEP_LIMIT), unit=records.SECONDS))),
            sweep, toga.Box(style=row, children=[sweep_said])]
        if self._offers_setting("subnets_per_vlan"):
            subnets = toga.NumberInput(min=1, max=64, step=1, value=self._subnets_per_vlan(),
                                       style=Pack() if self.caps["platform"] == "linux" else Pack(width=70))

            def subnets_changed(widget, **kwargs):
                if widget.value is not None:
                    changes[SUBNETS_KEY] = int(widget.value)

            subnets.on_change = subnets_changed
            parts["subnets_per_vlan"] = [
                toga.Box(style=Pack(direction=ROW, align_items="center", gap=8, margin_top=6), children=[
                    toga.Label(_("Subnets probed per VLAN"), style=Pack(font_weight="bold")), subnets]),
                toga.Label(self._wrap(_("Trunk VLANs, Direct and Probe discovered networks probe at most this "
                                        "many subnets on each VLAN (untagged counts as one), each through a "
                                        "temporary address. More finds more, but each one adds a few seconds.")))]

        # Networks: the list Probe listed networks goes through (its own file, not settings.json)
        if self._offers_setting("networks"):
            try:
                networks_text = self.networks_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                try:
                    networks_text = Path(core.DEFAULT_NETWORKS_FILE).read_text(encoding="utf-8")
                except OSError:
                    networks_text = ""
            self.networks = toga.MultilineTextInput(value=networks_text,
                                                    style=Pack(flex=1, font_family="monospace", font_size=11))
            opened["networks"] = self.networks.value
            parts["networks"] = [
                toga.Label(_("Networks probed through temporary addresses"), style=heading),
                toga.Label(self._wrap(tr("With Probe listed networks on, a scan gives this computer an address "
                                         "in each for a moment. Kept in {path}", path=self.networks_path))),
                self.networks,
                toga.Box(style=row, children=[
                    networks_said, toga.Button(_("Restore defaults"), on_press=self.on_reset_networks)])]

        parts["saved_logins"] = [devicegui.saved_logins_section(self)]  # (saves itself, as it's edited)
        parts["save_device_credentials"] = [
            toga.Switch(_("Remember working logins"),
                        value=self.settings.get("save_device_credentials", True),
                        on_change=lambda widget, **kwargs:
                        changes.__setitem__("save_device_credentials", widget.value))]
        if self._offers_setting("update_status"):
            parts["update_status"] = [toga.Label(self._update_summary(), style=small)]

        # The sections on the left, the chosen one beside them
        pane = toga.Box(style=Pack(direction=COLUMN, flex=1))
        pages, buttons = {}, {}

        def show(section):
            for name, button in buttons.items():
                button.style.font_weight = "bold" if name == section else "normal"
            pane.clear()
            pane.add(pages[section])
            window = getattr(self.close_settings, "window", None)
            if window is not None:  # macOS: room for the section now shown
                self._fit_window(window)

        for section, title, shown in settingsview.offered(self.caps, SETTINGS):
            pages[section] = toga.Box(style=Pack(direction=COLUMN, flex=1, gap=8),
                                      children=[widget for name in shown for widget in parts[name]])
            buttons[section] = toga.Button(_(title), on_press=lambda widget, section=section, **kwargs: show(section))

        def mistakes() -> list:
            """[(section, where it says so, what's wrong)] for each list that was changed into
            something that can't be used."""
            found = []
            if sweep.value != opened["sweep"]:
                wrong = records.parse_sweep_list(sweep.value)[1]
                if wrong:
                    found.append((settingsview.SCANNING, sweep_said, wrong[0]))
            if self.networks is not None and self.networks.value != opened["networks"]:
                wrong = self._networks_problem()
                if wrong:
                    found.append((settingsview.NETWORKS, networks_said, wrong))
            if not found:  # a public subnet is swept only once the networks file lists it as yours
                try:
                    listed = (self.networks.value if self.networks is not None
                              else self.networks_path.read_text(encoding="utf-8"))
                except OSError:
                    listed = ""
                public = records.undeclared_public(records.parse_sweep_list(sweep.value)[0], listed)
                if public:
                    found.append((settingsview.SCANNING, sweep_said, tr(
                        "{subnets}: a public subnet is swept only once Networks lists it as one of yours. Private "
                        "(10.x, 172.16-31.x, 192.168.x) and shared (100.64-127.x) subnets need no listing.",
                        subnets=", ".join(public[:3]))))
            return found

        def apply() -> str:
            """Every section's changes at once: the changed settings into settings.json, the
            networks file, the look. "" when saved, else what couldn't be written: "networks"
            or "settings" (then the settings are as they were before Save)."""
            networks_saved = False
            if self.networks is not None and self.networks.value != opened["networks"]:
                if not self.on_save_networks():  # first: if it can't be written, nothing else is saved yet
                    return "networks"
                networks_saved = True
            if sweep.value != opened["sweep"]:
                changes[records.SWEEP_KEY] = [line.rstrip() for line in sweep.value.strip().splitlines()]
            turns = mainview.APPEARANCE_KEY in changes
            if changes:
                missing = object()
                before = {key: self.settings.get(key, missing) for key in changes}
                self.settings.update(changes)
                error = self._save_settings()
                if error is not None:  # not on disk, so not in use either: they'd be gone after a restart
                    for key, value in before.items():
                        if value is missing:
                            self.settings.pop(key, None)
                        else:
                            self.settings[key] = value
                    said = [tr("Couldn't save {path}: {error}", path=self.settings_path, error=error.strerror or error)]
                    if networks_saved:  # (written first): it stays saved
                        said.append(tr("Saved {path}", path=self.networks_path))
                        opened["networks"] = self.networks.value
                    save_said.text = self._wrap("\n".join(said))
                    return "settings"
            if turns:
                self._apply_appearance()
            return ""

        def leave():
            close, self.close_settings, self.networks, self.settings_pages = self.close_settings, None, None, []
            if close:
                close()

        def save(widget, **kwargs):
            wrong = mistakes()
            for _section, said, text in wrong:
                said.text = self._wrap(text)
            if wrong:  # stays open on the first list with a mistake, saying what's wrong; nothing is saved yet
                show(wrong[0][0])
                return
            save_said.text = ""
            failed = apply()
            if failed == "networks":  # the networks file couldn't be written: nothing is saved yet
                networks_said.text = self._wrap(self.status.text)
                show(settingsview.NETWORKS)
                return
            if failed:  # settings.json couldn't be written: stays open with what was picked, to Save again
                return
            leave()

        def closed():  # from the title bar: like Cancel, nothing is saved
            self.close_settings = self.networks = None
            self.settings_pages = []

        finish = toga.Box(style=Pack(direction=ROW, gap=8, align_items="center"), children=[
            save_said, toga.Button(_("Cancel"), on_press=lambda widget, **kwargs: leave()),
            toga.Button(_("Save"), on_press=save)])
        # The list is as wide as its longest name needs in bold ("Credenciales guardadas"), the window with it
        listed = max(180, round(8.5 * max(i18n.width(button.text) for button in buttons.values())) + 40)
        size = (620 + listed, 560)
        # A short screen (or one at 150%) can't show it all: the sections scroll, Cancel and Save stay in view.
        content = self._fit_content(size, [
            toga.Box(style=Pack(direction=ROW, flex=1, gap=16), children=[
                toga.Box(style=Pack(direction=COLUMN, width=listed, gap=4), children=list(buttons.values())), pane]),
            finish])
        self.settings_pages = list(pages.values())  # (painted with the rest while they don't show: _paint_roots)
        show(next(iter(pages)))  # (before the window is made, so it's sized for the first section)
        self.close_settings = self._show_panel(_("Settings"), content, size, on_close=closed, resizable=True)

    def _offers_setting(self, key) -> bool:
        """Whether Settings shows this switch: not one for what this platform doesn't do."""
        return settingsview.offers(key, self.caps)

    def _launch_checks(self):
        if self.caps["updates"]:
            failed = self._after_update()
            if self.settings.get("check_app_updates", True) and not failed:  # not the same offer straight away
                self._check_for_update(quiet=True)
        if self.settings.get("check_cve_updates", True) and vulns.refresh_due(self.paths.data):  # about daily
            self._refresh_cves()

    def _refresh_cves(self):
        """Fetch fresh CVE data from the NVD in the background (Settings: "Check for new CVEs when
        opening"), so newly published CVEs are flagged without a new release. Offline, it's a Log
        line; a newer list re-checks the devices on screen."""
        def work():
            updated = vulns.refresh(self.paths.data, lambda m: self._from_worker(self._append_log, m, False))
            if updated:
                self._from_worker(self._rediagnose)

        threading.Thread(target=work, daemon=True).start()

    def _rediagnose(self):
        """Diagnose the devices on screen again and show what changed: newer CVE data, or a device
        tool that found a factory login."""
        res = self.result
        if res is None or self.running or not res.diag_args:
            return
        core.diagnose(res.inv, *res.diag_args)
        res.devices = core.sorted_devices(res.inv)
        self._show_devices(res.devices)
        d = self._selected_device()
        if d is not None:
            self._show_details(d)

    def _persist_cred_checked(self):
        """Keep the set of credential-checked MACs with the settings, so a device isn't rechecked
        on every scan."""
        try:
            self.settings["cred_checked"] = sorted(self._cred_checked)
            self.settings["cred_attempts"] = {m: dict(r) for m, r in sorted(self._cred_attempts.items())}
            self._save_settings()
        except Exception as e:
            self._append_log(f"Couldn't save the credential-check list: {e}", False)

    def on_recheck_creds(self, widget, **kwargs):
        """The toolbar's Recheck credentials: recheck every listed device (forced, bypassing the
        once-per-device memory)."""
        from opendisco import devicegui
        asyncio.create_task(devicegui._guarded(self, None, lambda app, _d: devicegui.recheck_all(app)))

    def _update_key(self):
        """This install's update key (updatekey.py): never logged or shown beyond its hint."""
        return updatekey.load(self.paths.data)

    def _update_summary(self) -> str:
        """Settings' line on updates: the key's last 4 characters at most, and the source."""
        try:
            key = self._update_key()
        except OSError:
            key = None
        try:
            where = update.source(self.settings.get("update_source") or "")
        except update.UpdateError as e:
            where = str(e)
        said = tr("Updates: built-in key ({hint})", hint=key.hint()) if key else _("Updates: no key")
        return self._wrap(f"{said}\n{where}")

    def _check_for_update(self, quiet: bool):
        """Ask the update server and GitHub for the latest release, in the background. quiet (the launch check): only a
        Log line unless there's a newer version; asked from the menu, say what was found."""
        if self.updating:
            if not quiet:
                self.status.text = _("An update is already under way.")
            return
        self.updating = True
        if not quiet:
            self.status.text = _("Checking for OpenDisco updates…")

        def work():
            release, error = None, None
            try:
                release = update.find(self._update_key(), self.settings.get("update_source") or "",
                                      timeout=5 if quiet else 15,
                                      prereleases=bool(self.settings.get("update_prereleases")),
                                      log=lambda text: self._from_worker(self._append_log, text, False))
            except update.UpdateError as e:
                error = str(e)
            except Exception as e:
                error = f"{type(e).__name__}: {e}"
            self._from_worker(self._checked, release, error, quiet)

        threading.Thread(target=work, daemon=True).start()

    def _checked(self, release, error, quiet):
        if error or not release.newer:
            self.updating = False
            text = (f"Update check: {error}." if error
                    else f"Update check: OpenDisco {__version__} is the latest version.")
            self._append_log(text, status=False)  # the launch check stays in the Log
            if not quiet:
                self.status.text = (_("Couldn't check for updates.") if error
                                    else tr("OpenDisco {version} is the latest version.", version=__version__))
                asyncio.create_task(self.main_window.dialog(
                    toga.ErrorDialog(_("Couldn't check for updates"), i18n.stop(f"{error[0].upper()}{error[1:]}")) if error
                    else toga.InfoDialog(_("No update"),
                                         tr("OpenDisco {version} is the latest version.", version=__version__))))
            return
        self._append_log(f"Update check: OpenDisco {release.version} is out (this is {__version__}).", status=False)
        self.status.text = tr("OpenDisco {version} is out.", version=release.version)
        self._offer_update(release)

    def _offer_update(self, release):
        """Say what's new, with buttons to update or not now. A copy that can't replace itself
        (run from source, say) links the release instead."""
        kind, target = update.installed_as()
        asset = update.pick_asset(release, kind)
        if kind == "source":
            why = _("This copy runs from source, so it doesn't update itself: the release page has the new version.")
        elif asset is None:
            why = tr("The release has no {file}, so this copy can't update itself: the release page has the other "
                     "installers.", file=update.asset_names(release.version, kind)[0])
        else:
            why = update.cannot_update(kind, target)
            why = tr("This copy can't update itself: {reason}.", reason=why) if why else ""
        heading = tr("OpenDisco {version} is out; this is {current}.", version=release.version, current=__version__)
        if release.title not in (release.version, f"v{release.version}", f"OpenDisco {release.version}"):
            heading += f"\n{release.title}"
        heading += "\n" + tr("OpenDisco {version} shows its terms of use for acceptance when it first opens.",
                             version=release.version)
        notes = toga.MultilineTextInput(readonly=True, value=update.excerpt(release.notes) or _("No release notes."),
                                        style=Pack(flex=1, font_size=12 if self.caps["mobile"] else 11))
        done = False

        def finish(choice):
            nonlocal done
            if done:
                return
            done = True
            close()
            if choice == "update":
                asyncio.create_task(self._start_update(release, kind, target, asset))
                return
            self.updating = False
            if choice == "page":
                webbrowser.open(release.page)

        not_now = toga.Button(_("Not now"), on_press=lambda w, **kwargs: finish(None))
        if why:
            page_btn = toga.Button(_("Open release page"), on_press=lambda w, **kwargs: finish("page"))
            page_btn._phone_role = "primary"
            buttons = [not_now, page_btn]
        else:
            update_btn = toga.Button(_("Update"), on_press=lambda w, **kwargs: finish("update"))
            update_btn._phone_role = "primary"
            buttons = [toga.Button(_("Release notes"), on_press=lambda w, **kwargs: webbrowser.open(release.page)),
                       not_now, update_btn]
        if not self.caps["mobile"]:  # the answers on the right
            online = terms.ONLINE.format(version=release.version)
            buttons.insert(0, toga.Button(_("Read the terms"), on_press=lambda w, **kwargs: webbrowser.open(online)))
            buttons.insert(len(buttons) - 2, toga.Box(style=Pack(flex=1)))
        content = toga.Box(style=Pack(direction=COLUMN, flex=1, gap=10, margin=0 if self.caps["mobile"] and not self.phone_ui else 14),
                           children=[toga.Label(self._wrap(heading)), notes,
                                     *([toga.Label(self._wrap(why))] if why else []),
                                     toga.Box(style=Pack(direction=ROW, gap=8), children=buttons)])
        close = self._show_panel(_("OpenDisco update"), content, (620, 440), on_close=lambda: finish(None),
                                 resizable=True)

    def _busy(self) -> str:
        """What restarting for an update would end, or "" for nothing."""
        ending = []
        if self.running or self.rescanning or self.finding:
            ending.append(_("the scan in progress stops"))
        if self.term and self.term.sessions:
            ending.append(_("the SSH and ping sessions close"))
        if self.kept:
            ending.append(_("the kept addresses are removed"))
        return ", ".join(ending)

    async def _start_update(self, release, kind, target, asset):
        busy = self._busy()
        if busy and not await self.main_window.dialog(toga.QuestionDialog(
                _("Update now?"), tr("Updating restarts OpenDisco: {ending}. Update now?", ending=busy))):
            self.updating = False
            return
        android = kind == "android"
        try:
            folder = self._android_download_folder(asset.name) if android else update.download_folder()
        except Exception as e:
            self._update_failed(release, tr("no folder to download it to ({error})", error=e))
            return
        cancel = self.update_cancel = threading.Event()
        label = toga.Label(self._wrap(tr("Downloading {file}", file=asset.name)))
        amount = toga.Label("")
        bar = toga.ProgressBar(max=1.0, style=Pack(flex=1))
        stop = toga.Button(_("Cancel"), on_press=lambda w, **kwargs: cancel.set())
        content = toga.Box(style=Pack(direction=COLUMN, gap=10, margin=0 if self.caps["mobile"] and not self.phone_ui else 14), children=[
            label, bar, amount, toga.Box(style=Pack(direction=ROW), children=[toga.Box(style=Pack(flex=1)), stop])])
        close = self._show_panel(_("Updating OpenDisco"), content, (520, 200), on_close=cancel.set)

        def shown(done, total):
            bar.value = min(1.0, done / total) if total else 0.0
            amount.text = (tr("{done:.1f} of {total:.1f} MB", done=done / 1e6, total=total / 1e6) if total
                           else f"{done / 1e6:.1f} MB")

        def installing(text):
            stop.enabled = False  # past the point where stopping leaves nothing changed
            bar.value = 1.0
            label.text, amount.text = text, ""

        def log(msg):  # the details go to the Log; the status line would cut them off
            self._from_worker(self._append_log, msg, False)

        def work():
            path, error = None, None
            try:
                key = self._update_key()
                new_key = update.prepare(release, asset, key)
                log(f"OpenDisco {release.version}'s SHA256SUMS{' (from GitHub)' if release.origin == 'github' else ''} "
                    "is signed with OpenDisco's release key.")
                path = update.download(asset, folder, key, lambda done, total: self._from_worker(shown, done, total),
                                       cancel)
                log(f"Downloaded {asset.name}: its SHA-256 matches the signed SHA256SUMS.")
                if kind in ("macos", "deb", "rpm", "tarball", "appimage"):
                    self._from_worker(installing, tr("Installing OpenDisco {version}…", version=release.version))
                if kind == "macos":
                    update.install_macos(path, target, release.version, log)
                elif kind in ("deb", "rpm"):
                    update.install_package(path, kind, log)
                elif kind == "tarball":
                    update.install_tarball(path, target, release.version, log)
                elif kind == "appimage":
                    update.install_appimage(path, target, release.version, log)
                # Stage the rotated key only after installation (or verified hand-off prep) succeeds (#62)
                if new_key:
                    updatekey.stage(self.paths.data, new_key, release.version)
            except update.UpdateError as e:
                error = str(e)
            except Exception as e:
                error = f"{type(e).__name__}: {e}"
                log(traceback.format_exc())
            if error:
                updatekey.discard(self.paths.data)
                shutil.rmtree(folder, ignore_errors=True)
            self._from_worker(self._update_ready, release, kind, target, path, folder, error, close)

        threading.Thread(target=work, daemon=True).start()

    def _update_failed(self, release, error):
        self.updating = False
        self._append_log(f"Update to OpenDisco {release.version} failed: {error}.", status=False)
        self.status.text = tr("The update to {version} failed: this is still {current}.", version=release.version,
                              current=__version__)
        asyncio.create_task(self.main_window.dialog(toga.ErrorDialog(
            _("Update failed"), i18n.stop(f"{error[0].upper()}{error[1:]}") + "\n\n"
                                + tr("Nothing was changed: this is still OpenDisco {version}.", version=__version__))))

    def _update_ready(self, release, kind, target, path, folder, error, close):
        """Downloaded and checked (and on macOS and Linux, installed): restart into it."""
        close()
        self.update_cancel = None
        if error == "cancelled":
            updatekey.discard(self.paths.data)
            self.updating = False
            self.status.text = _("Update cancelled.")
            return
        if error:
            updatekey.discard(self.paths.data)
            self._update_failed(release, error)
            return
        if kind == "android":
            if self._may_install_apps():
                self._hand_apk_over(release, path, folder)
            else:
                self._install_when_allowed(release, path, folder)
            return
        self.settings["update"] = {"version": release.version, "folder": str(folder)}
        self._save_settings()
        try:
            if kind == "windows":
                update.start_windows_update(path, target, folder / "update.log")
            else:
                update.relaunch_after_exit(update.relaunch_command(kind, target))
        except Exception as e:
            if kind == "windows":  # nothing was installed
                updatekey.discard(self.paths.data)
                self.settings.pop("update", None)
                self._save_settings()
                shutil.rmtree(folder, ignore_errors=True)
                self._update_failed(release, tr("the installer didn't start ({error})", error=e))
            else:
                self.updating = False
                self.status.text = tr("Installed OpenDisco {version}: it runs from the next start.",
                                      version=release.version)
            return
        self._append_log(tr("Restarting into OpenDisco {version}…", version=release.version))
        self.request_exit()

    def _after_update(self) -> bool:
        """The first time the app opens after an update: say whether it took, and delete the
        download (and Windows' copy of the previous version). True when it didn't take."""
        done = self.settings.pop("update", None)
        if not isinstance(done, dict):
            return False
        self._save_settings()
        folder = Path(str(done.get("folder") or ""))
        report = ""
        if folder.name.startswith("opendisco-update"):  # ours: never delete anything else
            try:
                report = (folder / "update.log").read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                pass
            shutil.rmtree(folder, ignore_errors=True)
        wanted = str(done.get("version") or "")
        if update.version_key(__version__) >= update.version_key(wanted):
            try:
                if updatekey.promote(self.paths.data):
                    self._append_log("The update key that came with this version replaces the earlier one.",
                                     status=False)
            except (OSError, ValueError) as e:
                self._append_log(f"The new update key couldn't be kept ({type(e).__name__}).", status=False)
            self._append_log(tr("Updated to OpenDisco {version}.", version=__version__))
            return False
        updatekey.discard(self.paths.data)
        lines = [line.split("  ", 1)[-1] for line in report.strip().splitlines()]  # without the times
        detail = lines[-1] if lines else ""
        self._append_log(f"The update to OpenDisco {wanted} didn't install: this is still {__version__}."
                         + (f"\n{report.strip()}" if report.strip() else ""), status=False)
        self.status.text = tr("OpenDisco {version} didn't install.", version=wanted)
        asyncio.create_task(self.main_window.dialog(toga.ErrorDialog(
            _("Update not installed"), tr("OpenDisco {version} didn't install: this is still {current}.",
                                          version=wanted, current=__version__)
                                       + (f"\n\n{detail}" if detail else ""))))
        return True

    def _android_download_folder(self, keep: str) -> Path:
        """Android: downloads go in the part of the app's cache that Briefcase's FileProvider
        shares (shared/), so Android's installer can read them. The file named keep stays: if
        the installer was left without installing it, another try needn't download it again."""
        context = self._impl.native.getApplicationContext()
        folder = Path(str(context.getCacheDir().getAbsolutePath())) / "shared" / "opendisco-update"
        folder.mkdir(parents=True, exist_ok=True)
        for item in folder.iterdir():
            if item.name != keep:
                shutil.rmtree(item) if item.is_dir() else item.unlink()
        return folder

    def _may_install_apps(self) -> bool:
        """Android 8 and later install apps from OpenDisco only once Settings allows it."""
        from java import jclass
        if jclass("android.os.Build$VERSION").SDK_INT < 26:
            return True
        return bool(self._impl.native.getPackageManager().canRequestPackageInstalls())

    def _install_when_allowed(self, release, path, folder):
        """Android: open the setting that allows installing apps from OpenDisco, and hand the
        .apk over as soon as the app is back in front with it allowed. (Android's installer can
        ask for the setting itself, but then leaves the install behind.)"""
        def hand_over(*args, **kwargs):
            self.main_window.on_gain_focus = None
            close()
            self._hand_apk_over(release, path, folder)

        def not_now(*args, **kwargs):
            self.main_window.on_gain_focus = None
            close()
            updatekey.discard(self.paths.data)
            self.updating = False

        def back(*args, **kwargs):
            if self._may_install_apps():
                hand_over()

        text = tr("OpenDisco {version} is downloaded and checked. Android installs it once installing apps from "
                  "OpenDisco is allowed: turn on Allow from this source in the settings that open, then come back to "
                  "OpenDisco.", version=release.version)
        install_btn = toga.Button(_("Install"), on_press=hand_over)
        install_btn._phone_role = "primary"
        content = toga.Box(style=Pack(direction=COLUMN, gap=10, margin=14 if self.phone_ui else 0), children=[
            toga.Label(self._wrap(text)),
            toga.Box(style=Pack(direction=ROW, gap=8), children=[
                toga.Button(_("Not now"), on_press=not_now),
                toga.Button(_("Settings"), on_press=lambda w, **kwargs: self._open_install_setting()),
                install_btn])])
        close = self._show_panel(tr("Install OpenDisco {version}", version=release.version), content, (480, 200),
                                 on_close=not_now)
        self.main_window.on_gain_focus = back
        self._open_install_setting()

    def _open_install_setting(self):
        from java import jclass
        intent = jclass("android.content.Intent")(jclass("android.provider.Settings").ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                                  jclass("android.net.Uri").parse(f"package:{self.app_id}"))
        self._impl.native.startActivity(intent)

    def _hand_apk_over(self, release, path, folder):
        self.updating = False  # the install is Android's now; backing out of it allows another try
        self.settings["update"] = {"version": release.version, "folder": str(folder)}
        self._save_settings()
        try:
            self._install_apk(path)
        except Exception as e:
            updatekey.discard(self.paths.data)
            self.settings.pop("update", None)
            self._save_settings()
            self._update_failed(release, tr("Android's installer didn't start ({error})", error=e))
            return
        self._append_log(f"Android's installer takes over to install OpenDisco {release.version}.", status=False)
        self.status.text = _("Android's installer takes over.")

    def _install_apk(self, path: Path):
        """Android: hand the .apk to the system's installer, which asks before installing."""
        from java import jclass
        activity = self._impl.native
        uri = jclass("androidx.core.content.FileProvider").getUriForFile(
            activity, f"{self.app_id}.fileprovider", jclass("java.io.File")(str(path)))
        intent_class = jclass("android.content.Intent")
        intent = intent_class(intent_class.ACTION_VIEW)
        intent.setDataAndType(uri, "application/vnd.android.package-archive")
        intent.addFlags(intent_class.FLAG_GRANT_READ_URI_PERMISSION | intent_class.FLAG_ACTIVITY_NEW_TASK)
        activity.startActivity(intent)

    def _ended_by_signal(self, signum):
        """Told to end: no temporary address or VLAN interface is left behind, nor child terminals or the demo's folder."""
        core.STOP.set()
        if self.term:
            try:
                self.term.close_all()
            except Exception:
                pass
        core.release_aliases()
        if self.demo is not None:
            self.demo.end(quitting=True)
        os._exit(128 + signum)

    def handle_exit(self, app, **kwargs):
        core.STOP.set()
        if self.update_cancel:
            self.update_cancel.set()
        if self.cancel_password:
            self.cancel_password()
        for cancel_cb in list(getattr(self, "_cancel_dialogs", ())):
            try:
                cancel_cb()
            except Exception:
                pass
        if self.cancel_ssh_login:
            self.cancel_ssh_login()
        if self.cancel_port_warning:
            self.cancel_port_warning()
        try:  # the Tunnel window's connections, and the temporary addresses on its device
            from opendisco import tunnelgui
            tunnelgui.shutdown(self)
        except Exception:
            pass
        if self.term:
            self.term.close_all()  # ends ssh and ping
        if self.kept is not None:
            self.kept.release()  # (and Windows' DHCP/static coexistence back as it was)
        core.release_aliases()  # never leave a temporary address behind, a running scan's included
        if self.multicast_lock is not None:
            self.multicast_lock.release()
        try:  # last, and never in the way of the clean-up above: where the dividers were left, if they moved
            if self.body is not None:
                before = self.panes
                self._remember_layout()
                if self.panes != before:
                    self._save_settings()
        except Exception:
            pass
        if self.demo is not None:
            self.demo.end(quitting=True)  # its folder
        return True


def main():
    # Author and version are given here because the Windows build has no package metadata: without
    # them its About box showed no version.
    return OpenDiscoApp("OpenDisco", "com.michaelfroehlke.opendisco", icon="resources/icon",
                        author="Michael Froehlke", version=__version__)
