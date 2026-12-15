"""The desktops' Tunnel window (tunnel.py): an ordinary window beside the main one, never modal.

Jump device: the address and port that reach a remote device's SSH (a router's port forward, say)
and its admin login; Test logs in once and says Good! or why not; Scan scans the network behind
it (devicegui._tunnel_scan); Disconnect ends it all.

Connect to device: HTTPS or SSH to any address the jump device reaches. HTTPS is an SSH local
port forward to a free port on this computer, opened in the browser under a host name of its own
(radio-2.localhost) so two web UIs don't share their cookies; SSH is a session through the jump
device in the Terminal tab. A target on a subnet the jump device isn't on gets a temporary
address on it first, removed when the last connection there closes, on Disconnect, when this
window closes and when the app quits. The device list's Open Web UI and Open SSH… on a device
found through the tunnel go the same way, and their connections show in this window's list
without bringing it to the front.
"""
from __future__ import annotations

import asyncio
import ipaddress
import itertools
import webbrowser
from dataclasses import dataclass, field

import toga
from toga.style import Pack
from toga.style.pack import COLUMN, ROW

from opendisco import core, devicegui, sshcommon, tunnel, util
from opendisco.devicetools import sshrun
from opendisco.i18n import N_, _, tr

KINDS = {"HTTPS": 443, "SSH": 22}
STATES = {"connecting": N_("Connecting…"), "open": N_("Open"), "lost": N_("Tunnel lost"), "failed": N_("Failed")}
_labels = (f"o{n}" for n in itertools.count(1))  # the ifconfig alias names of temporary addresses


@dataclass
class Connection:
    kind: str  # "HTTPS" or "SSH"
    ip: str
    port: int
    name: str  # what the list calls it: the device's name, or its address
    key: str  # the device's key (its Terminal sessions are filed under it)
    session: object = None
    url: str = ""
    state: str = "connecting"
    error: str = ""
    alias: object = None  # the tunnel.Alias it needs (shared by the connections on that subnet)
    task: object = field(default=None, repr=False)


def window(app) -> "TunnelWindow | None":
    tw = getattr(app, "tunnel_window", None)
    return tw if tw is not None and not tw.closed else None


async def show(app):
    """Mode Tunnel, Scan: the Tunnel window, made once and brought to the front."""
    tw = window(app)
    if tw is None:
        tw = app.tunnel_window = TunnelWindow(app)
        await tw.fill()
        app._show_over_main(tw.window)
        tw.host_box.focus()
    else:
        tw.window.show()


def lan_ip(d) -> str:
    """A tunnel's device's own address on the network behind it (its first is the public one)."""
    return next((ip for ip in d.ips[1:] if not ip.startswith("127.")), d.ip)


async def open_from_list(app, kind: str, d, port: int, login, ip: str = "") -> None:
    """The device list's Open Web UI / Open SSH… on a device found through the tunnel: the same
    path as Connect, listed in the Tunnel window, which stays where it is."""
    tw = window(app)
    if tw is None:  # (closed: then the tunnel is disconnected, and its login gone)
        app.status.text = _("The tunnel is disconnected: pick Tunnel as the Mode and press Scan to open it again.")
        return
    if tw.login is None:
        tw.login = login
    await tw.open(kind, d, port, ip=ip)


def shutdown(app) -> None:
    """Quitting: every connection closed, every temporary address taken off (blocking, briefly),
    a closed window's not yet removed ones included."""
    tw = getattr(app, "tunnel_window", None)
    if tw is not None:
        tw.end_all(wait=True)
    for login, alias in list(getattr(app, "tunnel_pending", None) or []):
        try:
            tunnel.remove_alias(login, alias)
        except Exception:
            pass


class TunnelWindow:
    def __init__(self, app):
        self.app, self.closed = app, False
        self.login, self.finder_key, self.name = None, None, ""
        self.ifaces = None  # the jump device's addresses, once read
        self.connections: list[Connection] = []
        self.aliases: dict = {}  # subnet -> tunnel.Alias
        self.busy = False
        self.watcher = None
        self.picker = None

    # -- building ----------------------------------------------------------
    async def fill(self):
        app = self.app
        saved = app.settings.get(devicegui.TUNNEL_KEY)
        last = saved if isinstance(saved, dict) else {}
        user, password, chosen = await devicegui.login_to_fill(app)
        self.host_box = toga.TextInput(value=str(last.get("host") or ""),
                                       placeholder=_("e.g. 203.0.113.10 or a host name"), style=Pack(flex=1))
        self.port_box = toga.TextInput(value=str(last.get("port") or 22), style=Pack(width=70))
        self.user_box = toga.TextInput(value=str(last.get("user") or user), placeholder=_("e.g. ubnt or admin"),
                                       style=Pack(flex=1))
        self.password_box = util.no_password_autofill(toga.PasswordInput(value=password, style=Pack(flex=1)))
        self.picker = devicegui.saved_login_picker(app, self.user_box, self.password_box, chosen)
        self.factory_box = toga.Switch(_("Look for factory-reset gear (192.168.1.x)"), value=bool(last.get("factory", True)))
        self.said = devicegui._status("")
        self.test_button = toga.Button(_("Test"), on_press=lambda w: self._start(self.test()))
        self.disconnect_button = toga.Button(_("Disconnect"), on_press=lambda w: self.disconnect(), enabled=False)
        self.scan_button = toga.Button(_("Scan"), on_press=lambda w: self._start(self.scan()))
        self.password_box.on_confirm = lambda w: self._start(self.test())
        self.user_box.on_confirm = lambda w: self.password_box.focus()
        self.host_box.on_confirm = lambda w: self.port_box.focus()

        self.kind = toga.Selection(items=list(KINDS), style=Pack(width=100))
        self.kind.value = "HTTPS"
        self.target_box = toga.TextInput(placeholder=_("e.g. 192.168.1.20"), style=Pack(flex=1))
        self.target_port = toga.TextInput(value="443", style=Pack(width=70))
        self.kind.on_change = self._kind_changed
        self.connect_button = toga.Button(_("Connect"), on_press=lambda w: self._start(self.connect_typed()))
        self.target_box.on_confirm = lambda w: self._start(self.connect_typed())
        self.connect_said = devicegui._status("")
        self.rows = toga.Box(style=Pack(direction=COLUMN, gap=4))

        label = Pack(width=devicegui._label_width(self.picker, _("IP"), _("Admin username"), _("Admin password")))
        row = Pack(direction=ROW, align_items="center", gap=8)
        bold = Pack(font_weight="bold")
        size = (680, 640 if self.picker else 600)
        self.window = toga.Window(title=_("Tunnel"), on_close=self._closing, **app._window_frame(size))
        self.window.content = toga.ScrollContainer(horizontal=False, content=toga.Box(
            style=Pack(direction=COLUMN, margin=14, gap=8), children=[
                toga.Label(_("Jump device"), style=bold),
                toga.Box(style=row, children=[toga.Label(_("IP"), style=label), self.host_box,
                                              toga.Label(_("Port")), self.port_box]),
                *([self.picker.row] if self.picker else []),
                toga.Box(style=row, children=[toga.Label(_("Admin username"), style=label), self.user_box]),
                toga.Box(style=row, children=[toga.Label(_("Admin password"), style=label), self.password_box]),
                self.factory_box,
                devicegui._own(toga.Label(devicegui._fill(_(
                    "A temporary address in 192.168.1.0/24 on the jump device while it scans, removed afterwards; "
                    "skipped when its own traffic uses that subnet."), 90), style=Pack(color=devicegui.MUTED))),
                toga.Box(style=row, children=[self.test_button, self.said, self.disconnect_button, self.scan_button]),
                devicegui._own(toga.Divider()),
                toga.Label(_("Connect to device"), style=bold),
                toga.Box(style=row, children=[self.kind, self.target_box, toga.Label(_("Port")), self.target_port,
                                              self.connect_button]),
                devicegui._own(toga.Label(devicegui._fill(_(
                    "Any address the jump device reaches. On a subnet it isn't on, it gets a temporary address there "
                    "first, removed when the connection closes."), 90), style=Pack(color=devicegui.MUTED))),
                self.connect_said,
                self.rows,
                devicegui._own(toga.Label(devicegui._fill(_(
                    "Connections close when the tunnel disconnects or this window closes. The browser warns about "
                    "the device's self-signed certificate."), 90), style=Pack(color=devicegui.MUTED))),
            ]))
        self._render()

    def _start(self, coroutine):
        return self.app.loop.create_task(coroutine)

    def _kind_changed(self, widget, **kwargs):
        if self.target_port.value.strip() in ("", *map(str, KINDS.values())):
            self.target_port.value = str(KINDS.get(self.kind.value, 443))

    # -- the jump device -----------------------------------------------------
    def _read(self):
        """(host, port, user, password) from the boxes, or None after saying what's wrong."""
        host_text, port_text, user = (self.host_box.value.strip(), self.port_box.value.strip(),
                                      self.user_box.value.strip())
        try:
            host, _p = tunnel.parse_target(host_text)
        except ValueError:
            self.said.text = _("The address is an IPv4 address or a host name.")
            return None
        if not port_text.isdigit() or not 0 < int(port_text) < 65536:
            self.said.text = _("The port is a number from 1 to 65535.")
            return None
        if not user or not sshcommon.valid_user(user):
            self.said.text = _("Logging in needs a username.") if not user else \
                _("A username can't have spaces, quotes or line breaks.")
            return None
        if self.picker and self.picker.busy():
            self.said.text = _("Wait a moment: the saved login is still being filled in.")
            return None
        return host, int(port_text), user, self.password_box.value

    async def _log_in(self):
        """A login that works for what the boxes say, or None after saying why not."""
        typed = self._read()
        if typed is None:
            return None
        host, port, user, password = typed
        self.said.text = tr("Connecting to {host} port {port}…", host=host, port=port)
        try:
            ip = await devicegui._work(tunnel.resolve, host)
        except ValueError as e:
            self.said.text = devicegui._fill(str(e), 50)
            return None
        login = sshrun.Login(ip, port, user, password, tunnel.host_alias(ip, port), self.app.known_hosts)
        ok, said = await devicegui._work(tunnel.test, login)
        if not ok:
            self.said.text = devicegui._fill(said, 50)
            return None
        try:  # only through Ubiquiti gear
            state = await devicegui._work(tunnel.read_state, login)
            tunnel.require_ubiquiti(state, host)
        except (tunnel.TunnelError, sshrun.SSHError) as e:
            self.said.text = devicegui._fill(str(e), 50)
            return None
        app = self.app
        app.settings[devicegui.TUNNEL_KEY] = {"host": host, "port": port, "user": user,
                                              "factory": bool(self.factory_box.value)}
        app.settings["ssh_user"] = user
        app._save_settings()
        if self.login is not None and (self.login.ip, self.login.port, self.login.user) != (ip, port, user):
            await self._end_connections()  # another tunnel: the old one's connections end
        self.login, self.ifaces = login, state
        self.name = self.name if self.finder_key else ip
        self.said.text = said
        self.disconnect_button.enabled = True
        self._watch()
        return login

    async def _guard(self, coroutine):
        if self.busy:
            return
        self.busy = True
        self.test_button.enabled = self.scan_button.enabled = False
        try:
            await coroutine
        finally:
            self.busy = False
            if not self.closed:
                self.test_button.enabled = self.scan_button.enabled = True

    async def test(self):
        await self._guard(self._log_in())

    async def scan(self):
        async def run():
            if self.app.running or self.app.rescanning or self.app.finding:
                self.said.text = _("Works once the scan has finished.")
                return
            login = await self._log_in()
            if login is None:
                return
            look = await devicegui._tunnel_scan(self.app, login, bool(self.factory_box.value))
            if look is not None:
                finder = look.finder
                self.finder_key = finder.key
                self.name = finder.name or finder.ip
                self.said.text = i18n_join(_(tunnel.GOOD), finder.name, finder.model,
                                           tr("{count} device(s) behind it", count=len(look.seen)))
        await self._guard(run())

    def disconnect(self):
        self._start(self._disconnect())

    async def _disconnect(self):
        await self._end_connections()
        tunnels = getattr(self.app, "tunnel_logins", None) or {}
        if self.finder_key:
            tunnels.pop(self.finder_key, None)
        self.login = self.ifaces = None
        self.disconnect_button.enabled = False
        self.said.text = _("Disconnected.")

    # -- connections -------------------------------------------------------
    async def connect_typed(self):
        if self.login is None:
            self.connect_said.text = _("Test or Scan the jump device first.")
            return
        ip, port_text = self.target_box.value.strip(), self.target_port.value.strip()
        try:
            ipaddress.IPv4Address(ip)
            if not core._usable_ip(ip):
                raise ValueError
        except ValueError:
            self.connect_said.text = _("The device's address is an IPv4 address, such as 192.168.1.20.")
            return
        if not port_text.isdigit() or not 0 < int(port_text) < 65536:
            self.connect_said.text = _("The port is a number from 1 to 65535.")
            return
        d = self._device(ip)
        await self.open(self.kind.value, d, int(port_text))

    def _device(self, ip):
        """The scan's device at ip behind the tunnel, or a stand-in for an address typed in."""
        res = self.app.result
        found = res.inv.find(ip=ip) if res is not None else None
        if found is not None and found.key != self.finder_key:
            return found
        return core.Device(key=f"tunnel:{ip}", ips=[ip])

    async def open(self, kind: str, d, port: int, login=None, ip: str = ""):
        """Connect to d's port through the tunnel (HTTPS: a forward and the browser; SSH: a
        Terminal tab). From the device list, login is the tunnel's: this window stays where it is."""
        if login is not None and self.login is None:
            self.login = login
            self.disconnect_button.enabled = True
            self._watch()
        ip = ip or d.ip
        same = next((c for c in self.connections if (c.kind, c.ip, c.port) == (kind, ip, port)
                     and c.state in ("open", "connecting")), None)
        if same is not None:
            self._reopen(same)
            return
        c = Connection(kind, ip, port, d.name or d.model or ip, d.key)
        self.connections.append(c)
        self.connect_said.text = ""
        self._render()
        try:
            await self._connect(c, d)
        except (tunnel.TunnelError, sshrun.SSHError, ValueError) as e:
            self._fail(c, str(e))
        except Exception as e:  # a bug, not the device: say so rather than fail silently
            self._fail(c, f"{type(e).__name__}: {e}")
        self._render()

    def _fail(self, c, message):
        c.state, c.error = "failed", message
        self._release(c)
        self.app.status.text = tr("{name}: {error}", name=c.name, error=message)

    async def _connect(self, c, d):
        login = self.login
        name = self.name or login.ip
        if self.ifaces is None:
            state = await devicegui._work(tunnel.read_state, login)
            tunnel.require_ubiquiti(state, name)
            self.ifaces = state
        said = await devicegui._work(tunnel.probe, login, c.ip, c.port)
        if (said in ("silent", "down") and not tunnel.on_subnet(self.ifaces, c.ip)
                and not tunnel.routed(self.ifaces, c.ip)):
            # Out of the device's reach by its own routes: an address of its own in the target's subnet
            net = ipaddress.IPv4Network(f"{c.ip}/24", strict=False)
            alias = self.aliases.get(net)
            if alias is None:
                alias = await devicegui._work(tunnel.add_alias, login, self.ifaces, c.ip, next(_labels), name)
                self.aliases[net] = alias
                self.app._append_log(tr("{name}: added the temporary address {ip} (assuming a /24) to reach {target}; "
                                        "it's removed when its connections close.", name=name, ip=alias.ip,
                                        target=c.ip))
            c.alias = alias
            said = await devicegui._work(tunnel.probe, login, c.ip, c.port)
        if said == "refused":
            raise tunnel.TunnelError(tr("{ip} refused port {port}.", ip=c.ip, port=c.port))
        if said == "silent":
            raise tunnel.TunnelError(tr("{name} can't reach {ip} (no reply).", name=name, ip=c.ip))
        if said in ("up", "down"):  # its nc can't check ports: try anyway, and say so
            if said == "down":
                text = tr("{name} can't check {ip}'s port {port} (no usable nc), and {ip} doesn't answer ping: "
                          "trying anyway.", name=name, ip=c.ip, port=c.port)
            else:
                text = tr("{name} can't check {ip}'s port {port} (no usable nc): trying anyway.", name=name, ip=c.ip,
                          port=c.port)
            self.connect_said.text = devicegui._fill(text, 90)
        if c.kind == "SSH":
            await self._ssh(c, d)
        else:
            await self._https(c, d)

    async def _https(self, c, d):
        login, app = self.login, self.app
        local = devicegui._free_port()
        host = tunnel.local_name(c.name if c.name != c.ip else c.ip.replace(".", "-"))
        c.url = f"https://{host}:{local}/" if c.port != 80 else f"http://{host}:{local}/"
        argv = sshrun.ssh_command(login, None, "-N", "-o", "ExitOnForwardFailure=yes",
                                  "-L", f"127.0.0.1:{local}:{c.ip}:{c.port}")
        title = tr("{ip}  web UI via {route}  {url}", ip=c.ip, route=login.ip, url=c.url)
        c.session = app.term.open(c.key, "web", title, argv, login.passwords)
        c.session.url = c.url
        if await devicegui._work(devicegui._wait_local, local, 30):
            c.state = "open"
            webbrowser.open(c.url)
            app.status.text = tr("Opened {url}: forwarded to {ip}:{port} through {route}.", url=c.url, ip=c.ip,
                                 port=c.port, route=login.ip)
            return
        said = bytes(getattr(c.session, "tail", b"") or b"").decode("utf-8", "replace")
        app.term.close(c.session)
        c.session = None
        if tunnel.forwarding_refused(said):
            raise tunnel.TunnelError(tr("{name} doesn't allow port forwarding over SSH.", name=self.name or login.ip))
        raise tunnel.TunnelError(tr("The forward to {ip}:{port} didn't start.", ip=c.ip, port=c.port))

    async def _ssh(self, c, d):
        app, login = self.app, self.login
        if d.port("ssh") != c.port:
            d.services[c.port] = "ssh"
        alias = None if d.mac else tunnel.target_alias(login, c.ip)  # (by its MAC when the scan learned it)
        target = await devicegui.ask_login(app, d, tr("Log in to {ip} through {route}.", ip=c.ip, route=login.ip),
                                           (login,), alias=alias)
        if target is None:
            raise tunnel.TunnelError(_("Cancelled."))
        title = tr("{ip}  SSH {user}@ via {route}  {name}", ip=c.ip, user=target.user, route=login.ip,
                   name=c.name if c.name != c.ip else "").rstrip()
        argv = sshrun.ssh_command(target, None)
        c.session = app.term.open(c.key, "ssh", title, argv, target.passwords, target)
        c.state = "open"
        app._show_terminal(c.session)

    def _reopen(self, c):
        if c.kind == "HTTPS" and c.url:
            webbrowser.open(c.url)
        elif c.session is not None:
            self.app._show_terminal(c.session)

    def close(self, c):
        if c.session is not None:
            try:
                self.app.term.close(c.session)
            except Exception:
                pass
            c.session = None
        if c in self.connections:
            self.connections.remove(c)
        self._release(c)
        self._render()

    def _release(self, c):
        """The temporary address c needed, taken off once no open connection needs it."""
        alias, c.alias = c.alias, None
        if alias is None or any(o.alias is alias for o in self.connections):
            return
        self.aliases.pop(alias.net, None)
        login = self.login
        if login is not None:
            self._start(self._remove(login, alias))

    async def _remove(self, login, alias):
        try:
            await devicegui._work(tunnel.remove_alias, login, alias)
            self.app._append_log(tr("Removed the temporary address {ip} from {where}.", ip=alias.ip,
                                    where=login.ip))
        except sshrun.SSHError as e:
            self.app._append_log(tr("Couldn't remove the temporary address {ip} from {where}: {error}", ip=alias.ip,
                                    where=login.ip, error=e))

    async def _end_connections(self):
        login, aliases = self.login, list(self.aliases.values())
        for c in list(self.connections):
            if c.session is not None:
                try:
                    self.app.term.close(c.session)
                except Exception:
                    pass
        self.connections.clear()
        self.aliases.clear()
        if login is not None:
            for alias in aliases:
                await self._remove(login, alias)
        self._render()

    def end_all(self, wait: bool = False):
        """Quitting (wait: here and now, briefly)."""
        login, aliases = self.login, list(self.aliases.values())
        for c in self.connections:
            if c.session is not None:
                try:
                    c.session.close()
                except Exception:
                    pass
        self.connections.clear()
        self.aliases.clear()
        if login is not None and wait:
            for alias in aliases:
                try:
                    tunnel.remove_alias(login, alias)
                except Exception:
                    pass

    def _watch(self):
        """Every 2 s while the window is open: a connection whose session ended shows Tunnel lost."""
        if self.watcher is None or self.watcher.done():
            self.watcher = self._start(self._watching())

    async def _watching(self):
        while not self.closed:
            changed = False
            for c in self.connections:
                if c.state == "open" and c.session is not None and not getattr(c.session, "alive", True):
                    c.state, changed = "lost", True
                    self._release(c)
            if changed:
                self._render()
            await asyncio.sleep(2)

    def reconnect(self, c):
        d = self._device(c.ip)
        self.close(c)
        self._start(self.open(c.kind, d, c.port, ip=c.ip))

    # -- the list ------------------------------------------------------------
    def _render(self):
        if self.closed:
            return
        for child in list(self.rows.children):
            self.rows.remove(child)
        if not self.connections:
            self.rows.add(devicegui._own(toga.Label(_("No connections yet."), style=Pack(color=devicegui.MUTED))))
            return
        for c in self.connections:
            where = c.url or (_("Terminal tab") if c.kind == "SSH" and c.state == "open" else "–")
            state = _(STATES[c.state]) + (f": {c.error}" if c.error and c.state == "failed" else "")
            buttons = []
            if c.state == "open":
                buttons.append(toga.Button(_("Open") if c.kind == "HTTPS" else _("Show"),
                                           on_press=lambda w, c=c: self._reopen(c)))
                if c.kind == "HTTPS":
                    buttons.append(toga.Button(_("Copy"), on_press=lambda w, c=c: self._copy(c)))
            elif c.state in ("lost", "failed"):
                buttons.append(toga.Button(_("Reconnect"), on_press=lambda w, c=c: self.reconnect(c)))
            buttons.append(toga.Button(_("Cancel") if c.state == "connecting" else _("Close"),
                                       on_press=lambda w, c=c: self.close(c)))
            heading = f"{c.name}  {c.ip}:{c.port}" if c.name != c.ip else f"{c.ip}:{c.port}"
            self.rows.add(toga.Box(style=Pack(direction=COLUMN, gap=2), children=[
                toga.Box(style=Pack(direction=ROW, align_items="center", gap=8), children=[
                    toga.Label(f"{c.kind}  {heading}", style=Pack(flex=1, font_weight="bold")), *buttons]),
                devicegui._own(toga.Label(devicegui._fill(f"{where}  ·  {state}", 90),
                                          style=Pack(color=devicegui.MUTED)))]))

    def _copy(self, c):
        self.app._copy(c.url, _("the address"))

    def _closing(self, widget, **kwargs):
        """Closing the window disconnects the tunnel: its connections end, its addresses go."""
        self.closed = True
        if self.picker:
            self.picker.close()
        login, aliases = self.login, list(self.aliases.values())
        for c in self.connections:
            if c.session is not None:
                try:
                    self.app.term.close(c.session)
                except Exception:
                    pass
        self.connections.clear()
        self.aliases.clear()
        tunnels = getattr(self.app, "tunnel_logins", None) or {}
        if self.finder_key:
            tunnels.pop(self.finder_key, None)
        if login is not None and aliases:
            pending = self.app.tunnel_pending = [*(getattr(self.app, "tunnel_pending", None) or []),
                                                 *((login, alias) for alias in aliases)]

            async def remove():
                for alias in aliases:
                    await self._remove(login, alias)
                    if (login, alias) in pending:
                        pending.remove((login, alias))
            self.app.loop.create_task(remove())
        self.app.tunnel_window = None
        return True


def i18n_join(*parts) -> str:
    return " · ".join(p for p in parts if p)
