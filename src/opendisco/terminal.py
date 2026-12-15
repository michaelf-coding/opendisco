"""The app's Terminal tab: SSH and ping sessions to devices, shown with xterm.js.

Each session runs its program (ssh, ping) in its own pseudo-terminal, so it behaves exactly as
in a terminal window: ping streams, Ctrl+C stops it, full-screen programs and resizing work.
Sessions keep running while another one is shown. Windows needs pywinpty for that; without
it, SSH and ping open in a console window of their own instead. Where the computer has no ssh
(the Linux AppImage or portable version on a system without it), SSH sessions run on the app's
own SSH client instead (OwnSession, over phonessh), in a pseudo-terminal on the device.

The terminal itself is xterm.js in a web view. The web view has no way to call Python, so the
pane polls it for keystrokes and sends output back in batches.
"""
from __future__ import annotations

import asyncio
import base64
import html
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import threading
from collections import deque
from pathlib import Path

from opendisco import i18n, sshcommon, webpane
from opendisco.i18n import N_, _, tr
from opendisco.sshcommon import ANSI, host_key_alias as host_key_alias

IS_WINDOWS = sys.platform == "win32"
RESOURCES = Path(__file__).with_name("resources")
PASSWORD_PROMPT = re.compile(rb"(?i)pass(word|code)[^\r\n]{0,60}:\s*$")
KEY_CHANGED = b"REMOTE HOST IDENTIFICATION HAS CHANGED"
# Terminal escapes (sshcommon.ANSI), and one cut off at the end. Windows' console (ConPTY) draws ssh's
# "password: " as "password:" and a cursor move, then sets the window title, so a prompt can end in escapes.
ESCAPES = re.compile(ANSI.pattern.encode() + rb"|\x1b\][^\x07\x1b]*$|\x1b\[[0-9;?]*$|\x1b$")
# What the terminal sends that nobody typed: its answers to a program's questions (cursor position,
# device attributes, its name), focus reports, and the arrow and function keys, which are all escapes.
UNTYPED = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[P\]X^_][^\x07\x1b]*(?:\x07|\x1b\\)|\x1bO[ -~]|\x1b")


def plain(data: bytes) -> bytes:
    """What a terminal shows of data, without its escapes: what a prompt is matched against."""
    return ESCAPES.sub(b"", data)


def typed_by_hand(data: bytes) -> bool:
    """Whether what the terminal sent holds anything a person typed (a character, Enter, Ctrl+C)."""
    return bool(UNTYPED.sub(b"", data))

if IS_WINDOWS:
    try:  # a real console (ConPTY) for each session
        from winpty import PtyProcess as WinPty
        from winpty import WinptyError
    except ImportError:
        WinPty = None
        WinptyError = OSError
else:
    WinptyError = OSError
    import fcntl
    import pty
    import termios


def in_app_terminals() -> bool:
    """Whether sessions can run inside the app (otherwise they open in a console window)."""
    return not IS_WINDOWS or WinPty is not None


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

_LEGACY = None
_LEGACY_LOCK = threading.Lock()


def legacy_ssh_options() -> list:
    """Let ssh talk to old firmware (airOS 5/6, old EdgeOS) that only offers SHA-1 key exchange,
    ssh-rsa or ssh-dss host keys, or CBC ciphers. Modern OpenSSH turns these off by default and
    some builds drop them entirely, which makes naming them an error, so only the ones this
    ssh still has are added. They're appended, so ssh still prefers the strong ones."""
    global _LEGACY
    if _LEGACY is not None:
        return list(_LEGACY)
    with _LEGACY_LOCK:
        if _LEGACY is None:
            wanted = {"KexAlgorithms": ("kex", ["diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1",
                                                "diffie-hellman-group1-sha1"]),
                      "HostKeyAlgorithms": ("key", ["ssh-rsa", "ssh-dss"]),
                      "Ciphers": ("cipher", ["aes128-cbc", "aes256-cbc", "3des-cbc"])}
            opts = []
            for option, (query, names) in wanted.items():
                try:
                    known = subprocess.run([ssh_program(), "-Q", query], capture_output=True, text=True, timeout=5,
                                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout.split()
                except (OSError, subprocess.SubprocessError):
                    continue
                have = [n for n in names if n in known]
                if have:
                    opts += ["-o", f"{option}=+{','.join(have)}"]
            _LEGACY = opts
        return list(_LEGACY)


def ssh_program() -> str:
    return shutil.which("ssh") or ("ssh.exe" if IS_WINDOWS else "/usr/bin/ssh")


def ssh_argv(ip: str, port: int, user: str, alias: str, known_hosts: Path) -> list:
    sshcommon.validate_ip(ip)
    sshcommon.validate_port(port)
    if user and not sshcommon.valid_user(user):
        raise ValueError(f"invalid SSH username: {user!r}")
    if not isinstance(alias, str) or not sshcommon._ALIAS_RE.fullmatch(alias):
        raise ValueError(f"invalid SSH host key alias: {alias!r}")
    kh = str(known_hosts)
    if not kh or any(c in kh for c in ("\r", "\n", "\x00", '"')):
        raise ValueError(f"invalid known_hosts path: {kh!r}")
    argv = [ssh_program(), "-p", str(port),  # quoted: ssh splits this option on spaces ("Application Support")
            "-o", f'UserKnownHostsFile="{known_hosts}"', "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"HostKeyAlias={alias}", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", *legacy_ssh_options()]  # (no connection shared)
    if user:
        argv += ["-l", user]
    return argv + ["--", ip]


def ping_argv(ip: str) -> list:
    sshcommon.validate_ip(ip)
    return ["ping", "-t", ip] if IS_WINDOWS else [shutil.which("ping") or "/sbin/ping", "--", ip]


def forget_host_key(alias: str, known_hosts: Path) -> bool:
    """Remove a device's saved SSH host key, so the next connection trusts its new one."""
    keygen = shutil.which("ssh-keygen")
    if not keygen:  # no OpenSSH here: the app's own SSH client reads and writes the same file
        from opendisco import phonessh
        return phonessh.forget_host_key(alias, known_hosts)
    try:
        r = subprocess.run([keygen, "-R", alias, "-f", str(known_hosts)], capture_output=True, text=True,
                           timeout=10, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and "not found" not in (r.stdout + r.stderr)


def open_console_window(argv: list) -> None:
    """Windows without pywinpty: run the session in a console window of its own."""
    subprocess.Popen(argv, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------

ASKER = re.compile(rb"([^\s@']+)@([^\s@']+)'s password")


def prompt_password(passwords, prompt: bytes) -> tuple:
    """(who is asking, the password to type) for an ssh password prompt. passwords is one
    password, or {host key alias or address: password} for a connection through other devices,
    whose prompts each name theirs ("ubnt@ubnt-0418d6a1b2c3's password:")."""
    if not isinstance(passwords, dict):
        return None, passwords
    asker = ASKER.findall(prompt)
    host = asker[-1][1].decode("utf-8", "replace") if asker else None
    return host, passwords.get(host)


def may_type(passwords, who, typed: dict, limit: int) -> bool:
    """Whether to type who's password now: at most limit times for one name, and never for a device
    before one already answered on the route. The devices log in in route order, so a prompt
    naming an earlier one can only be printed by a device further along, fishing for its password
    (unless it's the same password, which that device has already)."""
    if typed.get(who, 0) >= limit:
        return False
    answered = [name for name in typed if name in passwords] if isinstance(passwords, dict) else []
    if not answered:
        return True
    names = list(passwords)  # (Login.passwords: in route order, the nearest first)
    last = max(answered, key=names.index)
    return names.index(who) >= names.index(last) or passwords[who] == passwords[last]


def ignore_console_ctrl_c() -> None:
    """Windows: keep Ctrl+C typed in a session from closing the app. pywinpty gives the app a hidden
    console of its own for the pseudo-consoles, and Ctrl+C in a session can reach the app through
    it as well as the program: by default that ends the app (or raises KeyboardInterrupt in it). The
    app ignores it instead. The C runtime's handler does that, not SetConsoleCtrlHandler(NULL), so
    the programs the sessions run still get their Ctrl+C. Only the main thread can set it, which is
    where sessions start."""
    for name in ("SIGINT", "SIGBREAK"):
        try:
            signal.signal(getattr(signal, name), signal.SIG_IGN)
        except (AttributeError, ValueError, OSError):  # (no SIGBREAK, or not on the main thread)
            pass


def _take_terminal():  # runs in the child between fork and exec, so nothing that imports or allocates
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)  # so ssh can read the password from its terminal


class Session:
    """One program running in a pseudo-terminal. A thread collects its output for the pane
    to collect; once it ends, Enter starts it again with the same settings."""

    def __init__(self, sid: str, device_key: str, kind: str, title: str, argv: list,
                 password: "str | dict | None" = None, limits=None):
        self.sid, self.device_key, self.kind, self.title, self.argv = sid, device_key, kind, title, argv
        # The login (sshcommon.Login) a reconnect counts against: the app's limits on rejected logins
        # hold for Enter's reconnects too, and a password ssh asks for again counts as rejected.
        self.limits = limits
        # In memory only, to log in again after a reconnect. Through other devices (ssh -J), one
        # per device on the way: {the name its host key is filed under: password}.
        self.password = password or None
        self.size = (24, 80)  # rows, cols
        self.out, self.lock = deque(), threading.Lock()
        self.alive = False
        self.key_changed = False
        # ssh asked again for the device's password, which didn't work: the session ends, and the
        # pane's on_login_failed opens the login window again (not a prompt in the terminal)
        self.login_failed = False
        self.proc = self.fd = None
        self.start()

    # -- running ---------------------------------------------------------
    def start(self) -> None:
        self.typed, self.tail = {}, b""
        self.hands_on = False  # someone has typed in this connection: no password is typed for them now
        env = dict(os.environ, TERM="xterm-256color")
        rows, cols = self.size
        if IS_WINDOWS:
            ignore_console_ctrl_c()
            self.proc = WinPty.spawn(self.argv, dimensions=(rows, cols), env=env)
        else:
            master, slave = pty.openpty()
            self._set_size(slave)
            try:
                self.proc = subprocess.Popen(self.argv, stdin=slave, stdout=slave, stderr=slave, env=env,
                                             start_new_session=True, preexec_fn=_take_terminal)
            finally:
                os.close(slave)
            self.fd = master
        self.alive = True
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        while True:
            try:
                if IS_WINDOWS:
                    data = self.proc.read(65536).encode("utf-8", "replace")
                else:
                    data = os.read(self.fd, 65536)
            except (OSError, EOFError):  # Linux reports EIO once the program exits
                break
            if not data:
                break
            self._watch(data)
            self._emit(data)
        code = self.proc.wait()
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        self.alive = False
        self._emit(self._ended(code))

    def _watch(self, data: bytes) -> None:
        """Type the password when ssh asks for it, once per connection: if it asks again (or asks
        for one there is none of), the login didn't work, and the session ends with login_failed
        rather than leave the prompt to answer by hand: the login window asks, where another
        username can be typed too. (Through other devices, where each asks for its own, the prompt
        is left to answer by hand.) Only until someone types:
        ssh asks before anything can be typed, so a prompt after that is another program's (sudo,
        su, an ssh from the device to somewhere else) once ssh got in with a key instead, and the
        device's password isn't that one's to have."""
        seen = self.tail + data  # all of it: ssh's warning can arrive in one long read
        if KEY_CHANGED in seen:
            self.key_changed = True
        self.tail = seen[-300:]
        shown = plain(self.tail)
        if self.hands_on or not PASSWORD_PROMPT.search(shown):
            return
        if self.password:
            who, password = prompt_password(self.password, shown)
            if password and may_type(self.password, who, self.typed, 1):
                self.typed[who] = 1
                self.tail = b""
                self.write((password + "\r").encode())
                return
        if not isinstance(self.password, dict) and self.kind == "ssh" and not self.login_failed:
            self.login_failed = True
            self._note_rejected()
            self.tail = b""
            self.close()

    def _ended(self, code) -> bytes:
        if self.kind == "ping":
            msg = _("Ping stopped. Press Enter to ping again.")
        else:
            msg = (tr("Connection closed (ssh exit code {code}). Press Enter to connect again.", code=code) if code
                   else _("Connection closed. Press Enter to connect again."))
            if self.key_changed:
                msg = _("This device's SSH key changed since the last connection: it was reset or replaced, or "
                        "something is in between. If that's expected, right-click it and choose Forget SSH key, "
                        "then press Enter here.")
        return f"\r\n\x1b[33m[{msg}]\x1b[0m\r\n".encode()

    def _emit(self, data: bytes) -> None:
        with self.lock:
            self.out.append(data)

    def drain(self) -> bytes:
        with self.lock:
            data = b"".join(self.out)
            self.out.clear()
        return data

    # -- input -----------------------------------------------------------
    def write(self, data: bytes) -> None:
        try:
            if IS_WINDOWS:
                self.proc.write(data.decode("utf-8", "replace"))
            elif self.fd is not None:
                os.write(self.fd, data)
        except (OSError, EOFError, WinptyError):  # (pywinpty: it ended between the check and the write)
            pass

    def type(self, data: bytes) -> None:
        """Keystrokes from the terminal: to the program, or Enter to start it again."""
        if self.alive:
            if typed_by_hand(data):
                self.hands_on = True
            self.write(data)
        elif b"\r" in data:
            self._emit(b"\r\n")
            if not self._limit_refused():
                self.start()

    def _limit_refused(self) -> bool:
        """Whether the app's limit on rejected logins refuses a reconnect now (it says so)."""
        if getattr(self, "limits", None) is None:
            return False
        try:
            sshcommon.check_login_allowed(self.limits)
        except sshcommon.SSHError as e:
            from opendisco import auditlog
            auditlog.record(self.limits, "login refused by limit", via="terminal")
            self._emit(f"\x1b[33m[{e}]\x1b[0m\r\n".encode())
            return True
        return False

    def _note_rejected(self) -> None:
        """The device asked for the password again: a rejected login, counted as the tools count it."""
        if getattr(self, "limits", None) is None:
            return
        from opendisco import auditlog
        sshcommon.note_login_failed(self.limits)
        auditlog.record(self.limits, "login rejected", via="terminal")

    def resize(self, cols: int, rows: int) -> None:
        if cols < 2 or rows < 2 or (rows, cols) == self.size:
            return
        self.size = (rows, cols)
        if not self.alive:
            return
        if IS_WINDOWS:
            try:
                self.proc.setwinsize(rows, cols)
            except WinptyError:  # it just ended
                pass
        elif self.fd is not None:
            self._set_size(self.fd)  # the program gets SIGWINCH

    def _set_size(self, fd) -> None:
        rows, cols = self.size
        try:
            fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        except OSError:
            pass

    def close(self) -> None:
        self.password = None
        if not self.alive:
            return
        if IS_WINDOWS:
            try:
                self.proc.terminate(force=True)
            except (OSError, WinptyError):  # it just ended
                pass
            return
        try:
            os.killpg(self.proc.pid, signal.SIGHUP)  # its own session, so the whole group
        except OSError:
            pass


class OwnSession(Session):
    """A session over the app's own SSH client (phonessh.Shell, or phonessh.Forward for a
    forward), for a computer without ssh: the pane sees it as a Session. Host keys are checked
    as phonessh does it, in the same known_hosts. A password the login has none for, or one the
    device didn't take, is asked for in the terminal, as ssh asks; the User's SSH keys and agent
    are tried too. command: run that instead of a shell (ping); forward: (local port, host, port)."""

    def __init__(self, sid: str, device_key: str, kind: str, title: str, login, command: str | None = None,
                 forward: tuple | None = None):
        self.login, self.command, self.forward = login, command, forward
        self.shell, self.asking = None, None  # asking: (typed so far, future, loop) while a password is asked
        super().__init__(sid, device_key, kind, title, [], login.password, limits=login if kind == "ssh" else None)

    def start(self) -> None:
        from opendisco import phonessh
        self.alive, self.key_changed = True, False
        self.started = threading.Event()  # set once self.shell is this one, which can end at once
        rows, cols = self.size
        if self.forward:
            self.shell = phonessh.Forward(self.login, *self.forward, self._output, self._closed, keys=True)
        else:
            self.shell = phonessh.Shell(self.login, self._output, self._closed, cols, rows, command=self.command,
                                        ask=self._ask, keys=True)
        self.started.set()

    def _output(self, text: str) -> None:  # on phonessh's thread, as _closed and _ask are
        self._emit(text.encode("utf-8"))

    def _closed(self, reason: str) -> None:
        self.started.wait(5)
        self._answer(None)
        self.alive = False
        error = self.shell.error if self.shell else None
        self.key_changed = bool(error and error.kind == "key")
        if reason and not self.key_changed:
            again = _("Press Enter to ping again.") if self.kind == "ping" else _("Press Enter to connect again.")
            self._emit(f"\r\n\x1b[33m[{i18n.sentences(reason, again)}]\x1b[0m\r\n".encode())
        else:
            self._emit(self._ended(0))

    async def _ask(self, prompt: str):
        """A password typed in the terminal, not shown, as ssh asks for one; None if it's closed.
        For a device's own SSH session, none: the login didn't work, so the session ends with
        login_failed and the login window asks again (as Session does)."""
        if self.kind == "ssh" and not isinstance(self.password, dict):
            if not self.login_failed:
                self._note_rejected()
            self.login_failed = True
            return None
        future = asyncio.get_running_loop().create_future()
        self.asking = (bytearray(), future, asyncio.get_running_loop())
        self._emit(prompt.encode("utf-8"))
        return await future

    def _answer(self, password) -> None:
        if self.asking:
            _typed, future, loop = self.asking
            self.asking = None
            loop.call_soon_threadsafe(lambda: future.done() or future.set_result(password))

    def write(self, data: bytes) -> None:
        if self.asking:
            typed = self.asking[0]
            for byte in data:
                if byte in (13, 10):  # Enter
                    self._emit(b"\r\n")
                    self._answer(typed.decode("utf-8", "replace"))
                    return
                if byte == 3:  # Ctrl+C: no password, so the login fails and the session ends
                    self._emit(b"^C\r\n")
                    self._answer(None)
                    return
                if byte in (8, 127):
                    del typed[-1:]
                else:
                    typed.append(byte)
        elif self.shell is not None:
            self.shell.send(data.decode("utf-8", "replace"))

    def resize(self, cols: int, rows: int) -> None:
        if cols < 2 or rows < 2 or (rows, cols) == self.size:
            return
        self.size = (rows, cols)
        if self.alive and self.shell is not None:
            self.shell.resize(cols, rows)

    def close(self) -> None:
        self.password = None
        self._answer(None)
        if self.shell is not None:
            self.shell.close()


# ---------------------------------------------------------------------------
# The pane
# ---------------------------------------------------------------------------

EMPTY = N_("Right-click a device to get started: Open SSH or Ping.")  # the pane with no session shown


# The page's light look (the dark one is xterm.js's own colours on #1e1e1e): text and the sixteen
# ANSI colours dark enough to read on white.
LIGHT_THEME = {"background": "#ffffff", "foreground": "#1e1e1e", "cursor": "#1e1e1e", "cursorAccent": "#ffffff",
               "selectionBackground": "#add6ff", "black": "#000000", "red": "#c72e2e", "green": "#007a00",
               "yellow": "#7a6400", "blue": "#0451a5", "magenta": "#a304a3", "cyan": "#047c94", "white": "#555555",
               "brightBlack": "#666666", "brightRed": "#c72e2e", "brightGreen": "#0b8a0b", "brightYellow": "#8a6d00",
               "brightBlue": "#0451a5", "brightMagenta": "#a304a3", "brightCyan": "#047c94", "brightWhite": "#3b3b3b"}


def page_html(dark: bool = True) -> str:
    xterm = RESOURCES / "xterm"
    return """<!doctype html><html%s><head><meta charset="utf-8"><style>%s
:root { --bg: #1e1e1e; --thumb: #4a4a4a; --dim: #a0a0a0; }
:root.light { --bg: #ffffff; --thumb: #c1c1c1; --dim: #5f5f5f; }
html, body { margin: 0; height: 100%%; background: var(--bg); overflow: hidden; }
.xterm .xterm-viewport { background-color: var(--bg) !important; }
::-webkit-scrollbar { width: 10px; }
::-webkit-scrollbar-track { background: var(--bg); }
::-webkit-scrollbar-thumb { background: var(--thumb); border-radius: 5px; }
.term { position: absolute; inset: 4px 2px 2px 6px; display: none; }
.term.on { display: block; }
#empty { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center;
         padding: 0 24px; text-align: center; color: var(--dim);
         font: 13px -apple-system, "Segoe UI", system-ui, sans-serif; }
</style><script>%s</script><script>%s</script></head><body>
<div id="empty">%s</div>
<script>
const S = {}, outbox = [];
const THEMES = {dark: {background: '#1e1e1e'}, light: %s};
let current = null, look = document.documentElement.classList.contains('light') ? 'light' : 'dark';
function theme(dark) {
  look = dark ? 'dark' : 'light';
  document.documentElement.classList.toggle('light', !dark);
  for (const k in S) S[k].t.options.theme = THEMES[look];
}
function make(id) {
  const el = document.createElement('div');
  el.className = 'term';
  document.body.appendChild(el);
  // linkHandler: a link the device prints (OSC 8) isn't one to follow from here, so a click does nothing
  const t = new Terminal({fontFamily: 'Menlo, Consolas, "DejaVu Sans Mono", monospace', fontSize: 12,
                          cursorBlink: true, scrollback: 10000, theme: THEMES[look],
                          linkHandler: {activate() {}}});
  const fit = new FitAddon.FitAddon();
  t.loadAddon(fit);
  t.open(el);
  t.onData(d => outbox.push([id, 'd', d]));
  t.onBinary(d => outbox.push([id, 'd', d]));
  t.onResize(s => outbox.push([id, 'r', s.cols, s.rows]));
  S[id] = {el, t, fit};
}
function show(id, message) {
  if (id && !S[id]) make(id);
  for (const k in S) S[k].el.classList.toggle('on', k === id);
  const empty = document.getElementById('empty');
  if (message) empty.textContent = message;
  empty.style.display = id ? 'none' : 'flex';
  current = id;
  if (id) {
    S[id].fit.fit();
    S[id].t.focus();
    outbox.push([id, 'r', S[id].t.cols, S[id].t.rows]);
  }
}
function write(batch) {
  for (const id in batch) {
    if (!S[id]) make(id);
    const b = atob(batch[id]), u = new Uint8Array(b.length);
    for (let i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
    S[id].t.write(u);
  }
}
function drop(id) {
  if (S[id]) { S[id].t.dispose(); S[id].el.remove(); delete S[id]; }
}
function take() { const s = JSON.stringify(outbox); outbox.length = 0; return s; }
new ResizeObserver(() => { if (current && S[current]) S[current].fit.fit(); }).observe(document.body);
</script></body></html>""" % ("" if dark else ' class="light"', (xterm / "xterm.css").read_text(encoding="utf-8"),
                               (xterm / "xterm.js").read_text(encoding="utf-8"),
                               (xterm / "addon-fit.js").read_text(encoding="utf-8"), html.escape(_(EMPTY)),
                               json.dumps(LIGHT_THEME))


class TerminalPane(webpane.Bridge):
    """The Terminal tab: a session picker over an xterm.js web view with one terminal per
    session. Showing a device shows its latest session; the others keep running. (Running
    JavaScript in the page, at once or when it's up: webpane.Bridge.)"""

    def __init__(self, toga, Pack, on_close=None, dark: bool = True):
        from toga.style.pack import COLUMN, ROW
        self.toga = toga
        self.sessions: dict = {}  # sid -> Session
        self.order: list = []  # sids, most recently shown last
        self.count = 0
        self._bridge()  # ready, calls (JavaScript to run once the page is ready), pumping
        self.on_close = on_close
        self.on_login_failed = None  # (session): a session whose login stopped working, which it closes
        self.dark = dark  # the page's look: dark as a terminal usually is, or light with the app (set_theme)
        self.device = None  # the device show_device last showed for
        self._pump_wake = False
        self.view = toga.WebView(style=Pack(flex=1))
        self.view.set_content("https://terminal.invalid/", page_html(dark))
        self.choice = toga.Selection(items=[], on_change=self._chosen, style=Pack(width=360))
        self.close_button = toga.Button(_("Close session"), on_press=self._close_current, enabled=False)
        self.box = toga.Box(style=Pack(direction=COLUMN, flex=1, gap=6), children=[
            toga.Box(style=Pack(direction=ROW, align_items="center", gap=8), children=[
                toga.Label(_("Session")), self.choice, self.close_button]),
            self.view])

    # -- sessions --------------------------------------------------------
    def find(self, device_key: str, kind: str):
        return next((self.sessions[sid] for sid in reversed(self.order)
                     if self.sessions[sid].device_key == device_key and self.sessions[sid].kind == kind), None)

    def open(self, device_key: str, kind: str, title: str, argv: list, password: str | None = None,
             limits=None) -> Session:
        """limits: the login (sshcommon.Login) its reconnects count against."""
        return self._add(title, lambda sid, title: Session(sid, device_key, kind, title, argv, password, limits))

    def open_own(self, device_key: str, kind: str, title: str, login, command: str | None = None,
                 forward: tuple | None = None) -> Session:
        """A session over the app's own SSH client (OwnSession), where this computer has no ssh."""
        return self._add(title, lambda sid, title: OwnSession(sid, device_key, kind, title, login, command, forward))

    def _add(self, title: str, make) -> Session:
        self.count += 1
        sid = f"s{self.count}"
        titles = {s.title for s in self.sessions.values()}
        while title in titles:
            title += " ·"
        session = make(sid, title)
        self.sessions[sid] = session
        self._pump_wake = True
        self._refresh_choice(session)
        self._start_pump()
        return session

    def show(self, session: Session) -> None:
        self._pump_wake = True
        if self.choice.value != session.title:
            self.choice.value = session.title  # _chosen does the rest
        else:
            self._show(session)

    def show_device(self, device_key: str, label: str) -> None:
        """Show the device's latest session, or say it has none (the others keep running). Asked
        again for the device it last showed for (its row in the list was replaced under the
        selection), it leaves what shows alone: a session picked since stays."""
        if device_key == self.device:
            return
        self.device = device_key
        self._pump_wake = True
        session = next((self.sessions[sid] for sid in reversed(self.order)
                        if self.sessions[sid].device_key == device_key), None)
        if session:
            self.show(session)
        else:
            message = tr("No session with {device} yet. Right-click it for SSH or Ping.", device=label)
            self._js(f"show(null, {json.dumps(message)})")

    def _show(self, session: Session) -> None:
        if session.sid in self.order:
            self.order.remove(session.sid)
        self.order.append(session.sid)
        self.close_button.enabled = True
        self._pump_wake = True
        self._js(f"show({json.dumps(session.sid)})")

    def _chosen(self, widget, **kwargs):
        session = next((s for s in self.sessions.values() if s.title == self.choice.value), None)
        if session:
            self._show(session)

    def _refresh_choice(self, show: Session | None = None) -> None:
        self.choice.items = [s.title for s in self.sessions.values()]
        if show:
            self.show(show)
        elif not self.sessions:
            self.close_button.enabled = False
            self._js(f"show(null, {json.dumps(_(EMPTY))})")

    def _close_current(self, widget=None, **kwargs):
        session = next((s for s in self.sessions.values() if s.title == self.choice.value), None)
        if session:
            self.close(session)

    def close(self, session: Session) -> None:
        session.close()
        self.sessions.pop(session.sid, None)
        if session.sid in self.order:
            self.order.remove(session.sid)
        self._js(f"drop({json.dumps(session.sid)})")
        nxt = self.sessions.get(self.order[-1]) if self.order else None
        self._refresh_choice(nxt)

    def close_all(self) -> None:
        for session in list(self.sessions.values()):
            session.close()
        self.sessions.clear()

    def set_theme(self, dark: bool) -> None:
        """The page and every terminal on it dark or light, as the app turns."""
        if dark != self.dark:
            self.dark = dark
            self._js(f"theme({json.dumps(bool(dark))})")

    # -- talking to the page (_js and _start_pump: webpane.Bridge) ---------
    async def _pump(self) -> None:
        """Every 30 ms while active: keystrokes and terminal sizes from the page, output to it.
        Backs off to 0.15 s and 0.5 s when idle or when no session is running, waking at once
        on activity, opening, or switching sessions."""
        idle_ticks = 0
        try:
            while self.sessions or self.calls:
                if not self.ready:
                    self.ready = str(await self.view.evaluate_javascript("typeof take")) == "function"
                    if self.ready:
                        self._flush()
                    else:
                        await asyncio.sleep(0.1)
                        continue
                raw = await self.view.evaluate_javascript("take()")
                items = json.loads(str(raw) if raw else "[]")
                for item in items:
                    session = self.sessions.get(item[0])
                    if session is None:
                        continue
                    if item[1] == "d":
                        session.type(item[2].encode("utf-8"))
                    elif item[1] == "r":
                        session.resize(int(item[2]), int(item[3]))
                batch = {}
                for sid, session in self.sessions.items():
                    data = session.drain()
                    if data:
                        batch[sid] = base64.b64encode(data).decode()
                if batch:
                    self.view.evaluate_javascript(f"write({json.dumps(batch)})")
                failed = [s for s in self.sessions.values()
                          if getattr(s, "login_failed", False) and not getattr(s, "alive", True)]
                for session in failed:
                    if self.on_login_failed:
                        self.on_login_failed(session)  # (it closes the session)
                    else:
                        self.close(session)
                alive = any(getattr(s, "alive", True) for s in self.sessions.values())
                woke = getattr(self, "_pump_wake", False)
                if woke:
                    self._pump_wake = False
                if items or batch or woke:
                    idle_ticks = 0
                    delay = 0.03
                elif not alive:
                    idle_ticks = 60
                    delay = 0.5
                else:
                    # A live session's keystrokes and output only move on this loop: it stays quick.
                    idle_ticks += 1
                    delay = 0.03
                await asyncio.sleep(delay)
        finally:
            self.pumping = False
