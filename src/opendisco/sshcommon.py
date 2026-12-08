"""What the app's two SSH clients share: sshrun (the system's ssh and scp) and phonessh (asyncssh,
on phones and on a computer without ssh). devicetools uses either one with the same calls, so the
login, the result, the error and a route's commands are one set of objects for both."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

from opendisco.i18n import tr

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Za-z]|\x1b[=>]")
# What a hop's own SSH client says about the connection, not the command's output: "Host '…' key
# accepted unconditionally." and the fingerprint under it (Dropbear), "Warning: Permanently added…"
CLIENT_NOISE = re.compile(r"dbclient:\s*$|(dbclient: )?Host '|\(\S+ fingerprint |Warning: Permanently added"
                          r"|Connection to ")
# The lines in which a hop's own client (Dropbear's dbclient, or ssh) speaks of reaching the device
CLIENT_SAYS = re.compile(r"(?i)^(?:dbclient|ssh)\b|exited:|permission denied \(|host key|remote host identification")

_MAC_RE = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_USER_RE = re.compile(r"[^\s\"'`=#\\;\x00-\x1f\x7f]+")
_ALIAS_RE = re.compile(r"[A-Za-z0-9._:][A-Za-z0-9._:-]*")


def host_key_alias(mac: str | None, ip: str) -> str:
    """The name a device's host key is filed under: its MAC, so a different radio at the same
    factory address isn't mistaken for the last one, while a changed key on the same device is
    still caught."""
    norm = (mac or "").lower()
    if _MAC_RE.fullmatch(norm):
        return "ubnt-" + norm.replace(":", "")
    if not isinstance(ip, str) or not _ALIAS_RE.fullmatch(ip):
        raise ValueError(f"invalid host key alias fallback IP: {ip!r}")
    return ip


def valid_user(user: str) -> bool:
    """Whether user is a safe SSH username (non-empty, no leading '-', whitespace, quotes, config delimiters, or control chars)."""
    return isinstance(user, str) and bool(user) and not user.startswith("-") and bool(_USER_RE.fullmatch(user))


def validate_ip(ip: str) -> str:
    """Validate ip as an IPv4 or IPv6 address; raises ValueError otherwise."""
    if not isinstance(ip, str):
        raise ValueError(f"invalid IP address: {ip!r}")
    ipaddress.ip_address(ip)
    return ip


def validate_port(port: int) -> int:
    """Validate an SSH TCP port in 1..65535; raises ValueError otherwise."""
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ValueError(f"invalid SSH port: {port!r}")
    return port


class SSHError(Exception):
    """kind: "key" (host key changed), "auth", "refused", "timeout", "unreachable",
    "algorithms", "space", "cancelled", "forwarding" or "other"."""

    def __init__(self, message: str, kind: str = "other"):
        super().__init__(message)
        self.kind = kind


@dataclass
class Login:
    ip: str
    port: int
    user: str
    password: str
    alias: str  # the name its host key is filed under (sshcommon.host_key_alias)
    known_hosts: Path
    via: tuple = ()  # the logins of the devices on the way to it, the nearest to this computer first
    nested: bool = False  # a device on the way refused to forward: run commands on the last hop instead

    @property
    def where(self) -> str:
        if self.via:
            return tr("{ip} port {port} (via {route})", ip=self.ip, port=self.port, route=route_text(self))
        return tr("{ip} port {port}", ip=self.ip, port=self.port)

    @property
    def passwords(self):
        """The password to type, or one per device on the way, by the name its prompt shows: its
        host key alias for ssh, its address for a hop's own client."""
        if not self.via:
            return self.password
        target_name = self.ip if self.nested else self.alias
        return {**{hop.alias: hop.password for hop in self.via}, target_name: self.password}


def validate_login(login: Login, require_user: bool = False) -> None:
    """Validate all SSH connection fields before passing them to ssh/scp or ssh_config."""
    validate_ip(login.ip)
    validate_port(login.port)
    if require_user or login.user:
        if not valid_user(login.user):
            raise ValueError(f"invalid SSH username: {login.user!r}")
    if not isinstance(login.alias, str) or not _ALIAS_RE.fullmatch(login.alias):
        raise ValueError(f"invalid SSH host key alias: {login.alias!r}")
    kh = str(login.known_hosts)
    if not kh or any(c in kh for c in ("\r", "\n", "\x00", '"')):
        raise ValueError(f"invalid known_hosts path: {kh!r}")
    for hop in login.via:
        validate_login(hop, require_user=require_user)


def route_text(login: Login) -> str:
    return " → ".join(hop.ip for hop in login.via)


@dataclass
class Result:
    code: int
    out: str  # what the command printed (on Windows' ssh, mixed with what ssh printed)
    err: str  # what it (and the system's ssh) printed to stderr or the terminal


def last_hop(login: Login) -> Login:
    """The device just before this one on its route, reached through the ones before it."""
    *before, hop = login.via
    return Login(hop.ip, hop.port, hop.user, hop.password, hop.alias, hop.known_hosts, tuple(before))


def _quote(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def nested_command(login: Login, command: str | None) -> str:
    """Run command (None: a shell) on the device through the last hop's own SSH client (Dropbear's
    dbclient, or ssh), for a hop that refuses to forward connections. That hop checks the
    device's host key."""
    validate_login(login, require_user=True)
    target = f"-p {int(login.port)} -l {_quote(login.user)} {_quote(login.ip)}" + (
        f" {_quote(command)}" if command else "")
    return (f"if command -v dbclient >/dev/null 2>&1; then dbclient -y {target}; "
            f"else ssh -o StrictHostKeyChecking=accept-new {target}; fi")


def _as_dict(login: Login) -> dict:
    passwords = login.passwords
    return passwords if isinstance(passwords, dict) else {login.alias: passwords}


def nested_failure(text: str, login: Login) -> SSHError | None:
    """What the last hop's own SSH client printed about reaching the device, as an SSHError; None
    when it got there. Only the client's own lines count, not what the command printed."""
    t = "\n".join(line for line in text.split("\n") if CLIENT_SAYS.search(line)).lower()
    if "host key mismatch" in t or "remote host identification has changed" in t:
        return SSHError(tr("The SSH key of {ip} changed since {route} last connected to it. If that's expected, "
                           "remove it from that device's known hosts, then try again.", ip=login.ip,
                           route=route_text(login)), "key")
    if "permission denied" in t or "authentication failed" in t or "exited: no auth methods" in t:
        return SSHError(tr("{device} didn't accept the username and password.", device=login.where), "auth")
    if "connection refused" in t:
        return SSHError(tr("Nothing accepts SSH connections on {device}.", device=login.where), "refused")
    if "timed out" in t:
        return SSHError(tr("No SSH answer from {device} (timed out).", device=login.where), "timeout")
    if "no route to host" in t or "network is unreachable" in t or "host is unreachable" in t:
        return SSHError(tr("{ip} can't be reached from {hop}.", ip=login.ip, hop=login.via[-1].ip), "unreachable")
    return None
