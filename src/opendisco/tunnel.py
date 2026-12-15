"""Tunnel mode: scan a remote site's network from one device there that this computer reaches
over SSH (often through a router's port forward to that device's port 22).

Discovery doesn't travel through an SSH connection: UBNT discovery broadcasts, ARP and LLDP stay
on the remote network, and a radio's Dropbear has no tunnel device. So the device does the
looking, with commands its BusyBox shell has, and the app lists what it saw under it:

- a ping to each address of its own subnets (a /24 at most around each of its addresses), which
  fills its ARP table with every device that answers there;
- its ARP table, its station list (airMAX), its LLDP neighbours;
- its bridges' MAC tables: every device on the flat network the bridge has heard, whatever
  address it took, even one on a subnet the device isn't on;
- Ubiquiti discovery, where the device has a tool for it (UniFi, EdgeOS);
- optionally, a temporary address in the factory subnet (192.168.1.0/24), to reach gear that was
  reset to its factory address. It is removed when the look ends, and again from here
  afterwards, whether the look ended, failed or was stopped.

The devices found are listed under the device (found_by), so Open Web UI, Open SSH, Ping and the
port searches reach them through it (devicegui's routed actions: SSH local port forwards).
"""
from __future__ import annotations

import ipaddress
import re
import secrets
import shlex
import socket
import threading
from dataclasses import dataclass, field

from opendisco import core, devicetools
from opendisco.devicetools import Sighting, sshrun
from opendisco.i18n import _, N_, tr

FACTORY_NET = ipaddress.IPv4Network("192.168.1.0/24")  # where Ubiquiti gear is after a reset (.20, .1, .2)
# Addresses tried for the temporary one in the factory subnet: high, away from factory defaults
FACTORY_CANDIDATES = ("192.168.1.249", "192.168.1.248", "192.168.1.247")
ALIAS_LABEL = "od"  # ifconfig's alias name: <interface>:od
MAX_SWEEP = 512  # addresses pinged from the device, at most
BATCH = 32  # pings at once on the device
_IFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
_MAC = re.compile(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")
_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
GOOD = N_("Good!")

# What each kind of sighting is called (with devicetools.SCAN_HOW's)
devicetools.SCAN_HOW.setdefault("bridge", N_("its bridge table"))
devicetools.SCAN_HOW.setdefault("discover", N_("Ubiquiti discovery from it"))


@dataclass
class Plan:
    """What the device will do: from its own addresses (read first)."""
    ifaces: list  # core.Iface, its IPv4 addresses
    sweep: list  # the address ranges it pings: (first three octets, first, last)
    alias_iface: str = ""  # where the temporary factory-subnet address goes ("": none)
    own: set = field(default_factory=set)  # its own addresses

    @property
    def main(self):
        """Its address on the network behind it: a bridge's first, else the first private one."""
        usable = [i for i in self.ifaces if not i.ip.startswith(("127.", "169.254."))]
        bridges = [i for i in usable if i.name.startswith("br")]
        return (bridges or usable or [None])[0]


def read_addresses(login, stop=None) -> list:
    """The device's IPv4 addresses (core.Iface), from ip or ifconfig."""
    out = sshrun.run(login, "ip -o -4 addr show 2>/dev/null || ifconfig 2>/dev/null", timeout=40, stop=stop).out
    return parse_addresses(out)


class State(list):
    """The device's IPv4 addresses (core.Iface), with where this SSH connection comes from (as
    the device sees it), the networks it routes somewhere (not its default route) and its
    default gateways."""
    client: str = ""
    routes: list = []
    gateways: list = []
    ubiquiti: bool = False  # it identifies as Ubiquiti gear (UBIQUITI_TEST)


# The only networks a temporary address goes in: private (RFC 1918) and shared address space
# (RFC 6598, carrier-grade NAT). A public subnet on the device would take over traffic for
# addresses that belong to someone else.
ALIAS_NETS = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                      "100.64.0.0/10"))


# What marks a device as Ubiquiti gear, as its own shell sees it: airOS, airFiber, LTU and UniFi
# devices' /etc/board.info and /proc/ubnthal, EdgeOS's /opt/vyatta, UniFi OS's ubnt-device-info,
# airOS's mca-status and ubntbox, or a system name that says Ubiquiti.
UBIQUITI_TEST = ("{ test -e /etc/board.info || test -d /proc/ubnthal || test -d /opt/vyatta "
                 "|| command -v ubnt-device-info || command -v mca-status || command -v ubntbox "
                 "|| grep -qsi ubiquiti /etc/os-release /etc/openwrt_release /proc/device-tree/model; } "
                 ">/dev/null 2>&1 && echo ubiquiti")
STATE_COMMAND = ("echo @@addr; ip -o -4 addr show 2>/dev/null || ifconfig 2>/dev/null; echo @@client; "
                 "echo $SSH_CONNECTION $SSH_CLIENT; echo @@route; ip -4 route show 2>/dev/null || route -n 2>/dev/null; "
                 f"echo @@ubnt; {UBIQUITI_TEST}")


def read_state(login, stop=None) -> State:
    return parse_state(sshrun.run(login, STATE_COMMAND, timeout=40, stop=stop).out)


def require_ubiquiti(state, name: str) -> None:
    """Tunnel mode reaches a site only through Ubiquiti gear: TunnelError for any other device."""
    if not getattr(state, "ubiquiti", False):
        raise TunnelError(tr("{name} doesn't identify as Ubiquiti gear, so Tunnel mode won't use it: it works only "
                             "through Ubiquiti devices (airMAX, airFiber, LTU, UniFi, EdgeMAX, UISP).", name=name))


def parse_state(text: str) -> State:
    parts = devicetools.sections(text)
    state = State(parse_addresses("\n".join(parts.get("addr", []))))
    client = " ".join(parts.get("client", [])).split()
    state.client = client[0] if client and _IPV4.fullmatch(client[0]) else ""
    routes, gateways = [], []
    for line in parts.get("route", []):
        f = line.split()
        try:
            if len(f) >= 3 and f[0] == "default" and f[1] == "via" and _IPV4.fullmatch(f[2]):
                gateways.append(f[2])  # ip route: default via 10.0.0.1 dev eth0
            elif len(f) >= 3 and f[0] == "0.0.0.0" and _IPV4.fullmatch(f[1]) and f[2] == "0.0.0.0":
                gateways.append(f[1])  # route -n: 0.0.0.0 10.0.0.1 0.0.0.0 UG ...
            elif f and "/" in f[0]:  # ip route: 192.168.1.0/24 via 10.0.0.1 dev eth0
                routes.append(ipaddress.IPv4Network(f[0], strict=False))
            elif len(f) >= 3 and _IPV4.fullmatch(f[0]) and _IPV4.fullmatch(f[2]):  # route -n
                routes.append(ipaddress.IPv4Network(f"{f[0]}/{f[2]}", strict=False))
            elif f and _IPV4.fullmatch(f[0]):  # ip route: a host route
                routes.append(ipaddress.IPv4Network(f"{f[0]}/32"))
        except ValueError:
            continue
    state.routes = [r for r in routes if r.prefixlen > 0]
    state.gateways = [g for g in gateways if g != "0.0.0.0"]
    state.ubiquiti = any(line.strip() == "ubiquiti" for line in parts.get("ubnt", []))
    return state


def in_use(state, net: ipaddress.IPv4Network) -> str:
    """Why a temporary address in net could cut the device off ("" when it can't): this SSH
    connection comes from net, or the device routes net elsewhere (a management network behind
    a router, say). An address there would send those replies out the wrong way."""
    client = getattr(state, "client", "")
    if client and ipaddress.IPv4Address(client) in net:
        return tr("this connection comes from {ip}", ip=client)
    for gateway in getattr(state, "gateways", ()):
        if ipaddress.IPv4Address(gateway) in net:
            return tr("its default gateway {ip} is there", ip=gateway)
    own = [i.network for i in state]
    for route in getattr(state, "routes", ()):
        if route.overlaps(net) and route not in own:
            return tr("it routes {net} elsewhere", net=str(route))
    return ""


def host_alias(ip: str, port: int) -> str:
    """The name the tunnel's host key is filed under: its address, and its port when that isn't
    22 (two port forwards on one public address are two devices)."""
    return ip if int(port) == 22 else f"{ip}-{int(port)}"


def _free_test(iface: str) -> str:
    """A shell function free <ip>: true when nothing answers at ip (ARP duplicate address
    detection on iface where the device has arping, else no ping reply)."""
    return (f"free() {{ if command -v arping >/dev/null 2>&1; then arping -D -q -c 2 -w 3 -I {iface} $1 "
            f">/dev/null 2>&1; else ! ping -c 1 -W 1 $1 >/dev/null 2>&1; fi; }}")


def _alias_free(iface: str, label: str) -> str:
    """A shell test: true when the device has no alias interface <iface>:<label> with an address
    (one it had before is never given another address, nor taken down)."""
    return f"! ifconfig {iface}:{label} 2>/dev/null | grep -q \"inet \""


def _alias_down(iface: str, label: str, ips) -> str:
    """Take the alias interface <iface>:<label> down, only when it holds one of ips (the app's)."""
    pattern = "|".join(re.escape(ip) for ip in ips)
    return (f"if ifconfig {iface}:{label} 2>/dev/null | grep -qE \"inet (addr:)?({pattern}) \"; then "
            f"ifconfig {iface}:{label} down 2>/dev/null; fi")


def parse_addresses(text: str) -> list:
    found = core._parse_ip_addr(text) or core._parse_ifconfig(text)
    return [i for i in found if _IFACE.fullmatch(i.name.split("@")[0]) and i.prefix <= 32]


def plan(ifaces, factory: bool = True) -> Plan:
    """The addresses to ping (each subnet the device is on, a /24 at most around its address),
    and whether and where to add the temporary factory-subnet address: not when the device is on
    that subnet already (then it's pinged like the others)."""
    own = {i.ip for i in ifaces}
    ranges, nets = [], []
    for i in ifaces:
        if i.ip.startswith(("127.", "169.254.")) or i.prefix >= 31:
            continue
        net = i.network if i.prefix >= 24 else ipaddress.IPv4Network(f"{i.ip}/24", strict=False)
        if any(net.overlaps(n) for n in nets):
            continue
        nets.append(net)
        first, last = int(net.network_address) + 1, int(net.broadcast_address) - 1
        ranges.append((str(net.network_address).rsplit(".", 1)[0], first & 0xFF, last & 0xFF))
    kept, count = [], 0
    for r in ranges:
        if count + r[2] - r[1] + 1 > MAX_SWEEP:
            break
        kept.append(r)
        count += r[2] - r[1] + 1
    result = Plan(list(ifaces), kept, own=own)
    main = result.main
    if (factory and main is not None and not any(FACTORY_NET.overlaps(n) for n in nets)
            and not in_use(ifaces, FACTORY_NET)):
        result.alias_iface = main.name.split("@")[0]
    return result


def sweep_count(p: Plan) -> int:
    return sum(hi - lo + 1 for _prefix, lo, hi in p.sweep)


def _sweep(ranges) -> str:
    """Ping each address of the ranges once, BATCH at a time, in the background: what answers
    lands in the ARP table. The addresses are counted out on the device (a long command line is
    too long for some SSH servers)."""
    if not ranges:
        return "true"
    loops = "; ".join(f"i={lo}; while [ $i -le {hi} ]; do ping -c 1 -W 1 {prefix}.$i >/dev/null 2>&1 & "
                      f"n=$((n+1)); if [ $n -ge {BATCH} ]; then wait; n=0; fi; i=$((i+1)); done"
                      for prefix, lo, hi in ranges)
    return f"n=0; {loops}; wait"


def remove_alias_command(iface: str, own=()) -> str:
    """Take the temporary factory-subnet address off again (any of the candidates: the one used
    isn't known if the look was cut short). Never one of the device's own addresses, nor an alias
    interface of that name holding another address."""
    if not _IFACE.fullmatch(iface):
        raise ValueError(f"invalid interface name: {iface!r}")
    parts = [f"ip addr del {ip}/24 dev {iface} 2>/dev/null" for ip in FACTORY_CANDIDATES if ip not in own]
    if not any(ip in own for ip in FACTORY_CANDIDATES):
        parts.append(_alias_down(iface, ALIAS_LABEL, [ip for ip in FACTORY_CANDIDATES if ip not in own]))
    return "; ".join(parts + ["true"])


def tunnel_command(p: Plan, path: str) -> str:
    """One shell command that looks and writes what it found to path, in devicetools' @@section
    form. No single quotes inside: it runs as sh -c '...'."""
    parts = []
    if p.alias_iface:
        if not _IFACE.fullmatch(p.alias_iface):
            raise ValueError(f"invalid interface name: {p.alias_iface!r}")
        dev = p.alias_iface
        candidates = " ".join(ip for ip in FACTORY_CANDIDATES if ip not in p.own)
        parts += [
            "echo @@alias",
            _free_test(dev),
            f"A=; for c in {candidates}; do if free $c; then A=$c; break; fi; done",
            f"D=; if [ -n \"$A\" ]; then if ip addr add $A/24 dev {dev} 2>/dev/null; then D=\"ip addr del $A/24 dev "
            f"{dev}\"; elif {_alias_free(dev, ALIAS_LABEL)} && "
            f"ifconfig {dev}:{ALIAS_LABEL} $A netmask 255.255.255.0 up 2>/dev/null; then "
            f"D=\"ifconfig {dev}:{ALIAS_LABEL} down\"; fi; fi",
            "if [ -n \"$D\" ]; then trap \"$D 2>/dev/null\" EXIT INT TERM HUP; echo added $A; fi",
        ]
    parts.append(_sweep(p.sweep))
    if p.alias_iface:
        parts.append(f"if [ -n \"$D\" ]; then {_sweep([('192.168.1', 1, 246)])}; fi")
    parts += [
        "echo @@arp", "cat /proc/net/arp 2>/dev/null",
        "echo @@stations", "if command -v wstalist >/dev/null 2>&1; then wstalist 2>/dev/null; fi",
        "echo @@lldp",
        "if command -v lldpcli >/dev/null 2>&1; then lldpcli -f keyvalue show neighbors details 2>/dev/null; fi",
        "echo @@bridge",
        "for b in /sys/class/net/*/bridge; do b=${b%/bridge}; b=${b##*/}; [ -d /sys/class/net/$b ] || continue; "
        "echo \"== $b\"; brctl showmacs $b 2>/dev/null || bridge fdb show br $b 2>/dev/null; done",
        "echo @@discover",
        "T=; command -v timeout >/dev/null 2>&1 && T=\"timeout 10\"; if [ -n \"$T\" ]; then "
        "if command -v ubnt-discover >/dev/null 2>&1; then $T ubnt-discover 2>/dev/null; "
        "elif command -v ubnt-tools >/dev/null 2>&1; then $T ubnt-tools ubnt-discover 2>/dev/null; fi; fi",
        "echo @@self", "uname -n 2>/dev/null",
        "for i in /sys/class/net/*; do echo link ${i##*/} $(cat $i/address 2>/dev/null); done",
        "ip -o -4 addr show 2>/dev/null || ifconfig 2>/dev/null",
    ]
    if p.alias_iface:
        parts.append("if [ -n \"$D\" ]; then $D 2>/dev/null; trap - EXIT INT TERM HUP; echo @@removed; echo $A; fi")
    parts.append("echo @@end")
    script = "; ".join(parts)
    if "'" in script:
        raise ValueError("the tunnel's command can't hold a single quote")
    return f"sh -c '{script}' >{shlex.quote(path)} 2>/dev/null"


def _bridge_sightings(lines) -> list:
    """brctl showmacs (port no, mac addr, is local?, ageing timer) or bridge fdb show (MAC dev
    IFACE ... [permanent]): the MACs heard on the device's bridges, not its own."""
    found, bridge, seen = [], "", set()
    for line in lines:
        if line.startswith("== "):
            bridge = line[3:].strip()
            continue
        f = line.split()
        macs = [x for x in f if _MAC.fullmatch(x)]
        if not macs:
            continue
        mac = macs[0].lower()
        if (len(f) >= 3 and f[0].isdigit() and f[2] == "yes") or "permanent" in f or "self" in f:
            continue  # its own
        if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":  # multicast and broadcast
            continue
        if mac not in seen:
            seen.add(mac)
            port = f[f.index("dev") + 1] if "dev" in f and f.index("dev") + 1 < len(f) else bridge
            found.append(Sighting("bridge", mac, port=port))
    return found


def _discover_sightings(lines) -> list:
    """What a discovery tool printed: any line with a MAC and an IPv4 address (the tools' formats
    differ), and the name after them when there is one."""
    found = []
    for line in lines:
        mac = _MAC.search(line)
        ips = [ip for ip in _IPV4.findall(line) if core._usable_ip(ip)]
        if mac and ips:
            found.append(Sighting("discover", mac.group(0).lower(), ips[0]))
    return found


def parse(text: str) -> list:
    """Everything the look found, as devicetools' sightings (the arp, stations and lldp sections
    the same way Scan from device reads them)."""
    found = devicetools.parse_scan(text)
    parts = devicetools.sections(text)
    found += _bridge_sightings(parts.get("bridge", []))
    found += _discover_sightings(parts.get("discover", []))
    return found


def alias_used(text: str) -> str:
    """The temporary address the look added ("" when none)."""
    for line in devicetools.sections(text).get("alias", []):
        if line.startswith("added "):
            return line.split()[1]
    return ""


def failure_text(e: Exception) -> str:
    """Why a tunnel's test or scan failed, for its window."""
    if isinstance(e, sshrun.SSHError):
        return str(e)
    return f"{type(e).__name__}: {e}"


def test(login, stop=None) -> tuple:
    """Log in to the tunnel's device once: (True, "Good!") or (False, why it didn't work: timed
    out, refused, the login wasn't accepted, its host key changed...), translated."""
    try:
        sshrun.check_login(login, stop)
    except sshrun.SSHError as e:
        return False, failure_text(e)
    return True, _(GOOD)


@dataclass
class Look:
    """What a tunnel scan saw, for its report."""
    finder: object
    sightings: list
    seen: list
    new: list
    alias: str = ""  # the temporary address used ("" none)
    removed: bool = True  # it was taken off again
    hidden: int = 0  # bridge-table MACs left out (known_vendors)


def scan(res, login, factory: bool = True, local=frozenset(), stop: threading.Event | None = None,
         log=None) -> Look:
    """Scan the network behind the tunnel's device: it becomes a device of the scan's (by the
    MAC of its main interface, at the address and port it was reached on), and what it found is
    listed under it. The temporary factory-subnet address, when added, is always taken off again
    (by the look itself, and from here after it, whatever happened)."""
    log = log or (lambda message: None)
    ifaces = read_state(login, stop)
    require_ubiquiti(ifaces, login.ip)
    p = plan(ifaces, factory)
    why = in_use(ifaces, FACTORY_NET) if factory else ""
    if why:
        log(tr("{ip}: no temporary address in {net}: {reason}.", ip=login.ip, net=str(FACTORY_NET), reason=why))
    if p.alias_iface:
        log(tr("{ip}: looking for factory-reset gear through a temporary address in {net} on its {iface}.",
               ip=login.ip, net=str(FACTORY_NET), iface=p.alias_iface))
    log(tr("{ip}: pinging {count} address(es) from it, then reading its ARP and bridge tables…", ip=login.ip,
           count=sweep_count(p)))
    path = f"/tmp/opendisco-tunnel-{secrets.token_hex(6)}.txt"
    text, removed = "", True
    try:
        text = devicetools._read_written(login, tunnel_command(p, path), path, stop, timeout=240)
    finally:
        if p.alias_iface:
            removed = _remove_alias(login, p, log)
    alias = alias_used(text)
    sightings = parse(text)
    main = p.main
    me = devicetools.parse_self(text, main.ip) if main is not None else devicetools.Identity()
    finder = (res.inv.find(mac=me.mac) if me.mac else None) or res.inv.find(ip=login.ip)
    if finder is None or (me.mac and not finder.mac):
        finder = res.inv.lookup(mac=me.mac or None, ip=login.ip)
    if finder.ip != login.ip:  # the address it's reached at comes first: its actions use it
        if login.ip in finder.ips:
            finder.ips.remove(login.ip)
        finder.ips.insert(0, login.ip)
        res.inv._index_ip(finder, login.ip)
    for i in ifaces:  # (its own addresses, so what it lists at them isn't taken for another device)
        if not i.ip.startswith("127."):
            finder.add_ip(i.ip)
    finder.via.add("ssh")
    finder.services.setdefault(login.port, "ssh")
    if me.name:
        finder.info.setdefault("hostname", me.name)
    sightings, hidden = known_vendors(sightings)
    if hidden:
        log(tr("{ip}: {count} other MAC address(es) in its bridge table (no address, vendor unknown) aren't "
               "listed: on an access point that's every subscriber's gear.", ip=login.ip, count=hidden))
    seen, new = devicetools.merge_scan(res, finder, sightings, set(local) | set(me.macs))
    return Look(finder, sightings, seen, new, alias, removed, hidden)


def known_vendors(sightings):
    """The sightings, minus bridge-table MACs with no address, nothing else seen of them and no
    vendor this app knows (on an access point, that's every subscriber's router and phone).
    Returns (kept, how many were left out)."""
    other = {s.mac for s in sightings if s.how != "bridge" and s.mac}
    kept = type(sightings)(s for s in sightings
                           if s.how != "bridge" or s.mac in other or core.vendor_of(s.mac))
    for attr in ("ports", "text"):
        if hasattr(sightings, attr):
            setattr(kept, attr, getattr(sightings, attr))
    return kept, len(sightings) - len(kept)


def _remove_alias(login, p: Plan, log) -> bool:
    """Take the temporary address off from here too: the look may have been stopped, or the
    connection dropped, before its own removal ran. True when it's gone (or the device
    couldn't be asked: said in the log)."""
    command = remove_alias_command(p.alias_iface, p.own)
    for _attempt in range(3):
        try:
            sshrun.run(login, command, timeout=30)
        except sshrun.SSHError:
            continue
        try:
            out = sshrun.run(login, "ip -o -4 addr show 2>/dev/null || ifconfig 2>/dev/null", timeout=30).out
        except sshrun.SSHError:
            continue
        left = {i.ip for i in parse_addresses(out)} & (set(FACTORY_CANDIDATES) - p.own)
        if not left:
            return True
    log(tr("{ip}: couldn't confirm the temporary address in {net} was removed from {iface}. Log in to it and check "
           "(ip addr), or restart it.", ip=login.ip, net=str(FACTORY_NET), iface=p.alias_iface))
    return False


def parse_target(text: str) -> tuple:
    """--tunnel HOST[:PORT] -> (host, port), 22 when no port is given; ValueError when it isn't one."""
    text = text.strip()
    host, port = (text.rsplit(":", 1) if text.count(":") == 1 else (text, "22"))
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"invalid port in {text!r}")
    if not host or not re.fullmatch(r"[A-Za-z0-9.-]+", host) or host.startswith("-"):
        raise ValueError(f"invalid address in {text!r}")
    return host, int(port)


def resolve(host: str) -> str:
    """The IPv4 address of a tunnel's host (an address, or a name such as a dynamic DNS one);
    ValueError when it has none."""
    try:
        ipaddress.IPv4Address(host)
        return host
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as e:
        raise ValueError(tr("{host} can't be found (DNS): {error}", host=host, error=e)) from None
    if not infos:
        raise ValueError(tr("{host} can't be found (DNS).", host=host))
    return infos[0][4][0]


# ---------------------------------------------------------------------------
# Connect to device: a temporary address on the device for a subnet it isn't on, and whether it
# reaches the target
# ---------------------------------------------------------------------------

class TunnelError(Exception):
    """A connection through the tunnel can't be made, in plain words."""


@dataclass
class Alias:
    """A temporary address on the tunnel's device, for a subnet it isn't on (assumed a /24)."""
    iface: str
    ip: str
    net: ipaddress.IPv4Network
    how: str  # "ip" (ip addr) or "ifconfig" (an alias interface, <iface>:<label>)
    label: str = ""

    def remove_command(self) -> str:
        if self.how == "ip":
            return f"ip addr del {self.ip}/24 dev {self.iface} 2>/dev/null; true"
        return _alias_down(self.iface, self.label, [self.ip]) + "; true"


def on_subnet(ifaces, ip: str) -> bool:
    """Whether the device has an address in ip's subnet (its own prefix, loopback aside)."""
    addr = ipaddress.IPv4Address(ip)
    return any(addr in i.network for i in ifaces if not i.ip.startswith("127.") and i.prefix < 32)


def add_alias(login, ifaces, ip: str, label: str, name: str = "") -> Alias:
    """Give the device a free address in ip's /24, on its main interface, so it reaches ip.
    TunnelError when it can't."""
    name = name or login.ip
    main = Plan(list(ifaces), []).main
    if main is None:
        raise TunnelError(tr("Couldn't add a temporary address on {name}: it has no network interface with an "
                             "address.", name=name))
    iface = main.name.split("@")[0]
    if not _IFACE.fullmatch(iface) or not re.fullmatch(r"[a-z0-9]{1,4}", label):
        raise ValueError("invalid interface or label")
    net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
    if not any(net.subnet_of(allowed) for allowed in ALIAS_NETS):
        raise TunnelError(tr("Won't add a temporary address in {net} on {name}: only private networks (10.x, "
                             "172.16-31.x, 192.168.x, 100.64-127.x) get one.", net=str(net), name=name))
    own = {i.ip for i in ifaces}
    base = int(net.network_address)
    candidates = [str(ipaddress.IPv4Address(base + n)) for n in (250, 249, 248, 247, 246)]
    candidates = [c for c in candidates if c != ip and c not in own]
    why = in_use(ifaces, net)
    if why:
        raise TunnelError(tr("Won't add a temporary address in {net} on {name}: {reason}, so its replies would go "
                             "the wrong way.", net=str(net), name=name, reason=why))
    command = (f"{_free_test(iface)}; A=; for c in {' '.join(candidates)}; do if free $c; then A=$c; break; fi; "
               f"done; if [ -z \"$A\" ]; then echo none; elif ip addr add $A/24 dev {iface} 2>/dev/null; then "
               f"echo ip $A; elif {_alias_free(iface, label)} && "
               f"ifconfig {iface}:{label} $A netmask 255.255.255.0 up 2>/dev/null; then "
               f"echo ifconfig $A; else echo failed; fi")
    try:
        words = sshrun.run(login, command, timeout=40).out.split()
    except sshrun.SSHError as e:
        if e.kind not in ("auth", "key", "limited", "algorithms"):  # (it may have got as far as adding one)
            _remove_candidates(login, iface, label, candidates)
        raise
    if len(words) >= 2 and words[0] in ("ip", "ifconfig") and words[1] in candidates:
        return Alias(iface, words[1], net, words[0], label)
    if words[:1] == ["none"]:
        raise TunnelError(tr("Couldn't add a temporary address on {name}: every address it tries in {net} "
                             "answers already.", name=name, net=str(net)))
    _remove_candidates(login, iface, label, candidates)  # (an answer it can't read: one may be on it)
    raise TunnelError(tr("Couldn't add a temporary address on {name}: it refused (ip addr add, ifconfig).",
                         name=name))


def _remove_candidates(login, iface: str, label: str, candidates) -> None:
    """After add_alias couldn't tell what it did: take off any address it may have added (only the
    candidates, which aren't the device's own, and the alias interface only while it holds one)."""
    command = "; ".join([f"ip addr del {c}/24 dev {iface} 2>/dev/null" for c in candidates]
                        + [_alias_down(iface, label, candidates), "true"])
    try:
        sshrun.run(login, command, timeout=30)
    except sshrun.SSHError:
        pass


def remove_alias(login, alias: Alias) -> None:
    sshrun.run(login, alias.remove_command(), timeout=30)


def probe(login, ip: str, port: int) -> str:
    """What the device sees of ip's port: "open", "refused" (it answers ping, not the port),
    "silent" (neither); or, where its nc can't check ports (none, or one without -z: tried on its
    own SSH server first), "up" (ip answers ping) or "down" (it doesn't)."""
    target = str(ipaddress.IPv4Address(ip))
    port = int(port)
    command = ("S=$(echo $SSH_CONNECTION | cut -d \" \" -f 3); S=${S:-127.0.0.1}; "
               "P=$(echo $SSH_CONNECTION | cut -d \" \" -f 4); P=${P:-22}; "
               "if command -v nc >/dev/null 2>&1 && nc -z -w 2 $S $P >/dev/null 2>&1; then "
               f"if nc -z -w 3 {target} {port} >/dev/null 2>&1; then echo open; "
               f"elif ping -c 1 -W 2 {target} >/dev/null 2>&1; then echo refused; else echo silent; fi; "
               f"elif ping -c 1 -W 2 {target} >/dev/null 2>&1; then echo up; else echo down; fi")
    said = (sshrun.run(login, command, timeout=30).out.split() or ["down"])[-1]
    return said if said in ("open", "refused", "silent", "up", "down") else "down"


def check_reach(login, ip: str, port: int, name: str = "") -> str:
    """probe, with a TunnelError in plain words when the device can't reach ip's port (refused,
    no reply). "up" and "down" (it can't check the port) are returned for the caller to warn."""
    said = probe(login, ip, port)
    if said == "refused":
        raise TunnelError(tr("{ip} refused port {port}.", ip=ip, port=port))
    if said == "silent":
        raise TunnelError(tr("{name} can't reach {ip} (no reply).", name=name or login.ip, ip=ip))
    return said


def routed(state, ip: str) -> bool:
    """Whether the device routes ip somewhere by a route of its own (not its default route)."""
    addr = ipaddress.IPv4Address(ip)
    own = [i.network for i in state]
    return any(addr in r for r in getattr(state, "routes", ()) if r.prefixlen > 0 and r not in own)


def target_alias(login, ip: str) -> str:
    """The name a device's host key is filed under when it's reached through a tunnel by its
    address only: the tunnel's and its own (a private address is another device at each site)."""
    return f"{host_alias(login.ip, login.port)}-{ipaddress.IPv4Address(ip)}"


def forwarding_refused(text: str) -> bool:
    """What ssh prints when the device's SSH server doesn't forward (Dropbear started with -j)."""
    t = text.lower()
    return "administratively prohibited" in t or "open failed" in t or "forwarding disabled" in t


def local_name(label: str) -> str:
    """A host name of its own for a device's web UI on this computer (radio-2.localhost), so two
    web UIs on 127.0.0.1 don't share (and log each other out of) their cookies: when this
    computer resolves *.localhost to itself; else 127.0.0.1."""
    slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")[:40] or "device"
    name = f"{slug}.localhost"
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_INET)
        if infos and all(info[4][0].startswith("127.") for info in infos):
            return name
    except (socket.gaierror, UnicodeError):
        pass
    return "127.0.0.1"
