"""UBNT discovery protocol TLV decoding, packet checks, and packet formatting.

Extracted from core.py (#91) with a single _tlv_walk() used by parse_packet(),
check_packet(), and packet_lines().
"""
from __future__ import annotations

import json
import socket
import struct
import uuid
from collections import Counter
from dataclasses import dataclass, field

from opendisco.i18n import N_
from opendisco.util import ones_sum, shown

# Packet: version(u8) command(u8) length(u16 BE), then TLVs of type(u8) length(u16 BE)
# value. Requests are an empty v1 or v2 header. Replies are v1/cmd 0, v2/cmd 6 or 9,
# or v0 (seen on UNVR). Field IDs follow Wireshark's packet-ubdp.c and Home
# Assistant's unifi-discovery library.

WLAN_MODES = {0: N_("none"), 2: N_("station"), 3: N_("access point")}  # Details translates them


def _text(b: bytes) -> str:
    return b.decode("utf-8", "replace").rstrip("\x00")


def _text_or_hex(b: bytes) -> str:
    s = b.rstrip(b"\x00")
    if s and all(32 <= c < 127 for c in s):
        return s.decode("ascii")
    return b.hex()


def _uint(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _flag(b: bytes) -> bool:
    return int.from_bytes(b, "big") != 0


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b[:6]) if len(b) >= 6 else b.hex()


def _ipv4(b: bytes) -> str:
    return socket.inet_ntoa(b[:4]) if len(b) >= 4 else b.hex()


def _mac_ip(b: bytes):
    return {"mac": _mac(b[:6]), "ip": _ipv4(b[6:10])} if len(b) >= 10 else b.hex()


def _port_info(b: bytes):
    # MAC(6) + IPv4(4) + JSON, e.g. {"type":"WAN","name":"eth1","plugged":true}
    if len(b) < 10:
        return b.hex()
    out = {"mac": _mac(b[:6]), "ip": _ipv4(b[6:10])}
    try:
        extra = json.loads(b[10:].decode("utf-8"))
        if isinstance(extra, dict):
            out.update(extra)
    except ValueError:
        out["data"] = b[10:].hex()
    return out


def _webui(b: bytes):
    if len(b) == 4:  # u16 flags + u16 port (observed 0x0001 0x01bb = 443)
        flags, port = struct.unpack(">HH", b)
        return {"port": port, "flags": flags}
    return _text_or_hex(b)


def _sysid(b: bytes) -> str:
    return f"0x{int.from_bytes(b, 'little'):04x}" if len(b) == 2 else b.hex()


def _wlan_mode(b: bytes) -> str:
    n = _uint(b)
    return WLAN_MODES.get(n, f"mode {n}")


def _guid(b: bytes) -> str:
    try:
        return str(uuid.UUID(b.decode("ascii")))
    except (ValueError, UnicodeDecodeError):
        return b.hex()  # non-console devices reuse 0x2b for a binary blob


# type -> (key, label, decoder, may repeat). Details translates the labels; the Packets tab keeps them English.
TLV = {
    0x01: ("mac", N_("MAC address"), _mac, False),
    0x02: ("interfaces", N_("Interface MAC/IP"), _mac_ip, True),
    0x03: ("firmware", N_("Firmware"), _text, False),
    0x04: ("ip_addr", N_("IP address"), _ipv4, False),
    0x05: ("mac_alt", N_("MAC address (alt)"), _mac, False),
    0x06: ("display_name", N_("Display name"), _text, False),
    0x07: ("salt", N_("Salt"), bytes.hex, False),
    0x08: ("rnd_challenge", N_("Random challenge"), bytes.hex, False),
    0x09: ("challenge", N_("Challenge"), bytes.hex, False),
    0x0A: ("uptime", N_("Uptime"), _uint, False),
    0x0B: ("hostname", N_("Hostname"), _text, False),
    0x0C: ("platform", N_("Platform"), _text, False),
    0x0D: ("essid", "ESSID", _text, False),
    0x0E: ("wlan_mode", N_("Wireless mode"), _wlan_mode, False),
    0x0F: ("webui", N_("Web UI"), _webui, False),
    0x10: ("sysid", N_("System ID"), _sysid, False),
    0x12: ("seq", N_("Sequence counter"), _uint, False),
    0x13: ("serial_mac", N_("MAC address (serial)"), _mac, False),
    0x14: ("model", N_("Model"), _text, False),
    0x15: ("product_name", N_("Product name"), _text, False),
    0x16: ("version", N_("Version"), _text, False),
    0x17: ("is_default", N_("Factory default"), _flag, False),
    0x18: ("locating", N_("Locating (LED blink)"), _flag, False),
    0x19: ("dhcp_client", N_("DHCP client"), _flag, False),
    0x1A: ("dhcp_bound", N_("DHCP lease bound"), _flag, False),
    0x1B: ("platform_version", N_("Platform version"), _text_or_hex, False),
    0x1C: ("ssh_port", N_("SSH port"), _uint, False),
    0x20: ("device_id", N_("Device ID"), _text_or_hex, False),
    0x2B: ("guid", N_("Console GUID"), _guid, False),
    0x2F: ("primary_addr", N_("Primary address"), _mac_ip, False),
    0x30: ("direct_connect_domain", N_("Direct-connect domain"), _text, False),
    0x32: ("ports", N_("Port"), _port_info, True),
    0x33: ("uuid", "UUID", _guid, False),
}
TLV_LABELS = {spec[0]: spec[1] for spec in TLV.values()}

TLV_SIZES = {0x01: 6, 0x02: 10, 0x04: 4, 0x05: 6, 0x0A: 4, 0x0E: 1, 0x10: 2, 0x12: 4, 0x13: 6, 0x2F: 10}
TEXT_TLVS = (0x03, 0x06, 0x0B, 0x0C, 0x0D, 0x14, 0x15, 0x16, 0x30)
PACKETS_KEPT = 60  # per device; damaged ones are kept in preference to sound ones
FRAMING = {"short", "version", "cut-short", "overrun"}  # where its fields start and end is lost
SOUND_ENOUGH = {"trailing", "stray", "fragment"}  # extra bytes, or not checkable: the fields still read right
UNTRUSTED = FRAMING | {"ip-short", "udp-short", "udp-length", "udp-checksum",  # known damaged, or whose is unclear
                       "size-01", "size-02", "size-05", "size-13", "size-2f"}
SNAPLEN = 1600  # tcpdump's capture length (TCPDUMP_ARGS): longer frames arrive cut


@dataclass
class Packet:
    version: int
    command: int
    length: int
    fields: list
    raw: bytes

    @property
    def is_request(self) -> bool:
        return self.length == 0 and not self.fields


@dataclass
class PacketRecord:
    """One packet a device sent, kept so it can be inspected."""
    at: float  # time.time() when it arrived
    proto: str  # "UBNT", "mDNS", "SSDP", or what a captured frame carried (LLDP, CDP, ARP, DHCP...)
    src: str  # "ip:port", or the source MAC of a frame without IP
    via: str
    iface: str = ""  # the interface it came in on, when known
    vlan: int | None = None  # 0 = untagged, None = unknown
    data: bytes = b""  # the UDP payload; for a captured frame of another kind, the whole frame
    frame: bytes = b""  # the whole Ethernet frame, when it was captured off the wire
    problems: list = field(default_factory=list)  # (code, message)
    n: int = 0  # its number among the device's UBNT packets

    @property
    def kind(self) -> str:
        if self.proto != "UBNT" or len(self.data) < 4:
            return self.proto
        return f"v{self.data[0]} cmd {self.data[1]}"


def _tlv_walk(data: bytes):
    """A UBNT packet's fields as [(offset, type, value)], plus what's wrong with its framing.
    Offsets count from the start of the packet, as in the hex dump."""
    if len(data) < 4:
        return [], [("short", f"only {len(data)} bytes: too short for a UBNT header")]
    version, _command, length = struct.unpack_from(">BBH", data)
    if version > 2:
        return [], [("version", f"the version byte is {version}: not a UBNT discovery packet, or its "
                                "header is damaged")]
    fields, problems = [], []
    if 4 + length > len(data):
        problems.append(("cut-short", f"the header says {length} bytes of fields follow, but only "
                                      f"{len(data) - 4} arrived: cut short"))
    elif 4 + length < len(data):
        problems.append(("trailing", f"{len(data) - 4 - length} byte(s) after the {length} the header declares"))
    end, p = min(len(data), 4 + length), 4
    while p + 3 <= end:
        ftype, flen = struct.unpack_from(">BH", data, p)
        if p + 3 + flen > end:
            problems.append(("overrun", f"field 0x{ftype:02x} at byte 0x{p:04x} says it's {flen} bytes, "
                                        f"but only {end - p - 3} are left"))
            return fields, problems
        fields.append((p, ftype, data[p + 3:p + 3 + flen]))
        p += 3 + flen
    if p < end and 4 + length <= len(data):  # (when it was cut short, that's the next field's start)
        problems.append(("stray", f"{end - p} stray byte(s) after the last field"))
    return fields, problems


def parse_packet(data: bytes) -> Packet | None:
    if len(data) < 4:
        return None
    version, command, length = struct.unpack_from(">BBH", data)
    if version > 2:
        return None
    walked, _problems = _tlv_walk(data)
    fields = [(ftype, raw) for _off, ftype, raw in walked]
    if version == 0 and not fields:
        return None
    return Packet(version, command, length, fields, data)


def decode_fields(pkt: Packet):
    info, unknown = {}, {}
    for ftype, raw in pkt.fields:
        spec = TLV.get(ftype)
        if spec is None:
            unknown[f"0x{ftype:02x}"] = raw.hex()
            continue
        key, _label, decoder, repeats = spec
        try:
            value = decoder(raw)
        except Exception:
            value = raw.hex()
        if repeats:
            info.setdefault(key, []).append(value)
        else:
            info[key] = value
    return info, unknown


def check_packet(data: bytes) -> list:
    """What's wrong with a UBNT discovery packet, as [(code, message)]; [] when it's sound."""
    fields, problems = _tlv_walk(data)
    seen = Counter()
    for off, ftype, value in fields:
        seen[ftype] += 1
        name = TLV[ftype][1] if ftype in TLV else f"field 0x{ftype:02x}"
        want = TLV_SIZES.get(ftype)
        if want and len(value) != want:
            problems.append((f"size-{ftype:02x}", f"{name} at byte 0x{off:04x} is {len(value)} bytes, not {want}"))
        elif ftype in TEXT_TLVS:
            try:
                bad = any(ord(c) < 32 or ord(c) == 127 for c in value.rstrip(b"\x00").decode("utf-8"))
            except UnicodeDecodeError:
                bad = True
            if bad:
                problems.append((f"text-{ftype:02x}", f"{name} at byte 0x{off:04x} has unreadable characters"))
        elif ftype == 0x32 and len(value) > 10:
            try:
                json.loads(value[10:].decode("utf-8"))
            except ValueError:
                problems.append(("json-32", f"{name} at byte 0x{off:04x} carries broken JSON"))
    problems += [(f"twice-{t:02x}", f"{TLV[t][1]} appears {n} times") for t, n in seen.items()
                 if n > 1 and t in TLV and not TLV[t][3]]
    return problems


def check_ip_udp(ip: bytes, cut: bool = False):
    """Check a captured IPv4/UDP packet's lengths and checksums (the OS drops packets that
    fail these before any program sees them, so only a capture shows them). Returns
    (problems, UDP payload); the payload is None when it can't be trusted to be whole.
    cut: the capture kept only the start of the frame."""
    ihl = (ip[0] & 0x0F) * 4
    total, frag = struct.unpack_from(">H", ip, 2)[0], struct.unpack_from(">H", ip, 6)[0]
    problems = []
    if ihl < 20 or ones_sum(ip[:ihl]) != 0xFFFF:
        problems.append(("ip-checksum", "bad IPv4 header checksum"))
    if frag & 0x3FFF:
        return problems + [("fragment", "arrived in IP fragments, so only the first could be checked")], None
    if total > len(ip):
        if not cut:
            problems.append(("ip-short", f"the IPv4 header says {total} bytes, but only {len(ip)} arrived"))
        return problems, None
    udp = ip[ihl:total]
    if len(udp) < 8:
        return problems + [("udp-short", "too short for a UDP header")], None
    ulen, csum = struct.unpack_from(">HH", udp, 4)
    if ulen != len(udp):
        problems.append(("udp-length", f"the UDP header says {ulen} bytes, the IPv4 packet carries {len(udp)}"))
        return problems, None
    if csum and ones_sum(ip[12:20] + struct.pack(">BBH", 0, 17, ulen) + udp) != 0xFFFF:
        problems.append(("udp-checksum", "bad UDP checksum: the payload was damaged on the way"))
    return problems, udp[8:]


def fmt_uptime(sec) -> str:
    if not isinstance(sec, int):
        return ""
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    if d:
        return f"{d}d{h:02d}h"
    if h:
        return f"{h}h{m:02d}m"
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


def _fmt_value(key: str, value, english: bool = False) -> str:
    """A field's value as Details shows it; english: as the Packets tab does."""
    if key == "uptime" and isinstance(value, int):
        return f"{fmt_uptime(value)} ({value}s)"
    if isinstance(value, bool):
        return shown(N_("yes") if value else N_("no"), english)
    if isinstance(value, dict):
        if key == "webui" and "port" in value:
            web = (N_("port {port}, flags 0x{flags:04x} (the web UI)") if value.get("flags", 0) & 1
                   else N_("port {port}, flags 0x{flags:04x} (not marked as the web UI)"))
            return shown(web, english, port=value["port"], flags=value.get("flags", 0))
        bits = [str(value[k]) for k in ("name", "type") if value.get(k)]
        if "plugged" in value:
            bits.append(shown(N_("link up") if value["plugged"] else N_("no link"), english))
        bits += [str(value[k]) for k in ("mac", "ip") if k in value]
        bits += [f"{k}={v}" for k, v in value.items() if k not in ("name", "type", "plugged", "mac", "ip")]
        return "  ".join(bits)
    if key == "wlan_mode" and value in WLAN_MODES.values():
        return shown(value, english)
    return str(value)


def hexdump(data: bytes, indent: str = "    ") -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{indent}{i:04x}  {hx:<47}  {asc}")
    return "\n".join(lines)


def packet_lines(data: bytes, problems=None) -> list:
    """A UBNT packet field by field, each with its offset (@) to find it in the hex dump, then
    what's wrong with it and the hex dump."""
    fields, _ = _tlv_walk(data)
    lines = []
    for off, ftype, raw in fields:
        spec = TLV.get(ftype)
        try:
            value = _fmt_value(spec[0], spec[2](raw), english=True) if spec else raw.hex()
        except Exception:
            value = raw.hex()
        lines.append(f"   @{off:04x} 0x{ftype:02x} {spec[1] if spec else 'unknown':<22} {len(raw):>4}  {value}")
    lines += [f"   !! {msg}" for _, msg in (check_packet(data) if problems is None else problems)]
    lines.append(hexdump(data))
    return lines


def describe_packet(data: bytes, pkt: Packet | None, addr, via: str, problems=None) -> str:
    head = f"<- {addr[0]}:{addr[1]} [{via}] {len(data)} bytes"
    if pkt is None:
        return f"{head}  (not a UBNT packet)\n" + "\n".join(packet_lines(data, problems))
    kind = "discovery request" if pkt.is_request else "reply"
    return "\n".join([f"{head}  UBNT v{pkt.version} cmd={pkt.command} len={pkt.length} {kind}"]
                     + packet_lines(data, problems))
