"""Packets as a pcapng file Wireshark opens: the Full Export's packets/all.pcapng and each device's
packets.pcapng. Standard library only.

Every packet is an Ethernet frame (link type 1). A packet captured off the wire (PacketRecord.frame)
goes in as it was captured. One that only kept its UDP payload (the operating system handed the
app the payload: a normal UBNT reply, an mDNS or SSDP answer) gets Ethernet, IPv4 and UDP headers
rebuilt around it from what's known (its sender, the device's MAC, the interface it came in on),
and its comment says so. One interface description block per interface, named as the app knew it,
its comment naming the VLANs heard on it.

    Writer(f)                      .packet(rec, mac, note, local_ip) .close()
    blocks(data)                   [(block type, body)] of a pcapng file, for the tests
"""
from __future__ import annotations

import ipaddress
import struct

from opendisco import __version__

SHB, IDB, EPB = 0x0A0D0D0A, 0x00000001, 0x00000006
BYTE_ORDER = 0x1A2B3C4D
LINKTYPE_ETHERNET = 1
OPT_END, OPT_COMMENT = 0, 1
IF_NAME, SHB_USERAPPL = 2, 4
REBUILT = "headers rebuilt by OpenDisco"
ZERO_MAC = b"\x00" * 6
# Where a payload-only packet was going, by protocol: (address, port); None: this computer's
# address on the interface it came in on
DESTINATIONS = {"UBNT": (None, 10001), "mDNS": ("224.0.0.251", 5353), "SSDP": (None, 1900)}


def _options(*pairs) -> bytes:
    out = b""
    for code, value in pairs:
        if value is None or value == "":
            continue
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
        out += struct.pack("<HH", code, len(raw)) + raw + b"\x00" * (-len(raw) % 4)
    return out + struct.pack("<HH", OPT_END, 0) if out else b""


def _block(kind: int, body: bytes) -> bytes:
    body += b"\x00" * (-len(body) % 4)
    length = len(body) + 12
    return struct.pack("<II", kind, length) + body + struct.pack("<I", length)


def _mac(text) -> bytes:
    digits = "".join(c for c in str(text or "") if c in "0123456789abcdefABCDEF")
    return bytes.fromhex(digits) if len(digits) == 12 else ZERO_MAC


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _ipv4(text) -> bytes | None:
    try:
        return ipaddress.IPv4Address(str(text)).packed
    except ValueError:
        return None


def rebuild(payload: bytes, src: str, dst: str, sport: int, dport: int, src_mac=None, dst_mac=None) -> bytes:
    """An Ethernet frame carrying an IPv4/UDP packet with this payload: the IPv4 checksum right, the
    UDP checksum 0 (none, which IPv4 allows)."""
    payload = bytes(payload)[:65535 - 28]
    udp = struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, 8 + len(payload), 0) + payload
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0x4000, 64, 17, 0,
                       _ipv4(src) or b"\x00" * 4, _ipv4(dst) or b"\x00" * 4)
    head = head[:10] + struct.pack("!H", _checksum(head)) + head[12:]
    return _mac(dst_mac) + _mac(src_mac) + b"\x08\x00" + head + udp


def frame_of(rec, mac=None, local_ip=None) -> tuple:
    """(the Ethernet frame for a PacketRecord, whether its headers were rebuilt)."""
    if rec.frame:
        return bytes(rec.frame), False
    host, _sep, port = str(rec.src).rpartition(":")
    if not _ipv4(host):  # a frame of another kind kept whole, its source a MAC
        return bytes(rec.data), False
    to, dport = DESTINATIONS.get(rec.proto, (None, 0))
    sport = int(port) if port.isdigit() else 0
    return rebuild(rec.data, host, to or local_ip or "0.0.0.0", sport, dport or sport, mac), True


class Writer:
    """Writes a pcapng file as packets come: the section header first, an interface block the first
    time a packet comes in on that interface (vlans: interface name -> the VLANs heard on it, for its
    comment)."""

    def __init__(self, f, vlans=None):
        self.f = f
        self.vlans = vlans or {}
        self.ifaces: dict = {}
        self.count = 0
        f.write(_block(SHB, struct.pack("<IHHq", BYTE_ORDER, 1, 0, -1)
                       + _options((SHB_USERAPPL, f"OpenDisco {__version__}"))))

    def _iface(self, name: str) -> int:
        if name not in self.ifaces:
            heard = sorted(self.vlans.get(name, ()), key=lambda v: (v is None, v or 0))
            said = ", ".join("untagged" if v == 0 else "VLAN unknown" if v is None else f"VLAN {v}" for v in heard)
            self.f.write(_block(IDB, struct.pack("<HHI", LINKTYPE_ETHERNET, 0, 0)
                                + _options((IF_NAME, name or "unknown"),
                                           (OPT_COMMENT, f"Heard on: {said}" if said else None))))
            self.ifaces[name] = len(self.ifaces)
        return self.ifaces[name]

    def packet(self, rec, mac=None, note: str = "", local_ip=None) -> None:
        """One PacketRecord. mac: its device's MAC (for a rebuilt frame's source); note: who it was
        from, for its comment, with its VLAN and anything the checks found."""
        frame, rebuilt = frame_of(rec, mac, local_ip)
        index = self._iface(rec.iface or "")
        micro = int(round(rec.at * 1_000_000))
        comment = [REBUILT if rebuilt else "", note,
                   f"VLAN {rec.vlan}" if rec.vlan else "untagged" if rec.vlan == 0 else "",
                   f"via {rec.via}" if rec.via else "",
                   "; ".join(msg for _code, msg in rec.problems or ())]
        body = (struct.pack("<IIIII", index, micro >> 32, micro & 0xFFFFFFFF, len(frame), len(frame)) + frame
                + b"\x00" * (-len(frame) % 4) + _options((OPT_COMMENT, " | ".join(c for c in comment if c))))
        self.f.write(_block(EPB, body))
        self.count += 1


def blocks(data: bytes) -> list:
    """[(block type, body)] of a little-endian pcapng file; ValueError where a block's lengths
    don't match at both ends, or the byte-order magic is wrong."""
    out, off = [], 0
    while off < len(data):
        if off + 12 > len(data):
            raise ValueError(f"cut short at {off}")
        kind, length = struct.unpack_from("<II", data, off)
        if length < 12 or length % 4 or off + length > len(data):
            raise ValueError(f"bad block length {length} at {off}")
        if struct.unpack_from("<I", data, off + length - 4)[0] != length:
            raise ValueError(f"block lengths differ at {off}")
        body = data[off + 8:off + length - 4]
        if kind == SHB and struct.unpack_from("<I", body)[0] != BYTE_ORDER:
            raise ValueError("wrong byte-order magic")
        out.append((kind, body))
        off += length
    if not out or out[0][0] != SHB:
        raise ValueError("no section header first")
    return out
