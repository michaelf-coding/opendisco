"""Ethernet link speed and duplex: what a device's wired port runs at, and the signs of a bad cable
(the Ethernet column, its Details rows and its issues).

Nothing on the wire carries a device's link speed by itself: a device's own port is only known when
something reports it. The sources, from most to least telling:

- "device": logged in to it (Scan from device), its own ports from /sys/class/net (speed, duplex,
  link drops, CRC errors) and, where it has ethtool, what each end advertised.
- "neighbor": a device logged in to lists it as an LLDP neighbour, with what its port announced.
- "lldp" / "cdp": heard during a capture (Probe VLANs, Plug in directly): the 802.3 MAC/PHY part of
  an LLDP frame (speed, duplex, auto-negotiation, what it advertises), or CDP's duplex.
- "wire": Plug in directly, one device on the wire and nothing announced: this computer's own port
  is the device's link too.

A reading is a dict {"source", "ports": [port], "main": index or None, "at"}; a port is
{"port", "speed" (Mb/s or None), "duplex" ("full", "half" or ""), "autoneg" (True, False, None),
"best" (the fastest speed it advertises, or None), "partner" (the other end, the same keys plus
"who", "name"), "drops", "crc", "source"}. keep() puts it in d.health["ethernet"] and, for one read
by logging in, in READINGS by MAC for the rest of the run, the way linkhealth keeps radios'.

Standard library only, like core (which imports it).
"""
from __future__ import annotations

import re
import threading
import time

from opendisco import i18n, util
from opendisco.i18n import _, N_, tr

READINGS = {}  # {mac: reading} read by logging in this run; core.diagnose gives them back (apply)
_LOCK = threading.Lock()

RANK = {"wire": 0, "cdp": 1, "lldp": 2, "neighbor": 2, "device": 3}  # a better source replaces a worse one

# IEEE 802.3 MAC/PHY TLV, "PMD auto-negotiation advertised capability" bits (as lldpd numbers them):
# 10BASE-T, 10BASE-T FD, 100BASE-T4, 100BASE-TX, 100BASE-TX FD, 100BASE-T2, 100BASE-T2 FD, (pause
# bits), 1000BASE-X, 1000BASE-X FD, 1000BASE-T, 1000BASE-T FD. Nothing faster has a bit.
PMD_SPEEDS = {0x4000: 10, 0x2000: 10, 0x1000: 100, 0x0800: 100, 0x0400: 100, 0x0200: 100, 0x0100: 100,
              0x0008: 1000, 0x0004: 1000, 0x0002: 1000, 0x0001: 1000}


def _mau(code: int) -> tuple:
    """(speed, duplex) of an operational MAU type (IANA-MAU-MIB dot3MauType); (None, "") if unknown."""
    if code == 5:
        return 10, ""
    if 10 <= code <= 13:
        return 10, "half" if code % 2 == 0 else "full"
    if code == 14:
        return 100, "half"  # 100BASE-T4
    if 15 <= code <= 20:
        return 100, "half" if code % 2 else "full"
    if 21 <= code <= 30:
        return 1000, "half" if code % 2 else "full"
    if 31 <= code <= 41 or code in (54, 55, 57, 58):
        return 10000, "full"
    if 44 <= code <= 46:
        return 100, "full"
    if 47 <= code <= 53 or code == 56:
        return 1000, "full"
    return None, ""


def _port(port: str = "", speed=None, duplex: str = "", autoneg=None, best=None, source: str = "", **more) -> dict:
    return {"port": port, "speed": speed, "duplex": duplex, "autoneg": autoneg, "best": best, "partner": None,
            "drops": None, "crc": None, "source": source, **more}


def _reading(source: str, ports: list, main=0) -> dict:
    return {"source": source, "ports": ports, "main": main, "at": time.time()}


# ---------------------------------------------------------------------------
# Reading the sources
# ---------------------------------------------------------------------------

def from_lldp(info: dict) -> dict | None:
    """A port from what a device announced (core.parse_lldp / parse_cdp's dict); None when it said
    nothing of its link."""
    phy = info.get("mac_phy")
    if phy:
        speed, duplex = _mau(phy.get("mau", 0))
        bits = phy.get("advertised", 0)
        best = max((s for bit, s in PMD_SPEEDS.items() if bits & bit), default=None)
        autoneg = bool(phy.get("autoneg", 0) & 2) if phy.get("autoneg", 0) & 1 else None
        if speed or duplex:
            return _port(info.get("port", ""), speed, duplex, autoneg, best if autoneg else None, "lldp")
    if info.get("duplex"):
        return _port(info.get("port", ""), None, info["duplex"], source="cdp")
    return None


_MODE = re.compile(r"(\d+(?:\.\d+)?)(G?)[Bb]ase-?[A-Za-z0-9]*?(?:/?(Full|Half|FD|HD)\b)?", re.I)


def _mode_speed(text: str) -> int | None:
    m = _MODE.search(text)
    if not m:
        return None
    n = float(m.group(1)) * (1000 if m.group(2) else 1)
    if not m.group(2) and "gig" in text[m.start():m.end() + 3].lower():
        n *= 1000
    return int(n)


def parse_media(text: str) -> tuple:
    """(speed, duplex) from core.link_media's text ("1000 Mb/s full-duplex", macOS's "1000baseT
    full-duplex", Windows' "1 Gbps"); (None, "") when it says nothing."""
    if not text:
        return None, ""
    duplex = "full" if re.search(r"full", text, re.I) else "half" if re.search(r"half", text, re.I) else ""
    m = re.search(r"(\d+(?:\.\d+)?)\s*([GMK])?(?:b/s|bps|b)", text, re.I)
    if m:
        scale = {"g": 1000, "m": 1, "k": 0.001}.get((m.group(2) or "m").lower(), 1)
        speed = int(float(m.group(1)) * scale) or None
    else:
        speed = _mode_speed(text)
    return speed, duplex


def from_media(text: str, port: str = "", source: str = "wire") -> dict | None:
    speed, duplex = parse_media(text)
    return _port(port, speed, duplex, source=source) if speed or duplex else None


# Ports read by logging in (devicetools' scan writes these two sections):
#   @@ether: "ether <name> <speed> <duplex> <carrier> <carrier_changes> <rx_crc_errors>", "-" for unread
#   @@ethtool: "== <name>" then what ethtool says of it, where the device has ethtool
_NOT_PORTS = re.compile(r"^(lo|br|ath|wlan|wifi|wl|mon|tun|tap|ppp|gre|ip6|sit|teql|imq|ifb|dummy|veth|docker|"
                        r"bond|switch|vtun|wg|erspan|bat|mesh|can)|[.@:]")


def _int(text) -> int | None:
    try:
        return int(text)
    except (TypeError, ValueError):
        return None


def _modes(text: str) -> list:
    return [s for s in (_mode_speed(m) for m in text.split()) if s]


def parse_ethtool(lines) -> dict:
    """{port: {"speed", "duplex", "autoneg", "best", "partner_best"}} from ethtool's output."""
    found, name, key = {}, None, None
    for line in lines:
        if line.startswith("== "):
            name, key = line[3:].strip(), None
            found[name] = {}
            continue
        if name is None:
            continue
        here = found[name]
        label, sep, value = line.strip().partition(":")
        if sep and not re.fullmatch(r"\s*[\d.]+[GM]?[Bb]ase.*", label, re.I):
            key = label.strip().lower()
            if key == "speed":
                here["speed"] = parse_media(value)[0] or (_int(value.strip()) if value.strip().isdigit() else None)
            elif key == "duplex":
                v = value.strip().lower()
                here["duplex"] = v if v in ("full", "half") else ""
            elif key == "auto-negotiation":
                here["autoneg"] = value.strip().lower() == "on"
            value = value if key in ("advertised link modes", "link partner advertised link modes") else ""
        if key == "advertised link modes":
            here["best"] = max(_modes(value if sep else line) + [here.get("best") or 0]) or None
        elif key == "link partner advertised link modes":
            here["partner_best"] = max(_modes(value if sep else line) + [here.get("partner_best") or 0]) or None
    return found


def parse_ports(ether_lines, ethtool_lines=()) -> list:
    """The wired ports with link, from a device's @@ether and @@ethtool sections."""
    tool = parse_ethtool(ethtool_lines)
    ports = []
    for line in ether_lines:
        f = line.split()
        if len(f) < 7 or f[0] != "ether" or _NOT_PORTS.search(f[1]):
            continue
        name, speed, duplex, carrier, changes, crc = f[1], _int(f[2]), f[3], f[4], _int(f[5]), _int(f[6])
        t = tool.get(name, {})
        speed = t.get("speed") or speed
        if carrier != "1" or not speed or speed <= 0 or speed >= 400000:  # down, or not a port with a speed
            continue
        port = _port(name, speed, t.get("duplex") or (duplex if duplex in ("full", "half") else ""),
                     t.get("autoneg"), t.get("best"), "device")
        if t.get("partner_best"):
            port["partner"] = {"who": "neighbor", "name": "", "port": "", "speed": speed, "duplex": port["duplex"],
                               "autoneg": True, "best": t["partner_best"]}
        port["drops"] = max(0, (changes - 1) // 2) if changes is not None else None
        port["crc"] = crc
        ports.append(port)
    return ports


def from_lldpcli(values: dict) -> dict | None:
    """A neighbour's port from lldpcli -f keyvalue's keys under lldp.<interface>. (port.* ...),
    without that prefix; None when it gave nothing of its link."""
    current = next((v for k, v in values.items() if k.endswith("auto-negotiation.current")), "")
    speed = _mode_speed(current)
    low = current.lower()
    duplex = ("full" if "full duplex" in low or re.search(r"\dFD\b|base\w*FD\b", current, re.I) else
              "half" if "half duplex" in low or re.search(r"base\w*HD\b", current, re.I) else "")
    if not speed and not duplex:
        return None
    enabled = values.get("port.auto-negotiation.enabled")
    autoneg = None if enabled is None else enabled == "yes"
    best = None
    for k, v in values.items():
        m = re.search(r"auto-negotiation\.(?:advertised\.)?([^.]*[Bb]ase[^.]*)\.(hd|fd)$", k, re.I)
        if m and v == "yes":
            best = max(best or 0, _mode_speed(m.group(1)) or 0) or None
    return _port(values.get("port.descr", "") or values.get("port.ifname", ""), speed, duplex, autoneg,
                 best if autoneg else None, "neighbor")


def device_reading(ports: list, owner: str = "", partners: dict | None = None) -> dict | None:
    """A device's reading from its own ports: the main one is the port with the address it was
    logged in to, else its only one with link. partners: {port name: the neighbour's port there}."""
    if not ports:
        return None
    for p in ports:
        other = (partners or {}).get(p["port"])
        if other:
            p["partner"] = {**other, "who": "neighbor", "best": other.get("best") or (p["partner"] or {}).get("best")}
    names = [p["port"] for p in ports]
    main = names.index(owner) if owner in names else 0 if len(ports) == 1 else None
    return _reading("device", ports, main)


def single(port: dict | None) -> dict | None:
    return _reading(port["source"], [port]) if port else None


def keep(d, reading: dict | None, remember: bool = False) -> None:
    """Put a reading on the device unless it has a better one (by source); remember: keep it for
    the rest of the run too (read by logging in), for core.diagnose to give back."""
    if not reading:
        return
    old = d.health.get("ethernet")
    if old and RANK.get(old["source"], 0) > RANK.get(reading["source"], 0):
        return
    d.health["ethernet"] = reading
    if remember:
        macs = util.device_macs(d)
        if macs:
            with _LOCK:
                for m in macs:
                    READINGS[m] = reading


def apply(d) -> None:
    """Give a device found again (a new scan) the reading taken by logging in this run."""
    with _LOCK:
        reading = next((READINGS[m] for m in util.device_macs(d) if m in READINGS), None)
    if reading is not None:
        keep(d, reading)


def reading_of(d) -> dict | None:
    return (getattr(d, "health", None) or {}).get("ethernet") or None


# ---------------------------------------------------------------------------
# What's wrong with a link
# ---------------------------------------------------------------------------

DROPS_NOTE, DROPS_WARN = 3, 20  # link drops since it booted
CRC_WARN = 100  # CRC errors since it booted: any is a note, this many a warning

STATUS_LABELS = {
    "ETH-DOWNSHIFT": N_("Ethernet below its speed"), "ETH-SLOW": N_("10 Mb/s Ethernet"),
    "ETH-DUPLEX-MISMATCH": N_("Duplex mismatch"), "ETH-HALF-DUPLEX": N_("Half duplex"),
    "ETH-AUTONEG-OFF": N_("Auto-negotiation off"), "ETH-LINK-DROPS": N_("Ethernet link drops"),
    "ETH-CRC": N_("CRC errors"),
}

ADVICE = {
    "ETH-DOWNSHIFT": N_("Gigabit needs all four pairs of the cable and 100 Mb/s only two, so a link that falls back "
                        "to 100 Mb/s usually has a broken pair, a bad crimp or jack, or a cable that's too long: "
                        "re-terminate or replace it, or try another port."),
    "ETH-SLOW": N_("Almost nothing runs at 10 Mb/s on purpose: check the cable and both ports, and that neither end "
                   "is set to a fixed speed."),
    "ETH-DUPLEX-MISMATCH": N_("The ends disagree on duplex, which loses packets under load: set both to "
                              "auto-negotiate, or both to the same fixed speed and duplex."),
    "ETH-HALF-DUPLEX": N_("Half duplex usually means one end is set to a fixed speed while the other "
                          "auto-negotiates, or there's a hub in between: set both ends to auto."),
    "ETH-AUTONEG-OFF": N_("If the other end auto-negotiates, it falls back to half duplex: set both ends the same."),
    "ETH-LINK-DROPS": N_("A link that keeps dropping points to a loose or damaged cable or connector, a failing "
                         "port, or power (PoE) trouble; restarts of the switch count too."),
    "ETH-CRC": N_("CRC errors are frames damaged on the wire: a bad cable or connector, interference, or a "
                  "speed/duplex mismatch."),
}


def speed_text(speed) -> str:
    if not speed:
        return ""
    if speed >= 1000:
        g = speed / 1000
        return f"{g:g}G"
    return f"{speed}M"


def _mbps(speed) -> str:
    return tr("{speed} Gb/s", speed=f"{speed / 1000:g}") if speed >= 1000 else tr("{speed} Mb/s", speed=speed)


def _duplex_word(duplex: str, english: bool = False) -> str:
    return util.shown({"full": N_("full"), "half": N_("half")}[duplex], english) if duplex else ""


def port_findings(p: dict) -> list:
    """[(level, tag, text)] for one port, the text naming what was seen (without the advice)."""
    out = []
    speed, duplex, best, partner = p.get("speed"), p.get("duplex"), p.get("best"), p.get("partner") or {}
    other_best = partner.get("best")
    if speed and speed < 1000 and p.get("autoneg") is not False and (best or 0) >= 1000:
        if other_best and other_best >= 1000:
            out.append(("warn", "ETH-DOWNSHIFT", tr("both ends advertise {best} but the link runs at {speed}",
                                                    best=_mbps(min(best, other_best)), speed=_mbps(speed))))
        elif not other_best:
            out.append(("warn", "ETH-DOWNSHIFT", tr("it advertises {best} but the link runs at {speed}: unless the "
                                                    "other end is a {speed} port, the cable is suspect",
                                                    best=_mbps(best), speed=_mbps(speed))))
    if speed == 10 and not out:
        out.append(("warn", "ETH-SLOW", _("the link runs at only 10 Mb/s")))
    if duplex and partner.get("duplex") and partner["duplex"] != duplex:
        out.append(("warn", "ETH-DUPLEX-MISMATCH", tr("its port is at {here} duplex and {other} at {there}",
                                                      here=_duplex_word(duplex), other=partner_name(partner),
                                                      there=_duplex_word(partner["duplex"]))))
    elif duplex == "half":
        out.append(("warn", "ETH-HALF-DUPLEX", _("the link runs at half duplex")))
    if p.get("autoneg") is False:
        out.append(("note", "ETH-AUTONEG-OFF", _("auto-negotiation is off on its port")))
    drops = p.get("drops") or 0
    if drops >= DROPS_NOTE:
        out.append(("warn" if drops >= DROPS_WARN else "note", "ETH-LINK-DROPS",
                    tr("the link went down {count} times since it started", count=drops)))
    crc = p.get("crc") or 0
    if crc:
        out.append(("warn" if crc >= CRC_WARN else "note", "ETH-CRC",
                    tr("{count} CRC errors since it started", count=crc)))
    return out


def partner_name(partner: dict) -> str:
    if partner.get("who") == "computer":
        return tr("this computer's {interface}", interface=partner.get("port") or "?")
    if partner.get("name") and partner.get("port"):
        return tr("{device}'s port {port}", device=partner["name"], port=partner["port"])
    return _("the other end")


def issues(d) -> list:
    """Diagnostics from its reading (core.diagnose adds them): one per kind of finding, naming its
    ports when it has several."""
    reading = reading_of(d)
    if not reading:
        return []
    many = len(reading["ports"]) > 1
    by_tag = {}
    for p in reading["ports"]:
        for level, tag, text in port_findings(p):
            item = by_tag.setdefault(tag, [level, []])
            item[0] = "warn" if "warn" in (item[0], level) else level
            item[1].append(tr("{port}: {finding}", port=p["port"], finding=text) if many and p["port"] else text)
    return [(level, tag, i18n.sentences(tr("{what}: {findings}.", what=_(STATUS_LABELS[tag]),
                                           findings="; ".join(texts)), util.shown(ADVICE[tag])))
            for tag, (level, texts) in by_tag.items()]


# ---------------------------------------------------------------------------
# The column, Details and exports
# ---------------------------------------------------------------------------

def _port_cell(p: dict, english: bool) -> str:
    if p.get("speed"):
        return " ".join(x for x in (speed_text(p["speed"]), _duplex_word(p.get("duplex", ""), english)) if x)
    if p.get("duplex"):
        return util.shown(N_("{duplex} duplex"), english, duplex=_duplex_word(p["duplex"], english))
    return ""


def cell(d, english: bool = False) -> str:
    """The Ethernet column: "1G full", "100M full ⚠" (something looks wrong), "" when unknown. A
    device with several ports and none known to be its own uplink shows its first port in trouble
    (else its first) and how many more it has: "eth3 100M +4 ⚠"."""
    reading = reading_of(d)
    if not reading or not reading["ports"]:
        return ""
    ports, main = reading["ports"], reading.get("main")
    if main is not None and main < len(ports):
        text = _port_cell(ports[main], english)
    else:  # the first port in trouble, else the first, and how many more
        first = next((p for p in ports if any(level == "warn" for level, _t, _x in port_findings(p))), ports[0])
        text = f"{first['port']} {speed_text(first['speed'])}".strip() + (f" +{len(ports) - 1}" if len(ports) > 1 else "")
    warn = any(level == "warn" for p in ports for level, _tag, _text in port_findings(p))
    return f"{text} ⚠" if warn and text else text



def sort_key(d) -> tuple | None:
    """What the Ethernet column sorts by (records.sort_value): the shown port's speed, then half
    duplex before full and a link in trouble (⚠) before a sound one, so the slowest and worst come
    first. None when nothing told its link, which goes last."""
    reading = reading_of(d)
    if not reading or not reading["ports"]:
        return None
    ports, main = reading["ports"], reading.get("main")
    if main is not None and main < len(ports):
        shown = ports[main]
    else:
        shown = next((p for p in ports if any(level == "warn" for level, _t, _x in port_findings(p))), ports[0])
    warn = any(level == "warn" for p in ports for level, _tag, _text in port_findings(p))
    return (shown.get("speed") or 0, 0 if shown.get("duplex") == "half" else 1, 0 if warn else 1)

SOURCE_TEXT = {
    "device": N_("read from the device itself"),
    "neighbor": N_("announced over LLDP to a device OpenDisco logged in to"),
    "lldp": N_("announced over LLDP"),
    "cdp": N_("announced over CDP (duplex only)"),
    "wire": N_("this computer's own port, wired straight to it"),
}


def port_text(p: dict, counters: bool = True) -> str:
    """One port in a line: "1 Gb/s full duplex, auto-negotiated (advertises up to 1 Gb/s)"."""
    parts = []
    if p.get("speed"):
        parts.append(_mbps(p["speed"]))
    if p.get("duplex"):
        parts.append(tr("{duplex} duplex", duplex=_duplex_word(p["duplex"])))
    head = " ".join(parts) or _("speed unknown")
    extra = []
    if p.get("autoneg") is True:
        extra.append(_("auto-negotiated") + (" " + tr("(advertises up to {best})", best=_mbps(p["best"]))
                                             if p.get("best") else ""))
    elif p.get("autoneg") is False:
        extra.append(_("fixed (auto-negotiation off)"))
    partner = p.get("partner") or {}
    if partner.get("speed") or partner.get("duplex"):
        extra.append(tr("{other}: {link}", other=partner_name(partner),
                        link=port_text({**partner, "partner": None, "autoneg": None}, False)))
    elif partner.get("best"):
        extra.append(tr("the other end advertises up to {best}", best=_mbps(partner["best"])))
    if counters and (p.get("drops"), p.get("crc")) == (0, 0):
        extra.append(_("no link drops or CRC errors"))
    elif counters:
        if p.get("drops") is not None:
            extra.append(tr("{count} link drops", count=p["drops"]))
        if p.get("crc") is not None:
            extra.append(tr("{count} CRC errors", count=p["crc"]))
    return ", ".join([head] + extra)


def detail_rows(d) -> list:
    """[(label, text)] for Details' Ethernet rows, in the app's language."""
    reading = reading_of(d)
    if not reading:
        return []
    rows = []
    for n, p in enumerate(reading["ports"]):
        name = f"{p['port']}: " if p.get("port") and len(reading["ports"]) > 1 else ""
        rows.append((_("Ethernet") if n == 0 else "", name + port_text(p)))
    rows.append(("", core_source(reading)))
    return rows


def core_source(reading: dict) -> str:
    when = time.strftime("%H:%M", time.localtime(reading.get("at") or time.time()))
    return tr("({source}, {time})", source=_(SOURCE_TEXT.get(reading["source"], reading["source"])), time=when)


def to_dict(d) -> dict:
    """The JSON export's part (None when nothing told the device's link)."""
    reading = reading_of(d)
    if not reading:
        return {"ethernet": None}
    return {"ethernet": {"source": reading["source"], "main_port": reading.get("main"),
                         "ports": [{k: v for k, v in p.items()} for p in reading["ports"]],
                         "read_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(reading["at"]))}}


def local_notes(links, media=None) -> list:
    """Scan notes on this computer's own wired ports with link: a slow or half-duplex one is the
    cheapest bad-cable check there is. media: core.link_media."""
    notes = []
    for link in links:
        if getattr(link, "wireless", False) or not getattr(link, "active", True) or media is None:
            continue
        speed, duplex = parse_media(media(link.name))
        if duplex == "half":
            notes.append(("warn", tr("This computer's {interface} is linked at half duplex: set it and the switch "
                                     "port to auto, and check for a hub in between.", interface=link.name)))
        elif speed == 10:
            notes.append(("warn", tr("This computer's {interface} is linked at only 10 Mb/s: check the cable and "
                                     "the switch port.", interface=link.name)))
        elif speed == 100:
            notes.append(("note", tr("This computer's {interface} is linked at 100 Mb/s. If it and the switch are "
                                     "both gigabit, the cable or a jack is likely bad (gigabit needs all four "
                                     "pairs).", interface=link.name)))
    return notes
