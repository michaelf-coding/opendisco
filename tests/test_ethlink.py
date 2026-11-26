"""Ethernet link speed and duplex (ethlink): reading LLDP/CDP, a device's own ports, lldpcli's
neighbours and this computer's port, and flagging links that look like a bad cable."""
import struct
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, ethlink  # noqa: E402


def lldp_tlv(kind: int, value: bytes) -> bytes:
    return struct.pack(">H", (kind << 9) | len(value)) + value


def mac_phy(autoneg: int, advertised: int, mau: int) -> bytes:
    return lldp_tlv(127, b"\x00\x12\x0f\x01" + bytes([autoneg]) + struct.pack(">HH", advertised, mau))


ALL_UP_TO_GIGABIT = 0x6C01  # 10BASE-T HD/FD, 100BASE-TX HD/FD, 1000BASE-T FD


class Dev:
    def __init__(self, mac="00:00:5e:00:53:01"):
        self.mac, self.health = mac, {}


class LldpTest(unittest.TestCase):
    def test_mac_phy_tlv(self):
        frame = lldp_tlv(2, b"\x05eth0") + mac_phy(3, ALL_UP_TO_GIGABIT, 16) + lldp_tlv(0, b"")
        info = core.parse_lldp(frame)
        self.assertEqual(info["mac_phy"], {"autoneg": 3, "advertised": ALL_UP_TO_GIGABIT, "mau": 16})
        port = ethlink.from_lldp(info)
        self.assertEqual((port["speed"], port["duplex"], port["autoneg"], port["best"]), (100, "full", True, 1000))
        self.assertEqual(port["port"], "eth0")

    def test_gigabit_full(self):
        port = ethlink.from_lldp({"mac_phy": {"autoneg": 3, "advertised": ALL_UP_TO_GIGABIT, "mau": 30}})
        self.assertEqual((port["speed"], port["duplex"]), (1000, "full"))
        self.assertEqual(ethlink.port_findings(port), [])

    def test_fixed_speed(self):
        port = ethlink.from_lldp({"mac_phy": {"autoneg": 1, "advertised": 0, "mau": 15}})
        self.assertEqual((port["speed"], port["duplex"], port["autoneg"], port["best"]), (100, "half", False, None))
        tags = [tag for _, tag, _ in ethlink.port_findings(port)]
        self.assertEqual(tags, ["ETH-HALF-DUPLEX", "ETH-AUTONEG-OFF"])

    def test_cdp_duplex(self):
        data = b"\x02\xb4\x00\x00" + struct.pack(">HH", 0x0B, 5) + b"\x00"
        info = core.parse_cdp(data)
        self.assertEqual(info["duplex"], "half")
        self.assertEqual(ethlink.from_lldp(info)["source"], "cdp")

    def test_nothing_said(self):
        self.assertIsNone(ethlink.from_lldp({"system": "switch"}))


class MediaTest(unittest.TestCase):
    def test_platforms(self):
        self.assertEqual(ethlink.parse_media("1000 Mb/s full-duplex"), (1000, "full"))
        self.assertEqual(ethlink.parse_media("100baseTX full-duplex"), (100, "full"))
        self.assertEqual(ethlink.parse_media("1000baseT full-duplex,flow-control"), (1000, "full"))
        self.assertEqual(ethlink.parse_media("1 Gbps full-duplex"), (1000, "full"))
        self.assertEqual(ethlink.parse_media("2.5 Gbps"), (2500, ""))
        self.assertEqual(ethlink.parse_media("10 Mb/s half-duplex"), (10, "half"))
        self.assertEqual(ethlink.parse_media(""), (None, ""))

    def test_local_notes(self):
        link = core.Link("eth0", "Ethernet", False, active=True)
        media = {"eth0": "100 Mb/s full-duplex"}
        notes = ethlink.local_notes([link], media.get)
        self.assertEqual([level for level, _ in notes], ["note"])
        media["eth0"] = "1000 Mb/s half-duplex"
        self.assertEqual([level for level, _ in ethlink.local_notes([link], media.get)], ["warn"])
        media["eth0"] = "1000 Mb/s full-duplex"
        self.assertEqual(ethlink.local_notes([link], media.get), [])


ETHTOOL = """== eth0
Settings for eth0:
\tSupported link modes:   10baseT/Half 10baseT/Full
\t                        100baseT/Half 100baseT/Full
\t                        1000baseT/Full
\tAdvertised link modes:  10baseT/Half 10baseT/Full
\t                        100baseT/Half 100baseT/Full
\t                        1000baseT/Full
\tLink partner advertised link modes:  10baseT/Half 10baseT/Full
\t                                     100baseT/Half 100baseT/Full
\t                                     1000baseT/Full
\tSpeed: 100Mb/s
\tDuplex: Full
\tAuto-negotiation: on
\tLink detected: yes
== eth1
Settings for eth1:
\tAdvertised link modes:  10baseT/Half 10baseT/Full
\t                        100baseT/Half 100baseT/Full
\tSpeed: 100Mb/s
\tDuplex: Full
\tAuto-negotiation: on
""".splitlines()

ETHER = ["ether eth0 100 full 1 41 1520", "ether eth1 100 full 1 1 0", "ether eth2 - - 0 0 0",
         "ether br0 - - 1 1 0", "ether lo - - 1 0 0", "ether eth0.10 100 full 1 1 0", "ether ath0 - - 1 3 0"]


class PortsTest(unittest.TestCase):
    def test_ethtool(self):
        found = ethlink.parse_ethtool(ETHTOOL)
        self.assertEqual(found["eth0"], {"best": 1000, "partner_best": 1000, "speed": 100, "duplex": "full",
                                         "autoneg": True})
        self.assertEqual(found["eth1"]["best"], 100)

    def test_ports(self):
        ports = ethlink.parse_ports(ETHER, ETHTOOL)
        self.assertEqual([p["port"] for p in ports], ["eth0", "eth1"])
        eth0, eth1 = ports
        self.assertEqual((eth0["drops"], eth0["crc"]), (20, 1520))
        tags = {tag: level for level, tag, _ in ethlink.port_findings(eth0)}
        self.assertEqual(tags, {"ETH-DOWNSHIFT": "warn", "ETH-LINK-DROPS": "warn", "ETH-CRC": "warn"})
        self.assertEqual(ethlink.port_findings(eth1), [])  # a 100 Mb/s port, and it says so

    def test_without_ethtool(self):
        ports = ethlink.parse_ports(["ether eth0 1000 full 1 3 0"])
        self.assertEqual((ports[0]["speed"], ports[0]["duplex"], ports[0]["best"]), (1000, "full", None))
        self.assertEqual(ports[0]["drops"], 1)

    def test_device_reading_main_port(self):
        d = Dev()
        ethlink.keep(d, ethlink.device_reading(ethlink.parse_ports(ETHER, ETHTOOL), "eth1"))
        self.assertEqual(ethlink.cell(d), "100M full \u26a0")  # eth0 is in trouble: any port flags it
        d = Dev()
        ethlink.keep(d, ethlink.device_reading(ethlink.parse_ports(ETHER, ETHTOOL), "br0"))
        self.assertEqual(ethlink.cell(d), "eth0 100M +1 ⚠")
        tags = [tag for _, tag, _ in ethlink.issues(d)]
        self.assertEqual(tags, ["ETH-DOWNSHIFT", "ETH-LINK-DROPS", "ETH-CRC"])
        self.assertIn("eth0:", ethlink.issues(d)[0][2])


LLDPCLI = """lldp.eth0.via=LLDP
lldp.eth0.rid=1
lldp.eth0.chassis.mac=00:00:5e:00:53:aa
lldp.eth0.chassis.name=switch
lldp.eth0.port.ifname=0/7
lldp.eth0.port.descr=Port 7
lldp.eth0.port.auto-negotiation.supported=yes
lldp.eth0.port.auto-negotiation.enabled=yes
lldp.eth0.port.auto-negotiation.10Base-T.hd=yes
lldp.eth0.port.auto-negotiation.10Base-T.fd=yes
lldp.eth0.port.auto-negotiation.100Base-TX.hd=yes
lldp.eth0.port.auto-negotiation.100Base-TX.fd=yes
lldp.eth0.port.auto-negotiation.1000Base-T.hd=no
lldp.eth0.port.auto-negotiation.1000Base-T.fd=yes
lldp.eth0.port.auto-negotiation.current=100BaseTXFD - 2 pair category 5 UTP, full duplex mode""".splitlines()


class LldpcliTest(unittest.TestCase):
    def test_neighbor_port(self):
        from opendisco import devicetools
        (s,) = devicetools._lldp_sightings(LLDPCLI)
        self.assertEqual((s.ether["speed"], s.ether["duplex"], s.ether["autoneg"], s.ether["best"]),
                         (100, "full", True, 1000))
        self.assertEqual(s.ether["port"], "Port 7")

    def test_scan_text(self):
        from opendisco import devicetools
        text = "\n".join(["@@arp", "IP address HW type Flags HW address Mask Device", "@@lldp", *LLDPCLI,
                          "@@self", "radio", "link eth0 00:00:5e:00:53:01",
                          "2: eth0    inet 192.0.2.20/24 brd 192.0.2.255", "@@ether", *ETHER, "@@ethtool", *ETHTOOL,
                          "@@end"])
        found = devicetools.parse_scan(text)
        self.assertEqual([p["port"] for p in found.ports], ["eth0", "eth1"])
        self.assertEqual(devicetools.parse_self(text, "192.0.2.20").port, "eth0")
        finder = core.Device("00:00:5e:00:53:01", mac="00:00:5e:00:53:01", ips=["192.0.2.20"])
        devicetools._own_ethernet(finder, found)
        reading = ethlink.reading_of(finder)
        self.assertEqual(reading["main"], 0)
        self.assertEqual(reading["ports"][0]["partner"]["name"], "switch")
        self.assertTrue(ethlink.cell(finder).endswith("⚠"))
        ethlink.READINGS.clear()

    def test_scan_command_is_valid_shell(self):
        from opendisco import devicetools
        command = devicetools.scan_command("")
        self.assertEqual(subprocess.run(["sh", "-n", "-c", command]).returncode, 0)


class FindingsTest(unittest.TestCase):
    def test_duplex_mismatch(self):
        port = ethlink._port("eth0", 100, "full", False, source="lldp")
        port["partner"] = {"who": "computer", "port": "eth1", "speed": 100, "duplex": "half"}
        tags = [tag for _, tag, _ in ethlink.port_findings(port)]
        self.assertEqual(tags, ["ETH-DUPLEX-MISMATCH", "ETH-AUTONEG-OFF"])

    def test_other_end_is_100(self):
        port = ethlink._port("eth0", 100, "full", True, 1000, "device")
        port["partner"] = {"who": "neighbor", "best": 100}
        self.assertEqual(ethlink.port_findings(port), [])

    def test_ten_megabit(self):
        port = ethlink._port("eth0", 10, "full", source="device")
        self.assertEqual([tag for _, tag, _ in ethlink.port_findings(port)], ["ETH-SLOW"])

    def test_better_source_wins(self):
        d = Dev()
        ethlink.keep(d, ethlink.single(ethlink._port("eth0", 1000, "full", source="device")))
        ethlink.keep(d, ethlink.single(ethlink._port("", 100, "full", source="wire")))
        self.assertEqual(ethlink.cell(d), "1G full")

    def test_row_matches_columns(self):
        d = core.Device("00:00:5e:00:53:01", mac="00:00:5e:00:53:01", ips=["192.0.2.20"])
        self.assertEqual(len(core.device_row(d)), len(core.EXPORT_COLUMNS))
        ethlink.keep(d, ethlink.single(ethlink._port("", 100, "half", source="cdp")))
        self.assertEqual(core.device_row(d, english=True)[core.EXPORT_COLUMNS.index("Ethernet")], "100M half ⚠")
        self.assertEqual(core.device_to_dict(d)["ethernet"]["ports"][0]["duplex"], "half")


if __name__ == "__main__":
    unittest.main()
