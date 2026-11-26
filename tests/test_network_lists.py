"""Which networks a scan names: the Site Report's "Networks" line (records.scanned_networks) and
the "Not on your subnet" notice (core.diagnose).

    python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, records  # noqa: E402

ETH = core.Iface("eth0", "192.0.2.5", 24, "Ethernet")
LINK_LOCAL = core.Iface("eth1", "169.254.10.20", 16)


def result(targets):
    opts = SimpleNamespace(targets=targets, vlan_ids=None, direct=False)
    return SimpleNamespace(ifaces=[ETH, LINK_LOCAL], opts=opts, probed=[], trunks=[])


class ScannedNetworks(unittest.TestCase):
    def test_target_equal_to_interface_network_listed_once(self):
        nets = records.scanned_networks(result(["192.0.2.0/24"]))
        self.assertEqual(nets, ["192.0.2.0/24 on eth0 (Ethernet)"])

    def test_other_targets_kept(self):
        nets = records.scanned_networks(result(["198.51.100.0/24", "192.0.2.7", "192.0.2.0/25"]))
        self.assertEqual(nets, ["192.0.2.0/24 on eth0 (Ethernet)", "198.51.100.0/24", "192.0.2.7", "192.0.2.0/25"])


class OffSubnetNotice(unittest.TestCase):
    def test_link_local_not_named_among_this_computers_subnets(self):
        inv = core.Inventory()
        d = core.Device(key="02:00:00:00:00:01", mac="02:00:00:00:00:01", ips=["203.0.113.10"], ubnt_packets=1,
                        info={"hostname": "Test AP"})
        inv.devices[d.key] = d
        core.diagnose(inv, [LINK_LOCAL, ETH], [], core.parse_args([]))
        notes = [msg for _, code, msg in d.issues if code == "OFF-SUBNET"]
        self.assertEqual(len(notes), 1)
        self.assertIn("192.0.2.0/24", notes[0])
        self.assertNotIn("169.254", notes[0])


if __name__ == "__main__":
    unittest.main()
