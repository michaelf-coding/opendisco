"""Sorting the device list by a column (records.sort_tree): addresses and MACs as numbers, numbers
in text as numbers, blanks last, devices found through another kept under it.

    python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, records  # noqa: E402


def device(key, ip="", mac=None, name="", parent=None, **kw):
    d = core.Device(key=key, mac=mac, ips=[ip] if ip else [], info={"hostname": name} if name else {}, **kw)
    if parent:
        d.found_by = {"key": parent, "ip": "", "how": "ssh"}
    return d


def keys(rows):
    return [(d.key, depth) for d, depth in rows]


class SortTree(unittest.TestCase):
    def test_ip_numeric(self):
        devs = [device("a", "192.168.1.100"), device("b", "192.168.1.9"), device("c", "10.0.0.2"), device("d")]
        rows = records.sort_tree(records.filter_tree(devs, ""), "ip")
        self.assertEqual([k for k, _ in keys(rows)], ["c", "b", "a", "d"])
        rows = records.sort_tree(records.filter_tree(devs, ""), "ip", descending=True)
        self.assertEqual([k for k, _ in keys(rows)], ["a", "b", "c", "d"])  # no IP stays last

    def test_mac_numeric(self):
        devs = [device("a", mac="0a:00:00:00:00:01"), device("b", mac="09:ff:ff:ff:ff:ff"),
                device("c", mac="FC:EC:DA:00:00:00")]
        rows = records.sort_tree(records.filter_tree(devs, ""), "mac")
        self.assertEqual([k for k, _ in keys(rows)], ["b", "a", "c"])

    def test_natural_text(self):
        self.assertLess(records._natural("8.7.4"), records._natural("8.7.11"))
        self.assertLess(records._natural("AP 2"), records._natural("ap 10"))

    def test_children_stay_under_parent(self):
        devs = [device("p1", "10.0.0.5", name="zeta"), device("p2", "10.0.0.6", name="alpha"),
                device("c1", "192.168.5.3", name="yy", parent="p1"),
                device("c2", "192.168.5.2", name="bb", parent="p1")]
        rows = records.sort_tree(records.filter_tree(devs, ""), "name")
        self.assertEqual(keys(rows), [("p2", 0), ("p1", 0), ("c2", 1), ("c1", 1)])
        rows = records.sort_tree(records.filter_tree(devs, ""), "name", descending=True)
        self.assertEqual(keys(rows), [("p1", 0), ("c1", 1), ("c2", 1), ("p2", 0)])

    def test_ethernet_by_speed(self):
        from opendisco import ethlink

        def wired(key, speed, duplex="full"):
            d = device(key, "10.0.0.1")
            ethlink.keep(d, ethlink.single(ethlink._port("eth0", speed, duplex, source="lldp")))
            return d

        devs = [wired("gig", 1000), device("none"), wired("fast", 100), wired("half", 100, "half")]
        rows = records.sort_tree(records.filter_tree(devs, ""), "ethernet")
        self.assertEqual([k for k, _ in keys(rows)], ["half", "fast", "gig", "none"])  # unknown last
        rows = records.sort_tree(records.filter_tree(devs, ""), "ethernet", descending=True)
        self.assertEqual([k for k, _ in keys(rows)], ["gig", "fast", "half", "none"])

    def test_every_column_sorts(self):
        devs = [device("a", "10.0.0.1", mac="00:00:00:00:00:01"), device("b")]
        for column in [c.lower() for c in core.EXPORT_COLUMNS]:
            for descending in (False, True):
                rows = records.sort_tree(records.filter_tree(devs, ""), column, descending)
                self.assertEqual(sorted(k for k, _ in keys(rows)), ["a", "b"], column)


if __name__ == "__main__":
    unittest.main()
