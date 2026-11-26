"""Scan notes (core.Scanner.finish_notes): the "every discovery broadcast failed" note.

    python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core  # noqa: E402


def scanner(answered: bool):
    """A Scanner whose broadcasts all failed, with or without a device that answered discovery."""
    sc = core.Scanner.__new__(core.Scanner)  # no sockets: only what finish_notes reads
    sc.opts = SimpleNamespace(listen=False)
    sc.inv = core.Inventory()
    sc.notes = []
    sc.bcast_ok = 0
    sc.bcast_errors = {51: "Network is unreachable"}
    d = core.Device(key="02:00:00:00:00:01", mac="02:00:00:00:00:01", ips=["192.0.2.10"])
    if answered:
        d.ubnt_packets = 1
    sc.inv.devices[d.key] = d
    return sc


class BroadcastFailedNote(unittest.TestCase):
    def test_note_when_nothing_answered(self):
        sc = scanner(answered=False)
        sc.finish_notes()
        self.assertEqual(len(sc.notes), 1)
        self.assertIn("Network is unreachable", sc.notes[0][1])

    def test_no_note_when_a_device_answered(self):
        sc = scanner(answered=True)
        sc.finish_notes()
        self.assertEqual(sc.notes, [])


if __name__ == "__main__":
    unittest.main()
