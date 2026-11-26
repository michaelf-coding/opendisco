"""A phone keeps its own page object in app.page (phone.py puts it there); the desktops' device
page must not be mistaken for it, or the other way round. This builds the whole app as a phone
does, with Toga's dummy backend (nothing is drawn), gives it a phone's app.page, starts the demo
network, selects a device and reads its Details and Packets.

It runs the app in a process of its own, so nothing the app sets up (its language, its data
folder, the demo network's stand-ins) reaches the other tests. Skipped where Toga and its dummy
backend aren't installed.

    python3 -m unittest discover -s tests -v
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"

CHILD = r"""
import json, os, sys
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
try:
    import toga, toga_dummy  # noqa: F401
except ImportError:
    print(json.dumps({"skip": "Toga and its dummy backend aren't installed"}))
    sys.exit(0)
from opendisco import core, terms
capabilities = core.capabilities
core.capabilities = lambda: {**capabilities(), "platform": "testphone", "mobile": True, "aliases": False,
                             "listen": False}
from opendisco import app as appmod
appmod.OpenDiscoApp._launch_checks = lambda self: None  # nothing on the network
terms.agreed = lambda folder: True
app = appmod.main()
out = {"mobile": app.caps["mobile"], "device_page": app.device_page is None,
       "tabs": [tab.text for tab in app.tabs.content]}
app.page = SimpleNamespace(key=None, show=lambda *args: None)  # as phone.py keeps a phone's own page there

async def run():
    await app._show_demo()  # (a scan's start clears what the last device showed, then lists the devices)
    out["rows"] = len(app.table.data)
    app.table._impl.simulate_selection(4)
    app.on_select(app.table)
    selected = app._selected_device()
    out["selected"] = selected.name
    out["details"] = app.details.value.splitlines()[0]
    out["packets"] = app.packets.value.splitlines()[0]
    out["details has"] = [word in app.details.value for word in (selected.mac, "Firmware", "Diagnostics")]
    app._show_details(selected, front=True)
    out["front"] = app.tabs.current_tab.text
    app._clear_device()
    out["cleared"] = [app.details.value, app.packets.value]
    app._refresh_device()
    app._page_tick()
    out["page is the phone's"] = hasattr(app.page, "key")
    # the Log emptied by a scan's start: the device page's lines that stay true are written again
    out["log as it is"] = app.log.value.splitlines()[:2]
    app.page_lasting = ["A line of the device page's that stays true.", "And another."]
    app.table._impl.simulate_selection(None)  # (the dummy table keeps the row it was told, list emptied or not)
    await app._show_demo()
    out["log emptied again"] = app.log.value.splitlines()[:4]

app.loop.run_until_complete(run())
print(json.dumps(out))
"""


class PhoneStylePage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory(prefix="opendisco-test-") as home:
            env = {**os.environ, "TOGA_BACKEND": "toga_dummy", "HOME": home, "XDG_DATA_HOME": f"{home}/data",
                   "XDG_CONFIG_HOME": f"{home}/config", "XDG_CACHE_HOME": f"{home}/cache", "LANG": "C", "LC_ALL": "C",
                   "LANGUAGE": "en"}
            done = subprocess.run([sys.executable, "-c", CHILD, str(SRC)], env=env, capture_output=True, text=True,
                                  timeout=120)
        cls.failed = done.returncode != 0
        cls.said = done.stderr[-2000:]
        lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
        cls.out = json.loads(lines[-1]) if lines else {}
        if cls.out.get("skip"):
            raise unittest.SkipTest(cls.out["skip"])

    def test_the_app_runs_as_a_phone(self):
        self.assertFalse(self.failed, self.said)
        self.assertTrue(self.out["mobile"])
        self.assertEqual(self.out["tabs"][:2], ["Details", "Packets"])

    def test_a_phone_has_no_desktop_device_page(self):
        self.assertTrue(self.out["device_page"])  # (app.device_page is None)
        self.assertTrue(self.out["page is the phone's"])  # and app.page is still the phone's own

    def test_the_demo_starts_and_lists_its_devices(self):
        self.assertFalse(self.failed, self.said)
        self.assertEqual(self.out["rows"], 10)

    def test_a_selected_device_shows_in_details_and_packets(self):
        self.assertEqual(self.out["selected"], "Tower1-Sector-South")
        self.assertTrue(self.out["details"].startswith("== 10.60.12.11  f4:92:bf:3c:41:22  Rocket Prism 5AC"))
        self.assertTrue(self.out["packets"].startswith("== Packets from 10.60.12.11"))
        self.assertEqual(self.out["details has"], [True, True, True])
        self.assertEqual(self.out["front"], "Details")

    def test_a_new_scan_clears_them(self):
        self.assertEqual(self.out["cleared"], ["", ""])

    def test_the_log_emptied_by_a_scan_says_the_device_page_s_lasting_lines_again(self):
        first, second = self.out["log as it is"]
        self.assertIn("Demo network", first)
        self.assertNotIn("device page", second)  # nothing kept: the scan's own lines follow
        emptied = self.out["log emptied again"]
        self.assertIn("Demo network", emptied[0])
        self.assertEqual(emptied[1:3], ["A line of the device page's that stays true.", "And another."])
        self.assertNotIn("stays true", emptied[3])  # once each


if __name__ == "__main__":
    unittest.main()
