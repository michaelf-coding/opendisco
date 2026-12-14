"""Apply with an automatic revert (devicetools.revert_command, write_config): the device keeps a
copy of the config it runs and a timer of its own, which the app stops once it reaches the device
again; otherwise the copy goes back and the device restarts. Run on the demo network's made-up
radio (demossh)."""
from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import demo, demossh, devicetools  # noqa: E402


class ApplyRevert(unittest.TestCase):
    def setUp(self):
        self.saved = demossh.NETWORK
        self.net = demo.network()
        demossh.NETWORK = self.net
        self.radio = next(g for g in self.net.gears.values() if g.is_default)
        self.folder = Path(tempfile.mkdtemp())
        self.login = demossh.Login(self.radio.ip, 22, "ubnt", "ubnt", f"ubnt-{self.radio.mac.replace(':', '')}",
                                   self.folder / "known_hosts")
        patcher = mock.patch.object(devicetools, "sshrun", demossh)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        demossh.NETWORK = self.saved

    def leftovers(self):
        return [name for name in self.radio.files if "opendisco-revert" in name]

    def test_applied_and_reached_again_stops_the_revert(self):
        text = devicetools._fetch(self.login, devicetools.AIROS_RUNNING)
        said = devicetools.write_config(self.login, text + "snmp.location=Site A\n", True)
        self.assertEqual(said, "Applied and saved to flash.")
        self.assertEqual(self.leftovers(), [])
        self.assertIn("snmp.location=Site A", devicetools._fetch(self.login, devicetools.AIROS_CONFIG))

    def test_unreached_device_goes_back_and_restarts(self):
        before = devicetools._fetch(self.login, devicetools.AIROS_RUNNING)
        command, _files = devicetools.revert_command("airos", "test01", after=1)
        self.assertIn("opendisco-armed", demossh.run(self.login, command).out)
        demossh.run(self.login, f"echo broken=1 > {devicetools.AIROS_CONFIG}")
        with mock.patch.object(self.radio, "go_down") as down:
            deadline = time.monotonic() + 8
            while not down.called and time.monotonic() < deadline:
                time.sleep(0.2)
        self.assertTrue(down.called, "the device restarts")
        self.assertEqual(devicetools._fetch(self.login, devicetools.AIROS_CONFIG), before)
        time.sleep(0.3)
        self.assertEqual(self.leftovers(), [])

    def test_nothing_to_go_back_to_arms_nothing(self):
        with mock.patch.dict(devicetools._REVERT_FROM, {"airos": "/tmp/no-such.cfg"}):
            command, _files = devicetools.revert_command("airos", "test02", after=1)
        self.assertNotIn("opendisco-armed", demossh.run(self.login, command).out)
        self.assertEqual(self.leftovers(), [])

    def test_edgeos_goes_back_to_its_boot_config(self):
        command, _files = devicetools.revert_command("edgeos", "test03")
        self.assertIn(f"[ -s {devicetools.EDGEOS_CONFIG} ]", command)
        self.assertIn(f"sudo -n cp /tmp/opendisco-revert-test03.cfg {devicetools.EDGEOS_CONFIG} && sudo -n /sbin/reboot",
                      command)
        self.assertIn(f"sleep {devicetools.REVERT_AFTER};", command)


if __name__ == "__main__":
    unittest.main()
