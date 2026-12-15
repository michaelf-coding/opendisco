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
        self.assertTrue(command.startswith("if sudo -n true"), "no revert without a restart it can do")

    def test_the_timer_outlasts_the_wait_for_the_outcome(self):
        self.assertGreaterEqual(devicetools.REVERT_AFTER, 300 + 240)

    def test_a_copy_that_differs_arms_nothing(self):
        command, _files = devicetools.revert_command("airos", "test04", after=1)
        command = command.replace("(umask 077; cp", "(umask 077; echo changed >>", 1).replace(
            f" {devicetools.AIROS_RUNNING} /tmp/opendisco-revert-test04.cfg)", " /tmp/opendisco-revert-test04.cfg)", 1)
        self.assertNotIn("opendisco-armed", demossh.run(self.login, command).out)
        self.assertEqual(self.leftovers(), [])

    def test_a_change_stops_a_timer_left_from_before(self):
        command, _files = devicetools.revert_command("airos", "test05", after=600)
        self.assertIn("opendisco-armed", demossh.run(self.login, command).out)
        devicetools.clear_reverts(self.login)
        self.assertEqual(self.leftovers(), [])

    def test_every_device_change_clears_first(self):
        class Cleared(Exception):
            pass

        changes = [lambda: devicetools.install_firmware(None, self.login, Path("x"), None),
                   lambda: devicetools.write_config(self.login, "x=1\n", True),
                   lambda: devicetools.write_edgeos(self.login, "x {\n}\n", True),
                   lambda: devicetools.reboot(self.login, None),
                   lambda: devicetools.change_edgeos_login(self.login, self.login, [])]
        with mock.patch.object(devicetools, "clear_reverts", side_effect=Cleared) as cleared:
            for n, change in enumerate(changes, 1):
                with self.assertRaises(Cleared):
                    change()
                self.assertEqual(cleared.call_count, n)

    def test_a_failure_after_arming_keeps_the_revert_and_says_so(self):
        text = devicetools._fetch(self.login, devicetools.AIROS_RUNNING)
        failure = devicetools.sshrun.SSHError("The device didn't accept the username and password.", "auth")
        with mock.patch.object(devicetools, "_run_staged", side_effect=failure):
            with self.assertRaises(devicetools.sshrun.SSHError) as caught:
                devicetools.write_config(self.login, text + "snmp.location=Site A\n", True)
        self.assertEqual(caught.exception.kind, "auth")
        self.assertIn("goes back by itself", str(caught.exception))
        self.assertTrue(self.leftovers(), "the timer stays armed: the app can't tell what the device runs")
        devicetools.clear_reverts(self.login)

    def test_a_marker_left_in_place_is_not_taken_as_stopped(self):
        command, files = devicetools.revert_command("airos", "test06", after=600)
        self.assertIn("opendisco-armed", demossh.run(self.login, command).out)
        real_run = demossh.run

        def keep_marker(login, cmd, *args, **kwargs):  # (an rm that can't remove it: another login's file)
            return real_run(login, cmd.replace(f"rm -f {' '.join(files)};", "true;"), *args, **kwargs)

        with mock.patch.object(demossh, "run", side_effect=keep_marker):
            self.assertFalse(devicetools._disarm_revert([self.login], files))
        self.assertTrue(devicetools._disarm_revert([self.login], files))
        self.assertEqual(self.leftovers(), [])


class EdgeLoginRevert(unittest.TestCase):
    """Changing an EdgeRouter's password: a revert armed as Apply's, stopped once the new one works."""

    def setUp(self):
        self.saved = demossh.NETWORK
        self.net = demo.network()
        demossh.NETWORK = self.net
        self.router = next(g for g in self.net.gears.values() if g.kind == "edgeos")
        self.folder = Path(tempfile.mkdtemp())
        known = demo.logins()[self.router.mac]
        user, password = known["user"], known["password"]
        self.login = demossh.Login(self.router.ip, 22, user, password,
                                   f"ubnt-{self.router.mac.replace(':', '')}", self.folder / "known_hosts")
        patcher = mock.patch.object(devicetools, "sshrun", demossh)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        demossh.NETWORK = self.saved

    def leftovers(self):
        return [name for name in self.router.files if "opendisco-revert" in name]

    def test_new_password_stops_the_revert_once_it_works(self):
        text = devicetools._fetch(self.login, devicetools.EDGEOS_CONFIG)
        new = demossh.Login(self.login.ip, 22, self.login.user, "New-Secret-2026!", self.login.alias,
                            self.login.known_hosts)
        steps = devicetools.edgeos_login(text, self.login.user, self.login.user, new.password)
        armed = []
        real_arm = devicetools._arm_revert

        def arm(*args, **kwargs):
            armed.append(real_arm(*args, **kwargs))
            return armed[-1]

        with mock.patch.object(devicetools, "_arm_revert", side_effect=arm):
            said = devicetools.change_edgeos_login(self.login, new, steps)
        self.assertEqual(len(armed), 1)
        self.assertIsNotNone(armed[0], "armed: the router keeps its boot config and can restart itself")
        self.assertNotIn("goes back by itself", said)
        self.assertEqual(self.leftovers(), [])
        demossh.check_login(new)

    def test_a_new_password_that_does_not_work_goes_back_by_itself(self):
        text = devicetools._fetch(self.login, devicetools.EDGEOS_CONFIG)
        new = demossh.Login(self.login.ip, 22, self.login.user, "New-Secret-2026!", self.login.alias,
                            self.login.known_hosts)
        steps = devicetools.edgeos_login(text, self.login.user, self.login.user, new.password)
        refused = demossh.SSHError("The device didn't accept the username and password.", "auth")
        with mock.patch.object(demossh, "check_login", side_effect=refused):
            with self.assertRaises(devicetools.ToolError) as caught:
                devicetools.change_edgeos_login(self.login, new, steps)
        self.assertIn("goes back by itself", str(caught.exception))
        self.assertTrue(self.leftovers(), "the timer stays armed")
        devicetools.clear_reverts(new)


if __name__ == "__main__":
    unittest.main()
