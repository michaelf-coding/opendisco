"""Login-failure limits (sshcommon.LIMITS), the config-apply polling order, the temporary-address
networks of Tunnel mode, and the default-login check's address scope. Made-up addresses only."""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from opendisco import core, credprobe, devicetools, records, sshcommon, tunnel  # noqa: E402
from opendisco.sshcommon import Login, Result, SSHError  # noqa: E402

STATE = ("@@addr\n1: lo    inet 127.0.0.1/8 scope host lo\n5: br0    inet 192.0.2.20/24 brd 192.0.2.255 scope "
         "global br0\n@@client\n198.51.100.99 50122 192.0.2.20 22\n@@route\n"
         "default via 192.0.2.1 dev br0\n192.0.2.0/24 dev br0 scope link\n")


class Limits(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        sshcommon._LIMITS_MEMORY.clear()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)
        sshcommon._LIMITS_MEMORY.clear()

    def login(self, ip="192.0.2.20", probe=False):
        return Login(ip, 22, "admin", "secret", ip, self.folder / "known_hosts", probe=probe)

    def fail(self, login, now):
        sshcommon.note_login_failed(login, now=now)

    def test_a_device_is_left_alone_after_its_limit_until_the_window_passes(self):
        per_device, _overall, window = sshcommon.LIMITS["user"]
        login = self.login()
        for n in range(per_device):
            sshcommon.check_login_allowed(login, now=1000 + n)
            self.fail(login, 1000 + n)
        with self.assertRaises(SSHError) as caught:
            sshcommon.check_login_allowed(login, now=1000 + per_device)
        self.assertEqual(caught.exception.kind, "limited")
        sshcommon.check_login_allowed(self.login("192.0.2.21"), now=1000 + per_device)  # another device
        sshcommon.check_login_allowed(login, now=1000 + per_device + window)  # the window passed

    def test_learning_the_mac_does_not_reset_the_count(self):
        per_device = sshcommon.LIMITS["user"][0]
        for n in range(per_device):
            self.fail(self.login(), 1000 + n)
        known = Login("192.0.2.20", 22, "admin", "secret", "ubnt-00112233aabb", self.folder / "known_hosts")
        with self.assertRaises(SSHError):
            sshcommon.check_login_allowed(known, now=1000 + per_device)

    def test_the_limits_survive_a_restart(self):
        per_device = sshcommon.LIMITS["user"][0]
        for n in range(per_device):
            self.fail(self.login(), 1000 + n)
        sshcommon._LIMITS_MEMORY.clear()  # (a new process reads the file)
        self.assertTrue((self.folder / sshcommon.LIMITS_FILE).exists())
        self.assertNotIn("192.0.2.20", (self.folder / sshcommon.LIMITS_FILE).read_text())
        with self.assertRaises(SSHError):
            sshcommon.check_login_allowed(self.login(), now=1000 + per_device)

    def test_deleting_the_file_while_the_app_is_open_changes_nothing(self):
        per_device = sshcommon.LIMITS["user"][0]
        for n in range(per_device):
            self.fail(self.login(), 1000 + n)
        (self.folder / sshcommon.LIMITS_FILE).unlink()
        with self.assertRaises(SSHError):
            sshcommon.check_login_allowed(self.login(), now=1000 + per_device)

    def test_all_devices_together_have_a_limit_too(self):
        _per, overall, _window = sshcommon.LIMITS["user"]
        for n in range(overall):
            self.fail(self.login(f"192.0.2.{n + 1}"), 1000 + n)
        with self.assertRaises(SSHError) as caught:
            sshcommon.check_login_allowed(self.login("192.0.2.200"), now=1000 + overall)
        self.assertEqual(caught.exception.kind, "limited")

    def test_a_login_that_works_clears_its_device_but_not_the_total(self):
        per_device, overall, _window = sshcommon.LIMITS["user"]
        login = self.login()
        for n in range(per_device - 1):
            self.fail(login, 1000 + n)
        sshcommon.note_login_worked(login)
        for n in range(per_device - 1):
            sshcommon.check_login_allowed(login, now=1100 + n)
            self.fail(login, 1100 + n)
        sshcommon.check_login_allowed(login, now=1200)  # the earlier ones no longer count for it
        for n in range(overall):
            self.fail(self.login(f"192.0.2.{n + 1}"), 1300 + n)
        with self.assertRaises(SSHError):
            sshcommon.check_login_allowed(self.login("192.0.2.250"), now=1400)

    def test_the_default_login_check_has_a_budget_of_its_own(self):
        per_device = sshcommon.LIMITS["probe"][0]
        probe = self.login(probe=True)
        for n in range(per_device):
            self.fail(probe, 1000 + n)
        with self.assertRaises(SSHError):
            sshcommon.check_login_allowed(probe, now=1000 + per_device)
        sshcommon.check_login_allowed(self.login(), now=1000 + per_device)  # the technician's own login

    def test_guarded_counts_a_rejection_once_and_refuses_before_sending(self):
        calls = []

        def run(login):
            calls.append(login.ip)
            raise SSHError("rejected", "auth")

        guarded = sshcommon.guarded(run)
        outer = sshcommon.guarded(lambda login: guarded(login))  # (check_login around run)
        per_device = sshcommon.LIMITS["user"][0]
        for _n in range(per_device):
            with self.assertRaises(SSHError):
                outer(self.login())
        self.assertEqual(len(calls), per_device)
        with self.assertRaises(SSHError) as caught:
            outer(self.login())
        self.assertEqual(caught.exception.kind, "limited")
        self.assertEqual(len(calls), per_device)  # nothing more was sent

    def test_sshrun_and_phonessh_are_guarded(self):
        from opendisco import sshrun
        for fn in (sshrun.run, sshrun.check_login, sshrun._copy):
            self.assertTrue(hasattr(fn, "__wrapped__"), fn)


class ConfirmOrder(unittest.TestCase):
    def test_polling_asks_with_the_login_that_works(self):
        old = Login("192.0.2.20", 22, "admin", "old-secret", "192.0.2.20", Path("/nonexistent/kh"))
        new = Login("192.0.2.20", 22, "admin", "new-secret", "192.0.2.20", Path("/nonexistent/kh"))
        used, polls = [], iter([False, False, True])

        def run(login, command, **kwargs):
            used.append(login.password)
            if next(polls, True):
                return Result(0, "opendisco-run=abc\nopendisco-exit=0\n", "")
            return Result(0, "opendisco-run=abc\n", "")

        with mock.patch.object(devicetools.sshrun, "run", side_effect=run), \
                mock.patch.object(devicetools.time, "sleep"):
            state, code, _said, _dropped = devicetools._confirm([old, new], "abc", 60, None, lambda m: None)
        self.assertEqual((state, code), ("done", 0))
        self.assertEqual(used, ["old-secret"] * 3)  # the new password was never sent while the old one worked


class TemporaryAddresses(unittest.TestCase):
    def login(self):
        return Login("203.0.113.10", 2222, "admin", "secret", "203.0.113.10-2222", Path("/nonexistent/kh"))

    def test_only_private_networks_get_one(self):
        state = tunnel.parse_state(STATE)
        with mock.patch.object(tunnel.sshrun, "run") as run, self.assertRaises(tunnel.TunnelError):
            tunnel.add_alias(self.login(), state, "198.51.100.5", "o1")
        run.assert_not_called()

    def test_never_the_subnet_of_its_default_gateway(self):
        state = tunnel.parse_state(STATE.replace("default via 192.0.2.1", "default via 10.9.8.1"))
        self.assertEqual(state.gateways, ["10.9.8.1"])
        with mock.patch.object(tunnel.sshrun, "run") as run, self.assertRaises(tunnel.TunnelError):
            tunnel.add_alias(self.login(), state, "10.9.8.20", "o1")
        run.assert_not_called()

    def test_an_alias_interface_it_has_is_never_replaced_nor_taken_down(self):
        with mock.patch.object(tunnel.sshrun, "run", return_value=Result(0, "ifconfig 192.168.50.250\n", "")) as run:
            alias = tunnel.add_alias(self.login(), tunnel.parse_state(STATE), "192.168.50.20", "o1")
        command = run.call_args[0][1]
        self.assertLess(command.index('! ifconfig br0:o1 2>/dev/null | grep -q "inet "'),
                        command.index("ifconfig br0:o1 $A netmask"))
        self.assertIn('grep -qE "inet (addr:)?(192\\.168\\.50\\.250) "', alias.remove_command())
        removal = tunnel.remove_alias_command("br0")
        self.assertIn("then ifconfig br0:od down", removal)
        self.assertIn("192\\.168\\.1\\.249", removal)
        p = tunnel.plan(tunnel.parse_addresses("5: br0    inet 10.0.0.2/24 brd 10.0.0.255 scope global br0"))
        look = tunnel.tunnel_command(p, "/tmp/x")
        self.assertIn('! ifconfig br0:od 2>/dev/null | grep -q "inet " && ifconfig br0:od', look)

    def test_an_answer_it_cannot_read_takes_any_added_address_off_again(self):
        dropped = SSHError("No SSH answer from 203.0.113.10 port 2222 (timed out).", "timeout")
        with mock.patch.object(tunnel.sshrun, "run", side_effect=[dropped, Result(0, "", "")]) as run:
            with self.assertRaises(SSHError):
                tunnel.add_alias(self.login(), tunnel.parse_state(STATE), "192.168.50.20", "o1")
        cleanup = run.call_args_list[1][0][1]
        self.assertIn("ip addr del 192.168.50.250/24 dev br0", cleanup)
        self.assertIn("then ifconfig br0:o1 down", cleanup)
        self.assertNotIn("192.0.2.20", cleanup)  # never its own address
        with mock.patch.object(tunnel.sshrun, "run", side_effect=[Result(0, "garbled\n", ""),
                                                                  Result(0, "", "")]) as run:
            with self.assertRaises(tunnel.TunnelError):
                tunnel.add_alias(self.login(), tunnel.parse_state(STATE), "192.168.50.20", "o1")
        self.assertEqual(run.call_count, 2)


class CheckScope(unittest.TestCase):
    def test_public_addresses_are_never_tried(self):
        for ip in ("10.1.2.3", "172.16.4.5", "192.168.1.20", "100.64.0.9", "169.254.10.20"):
            self.assertTrue(credprobe._probeable_ip(ip), ip)
        for ip in ("198.51.100.7", "203.0.113.10", "8.8.8.8", "100.128.0.1", "192.168.1.255"):
            self.assertFalse(credprobe._probeable_ip(ip), ip)


if __name__ == "__main__":
    unittest.main()


class PublicNetworks(unittest.TestCase):
    """A public network is scanned only when the networks file lists it."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.networks = os.path.join(self.dir, "networks.txt")
        Path(self.networks).write_text("192.168.1.0/24\n", encoding="utf-8")

    def parse(self, *argv):
        with mock.patch("sys.stderr"):
            return core.parse_args(["--networks", self.networks, *argv])

    def test_private_and_shared_networks_need_no_listing(self):
        for target in ("10.0.0.0/24", "172.20.1.0/24", "100.64.5.0/24", "169.254.1.0/24"):
            self.assertEqual(self.parse(target).targets, [target])

    def test_unlisted_public_networks_are_refused(self):
        for argv in (["198.51.100.0/24"], ["203.0.113.5"], ["--alias", "198.51.100.0/24"]):
            with self.assertRaises(SystemExit, msg=argv):
                self.parse(*argv)

    def test_listed_public_networks_are_scanned(self):
        Path(self.networks).write_text("198.51.100.0/24\n", encoding="utf-8")
        self.assertEqual(self.parse("198.51.100.0/25").targets, ["198.51.100.0/25"])
        with self.assertRaises(SystemExit):
            self.parse("198.51.101.0/24")  # outside the listed network

    def test_settings_name_the_unlisted_sweep_targets(self):
        targets = ["10.0.0.0/24", "198.51.100.0/24", "203.0.113.0/24"]
        self.assertEqual(records.undeclared_public(targets, "203.0.113.0/24 # site B\n"), ["198.51.100.0/24"])
        self.assertEqual(records.undeclared_public(targets[:1], ""), [])


class TerminalReconnects(unittest.TestCase):
    """The Terminal tab's sessions count a password asked again as a rejected login, and Enter's
    reconnect is refused while the limit holds."""

    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        sshcommon._LIMITS_MEMORY.clear()
        self.addCleanup(shutil.rmtree, self.folder, True)
        self.addCleanup(sshcommon._LIMITS_MEMORY.clear)

    def session(self):
        from opendisco import terminal
        s = terminal.Session.__new__(terminal.Session)
        s.kind, s.password, s.login_failed, s.alive = "ssh", "wrong", False, False
        s.typed, s.tail, s.hands_on, s.key_changed = {}, b"", False, False
        s.limits = Login("192.0.2.20", 22, "admin", "wrong", "192.0.2.20", self.folder / "known_hosts")
        s.written, s.shown, s.starts = [], [], 0
        s.write, s.close = s.written.append, lambda: None
        s._emit = s.shown.append
        s.start = lambda: setattr(s, "starts", s.starts + 1)
        return s

    def test_rejections_count_and_reconnects_stop(self):
        for _n in range(sshcommon.LIMITS["user"][0]):
            s = self.session()
            s._watch(b"admin@192.0.2.20's password: ")
            s._watch(b"\r\nPermission denied, please try again.\r\nadmin@192.0.2.20's password: ")
            self.assertTrue(s.login_failed)
        s.type(b"\r")
        self.assertEqual(s.starts, 0)
        self.assertIn(b"rejected", b"".join(s.shown))
