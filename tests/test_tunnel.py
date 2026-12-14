"""Tunnel mode (tunnel.py): what the remote device is asked to run, how its answer is read, and
that the temporary factory-subnet address is always taken off again. Made-up addresses only."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from opendisco import core, devicetools, tunnel  # noqa: E402
from opendisco.sshcommon import Login, Result, SSHError  # noqa: E402

IP_ADDR = """1: lo    inet 127.0.0.1/8 scope host lo
2: eth0    inet 10.0.5.2/30 brd 10.0.5.3 scope global eth0
5: br0    inet 192.0.2.20/24 brd 192.0.2.255 scope global br0
"""
IFCONFIG = """br0       Link encap:Ethernet  HWaddr 02:00:00:00:00:01
          inet addr:198.51.100.7  Bcast:198.51.100.255  Mask:255.255.255.0
lo        Link encap:Local Loopback
          inet addr:127.0.0.1  Mask:255.0.0.0
"""
LOOK = """@@alias
added 192.168.1.249
@@arp
IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         02:00:00:00:00:aa     *        br0
192.0.2.30       0x1         0x0         00:00:00:00:00:00     *        br0
192.168.1.20     0x1         0x2         fc:ec:da:00:00:20     *        br0
@@stations
@@lldp
@@bridge
== br0
port no\tmac addr\t\tis local?\tageing timer
  1\t02:00:00:00:00:01\tyes\t\t   0.00
  1\t02:00:00:00:00:aa\tno\t\t   1.20
  2\t24:5a:4c:00:00:33\tno\t\t  12.00
  2\t01:00:5e:00:00:01\tno\t\t  12.00
@@discover
24:5a:4c:00:00:44  192.0.2.44  Radio 2
@@self
radio-1
link br0 02:00:00:00:00:01
link eth0 02:00:00:00:00:02
1: lo    inet 127.0.0.1/8 scope host lo
5: br0    inet 192.0.2.20/24 brd 192.0.2.255 scope global br0
@@removed
192.168.1.249
@@end
"""


def login():
    return Login("203.0.113.10", 2222, "admin", "secret", "203.0.113.10", Path(tempfile.gettempdir()) / "kh")


def script(command: str) -> str:
    return command.split("sh -c '", 1)[1].rsplit("' >", 1)[0]


class Plans(unittest.TestCase):
    def test_sweeps_each_subnet_once_and_adds_the_factory_address_on_the_bridge(self):
        p = tunnel.plan(tunnel.parse_addresses(IP_ADDR))
        self.assertEqual(p.sweep, [("10.0.5", 1, 2), ("192.0.2", 1, 254)])
        self.assertEqual(p.alias_iface, "br0")
        self.assertEqual(p.main.ip, "192.0.2.20")

    def test_reads_ifconfig_too(self):
        p = tunnel.plan(tunnel.parse_addresses(IFCONFIG))
        self.assertEqual(p.sweep, [("198.51.100", 1, 254)])

    def test_no_temporary_address_when_already_on_the_factory_subnet(self):
        p = tunnel.plan(tunnel.parse_addresses("5: br0    inet 192.168.1.5/24 brd 192.168.1.255 scope global br0"))
        self.assertEqual(p.alias_iface, "")
        self.assertEqual(p.sweep, [("192.168.1", 1, 254)])

    def test_no_temporary_address_when_not_asked(self):
        self.assertEqual(tunnel.plan(tunnel.parse_addresses(IP_ADDR), factory=False).alias_iface, "")

    def test_a_wide_subnet_is_swept_as_the_slash_24_around_the_address(self):
        p = tunnel.plan(tunnel.parse_addresses("5: br0    inet 10.10.7.9/16 brd 10.10.255.255 scope global br0"))
        self.assertEqual(p.sweep, [("10.10.7", 1, 254)])

    def test_sweep_is_capped(self):
        text = "".join(f"{n}: br{n}    inet 10.{n}.0.1/24 brd x scope global br{n}\n" for n in range(1, 6))
        self.assertLessEqual(tunnel.sweep_count(tunnel.plan(tunnel.parse_addresses(text))), tunnel.MAX_SWEEP)

    def test_odd_interface_names_are_left_out(self):
        self.assertEqual(tunnel.parse_addresses("5: br0;reboot    inet 192.0.2.20/24 scope global x"), [])


class Commands(unittest.TestCase):
    def test_command_is_valid_sh_short_and_has_no_single_quote(self):
        command = tunnel.tunnel_command(tunnel.plan(tunnel.parse_addresses(IP_ADDR)), "/tmp/opendisco-tunnel-x.txt")
        body = script(command)
        self.assertNotIn("'", body)
        self.assertLess(len(command), 4000)  # well under what old Dropbear takes
        shell = shutil.which("sh")
        if shell:
            subprocess.run([shell, "-n", "-c", body], check=True)
        self.assertIn("trap", body)
        self.assertIn("ip addr del $A/24 dev br0", body)

    def test_bad_interface_is_refused(self):
        with self.assertRaises(ValueError):
            tunnel.remove_alias_command("br0; reboot")

    def test_removal_never_touches_the_devices_own_address(self):
        command = tunnel.remove_alias_command("br0", {"192.168.1.249"})
        self.assertNotIn("192.168.1.249", command)
        self.assertNotIn("ifconfig", command)


class Reading(unittest.TestCase):
    def test_parse(self):
        found = tunnel.parse(LOOK)
        hows = {(s.how, s.mac, s.ip) for s in found}
        self.assertIn(("arp", "fc:ec:da:00:00:20", "192.168.1.20"), hows)
        self.assertIn(("bridge", "24:5a:4c:00:00:33", ""), hows)
        self.assertIn(("discover", "24:5a:4c:00:00:44", "192.0.2.44"), hows)
        self.assertNotIn("02:00:00:00:00:01", {s.mac for s in found if s.how == "bridge"})  # its own
        self.assertNotIn("01:00:5e:00:00:01", {s.mac for s in found})  # multicast
        self.assertEqual(tunnel.alias_used(LOOK), "192.168.1.249")

    def test_bridge_fdb_form(self):
        lines = ["== br0", "24:5a:4c:00:00:55 dev eth0 master br0", "02:00:00:00:00:01 dev br0 master br0 permanent"]
        found = tunnel._bridge_sightings(lines)
        self.assertEqual([(s.mac, s.port) for s in found], [("24:5a:4c:00:00:55", "eth0")])

    def test_target(self):
        self.assertEqual(tunnel.parse_target("203.0.113.10:2222"), ("203.0.113.10", 2222))
        self.assertEqual(tunnel.parse_target("radio.example.net"), ("radio.example.net", 22))
        for bad in ("", "203.0.113.10:0", "203.0.113.10:x", "-oProxy=x", "a b"):
            with self.assertRaises(ValueError):
                tunnel.parse_target(bad)


class Scanning(unittest.TestCase):
    def setUp(self):
        self.calls = []

    def fake_run(self, login, command, timeout=60, stop=None, connect_timeout=None):
        self.calls.append(command)
        return Result(0, IP_ADDR, "")

    def test_lists_what_it_found_under_the_device(self):
        res = core.empty_scan_result()
        with mock.patch.object(tunnel.sshrun, "run", self.fake_run), \
                mock.patch.object(devicetools, "_read_written", return_value=LOOK):
            look = tunnel.scan(res, login(), factory=True)
        finder = look.finder
        self.assertEqual(finder.ip, "203.0.113.10")  # reached at the tunnel's address
        self.assertEqual(finder.mac, "02:00:00:00:00:01")
        self.assertEqual(finder.port("ssh"), 2222)
        reset = res.inv.find(mac="fc:ec:da:00:00:20")
        self.assertEqual(reset.found_by["key"], finder.key)
        self.assertEqual(reset.ip, "192.168.1.20")
        only_mac = res.inv.find(mac="24:5a:4c:00:00:33")
        self.assertEqual(only_mac.found_by["key"], finder.key)
        self.assertEqual(look.alias, "192.168.1.249")
        self.assertTrue(look.removed)
        self.assertTrue(any("ip addr del 192.168.1.249/24 dev br0" in c for c in self.calls))
        self.assertFalse(any("secret" in c for c in self.calls))

    def test_temporary_address_is_removed_when_the_look_fails(self):
        res = core.empty_scan_result()
        with mock.patch.object(tunnel.sshrun, "run", self.fake_run), \
                mock.patch.object(devicetools, "_read_written", side_effect=SSHError("stopped", "cancelled")):
            with self.assertRaises(SSHError):
                tunnel.scan(res, login(), factory=True)
        self.assertTrue(any("ip addr del 192.168.1.249/24 dev br0" in c for c in self.calls))

    def test_test_says_good_or_why(self):
        with mock.patch.object(tunnel.sshrun, "check_login"):
            self.assertEqual(tunnel.test(login()), (True, "Good!"))
        with mock.patch.object(tunnel.sshrun, "check_login", side_effect=SSHError("No SSH answer (timed out).", "timeout")):
            self.assertEqual(tunnel.test(login()), (False, "No SSH answer (timed out)."))


class CommandLine(unittest.TestCase):
    def test_tunnel_options(self):
        opts = core.parse_args(["--tunnel", "203.0.113.10:2222", "--tunnel-user", "admin"])
        self.assertEqual(opts.tunnel, "203.0.113.10:2222")
        self.assertTrue(opts.tunnel_factory)
        self.assertFalse(core.parse_args(["--tunnel", "203.0.113.10", "--tunnel-user", "admin",
                                          "--no-tunnel-factory"]).tunnel_factory)

    def test_tunnel_needs_a_user_and_no_targets(self):
        for argv in (["--tunnel", "203.0.113.10"], ["--tunnel", "203.0.113.10", "--tunnel-user", "a", "192.0.2.0/24"],
                     ["--tunnel-user", "admin"], ["--tunnel", "bad host", "--tunnel-user", "a"]):
            with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                core.parse_args(argv)


if __name__ == "__main__":
    unittest.main()
