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


STATE = ("@@addr\n" + IP_ADDR + "@@client\n198.51.100.99 50122 192.0.2.20 22 198.51.100.99 50122 22\n@@route\n"
         "default via 192.0.2.1 dev br0\n10.0.5.0/30 dev eth0 scope link\n192.0.2.0/24 dev br0 scope link\n")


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


class Safety(unittest.TestCase):
    def test_state(self):
        state = tunnel.parse_state(STATE)
        self.assertEqual(state.client, "198.51.100.99")
        self.assertEqual([str(r) for r in state.routes], ["10.0.5.0/30", "192.0.2.0/24"])
        self.assertEqual(tunnel.in_use(state, tunnel.FACTORY_NET), "")

    def test_no_factory_address_when_the_connection_comes_from_there(self):
        state = tunnel.parse_state(STATE.replace("198.51.100.99", "192.168.1.50"))
        self.assertTrue(tunnel.in_use(state, tunnel.FACTORY_NET))
        self.assertEqual(tunnel.plan(state).alias_iface, "")

    def test_no_factory_address_when_the_device_routes_it_elsewhere(self):
        state = tunnel.parse_state(STATE + "192.168.1.0/24 via 192.0.2.1 dev br0\n")
        self.assertEqual(tunnel.plan(state).alias_iface, "")
        with self.assertRaises(tunnel.TunnelError):
            tunnel.add_alias(login(), state, "192.168.1.20", "o1")

    def test_route_minus_n_form(self):
        state = tunnel.parse_state("@@addr\n@@client\n@@route\nKernel IP routing table\n"
                                   "Destination Gateway Genmask Flags Metric Ref Use Iface\n"
                                   "192.168.1.0 192.0.2.1 255.255.255.0 UG 0 0 0 br0\n")
        self.assertEqual([str(r) for r in state.routes], ["192.168.1.0/24"])

    def test_host_key_alias_has_the_port(self):
        self.assertEqual(tunnel.host_alias("203.0.113.10", 22), "203.0.113.10")
        self.assertEqual(tunnel.host_alias("203.0.113.10", 2222), "203.0.113.10-2222")

    def test_bridge_macs_of_unknown_vendors_are_left_out(self):
        found = tunnel.parse(LOOK.replace("== br0", "== br0\n  3\t0a:11:22:33:44:55\tno\t\t  1.00"))
        kept, hidden = tunnel.known_vendors(found)
        self.assertEqual(hidden, 1)
        self.assertIn("24:5a:4c:00:00:33", {s.mac for s in kept})  # Ubiquiti
        self.assertIn("02:00:00:00:00:aa", {s.mac for s in kept})  # in ARP too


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
        if command == tunnel.STATE_COMMAND:
            return Result(0, STATE + "@@ubnt\nubiquiti\n", "")
        return Result(0, IP_ADDR, "")

    def test_only_through_ubiquiti_gear(self):
        self.assertFalse(tunnel.parse_state(STATE).ubiquiti)
        self.assertTrue(tunnel.parse_state(STATE + "@@ubnt\nubiquiti\n").ubiquiti)
        self.assertIn("/etc/board.info", tunnel.STATE_COMMAND)
        res = core.empty_scan_result()
        with mock.patch.object(tunnel.sshrun, "run", return_value=Result(0, STATE + "@@ubnt\n", "")) as run, \
                mock.patch.object(devicetools, "_read_written") as look:
            with self.assertRaises(tunnel.TunnelError):
                tunnel.scan(res, login(), factory=True)
        look.assert_not_called()  # nothing run on it, no temporary address
        self.assertEqual(run.call_count, 1)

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


class Connecting(unittest.TestCase):
    def probe(self, out):
        with mock.patch.object(tunnel.sshrun, "run", return_value=Result(0, out, "")) as run:
            said = tunnel.probe(login(), "192.168.1.20", 443)
        return said, run.call_args[0][1]

    def test_probe_checks_nc_on_the_devices_own_ssh_first(self):
        said, command = self.probe("open\n")
        self.assertEqual(said, "open")
        self.assertLess(command.index("nc -z -w 2 $S $P"), command.index("nc -z -w 3 192.168.1.20 443"))
        self.assertIn("$SSH_CONNECTION", command)
        self.assertEqual(self.probe("garbage")[0], "down")
        self.assertEqual(self.probe("")[0], "down")

    def test_check_reach_says_why_or_leaves_it_unknown(self):
        for out, error in (("refused", "refused port 443"), ("silent", "can't reach 192.168.1.20")):
            with mock.patch.object(tunnel.sshrun, "run", return_value=Result(0, out, "")), \
                    self.assertRaises(tunnel.TunnelError) as caught:
                tunnel.check_reach(login(), "192.168.1.20", 443, "Radio 1")
            self.assertIn(error, str(caught.exception))
        for out in ("open", "up", "down"):  # (up and down: its nc can't check ports)
            with mock.patch.object(tunnel.sshrun, "run", return_value=Result(0, out, "")):
                self.assertEqual(tunnel.check_reach(login(), "192.168.1.20", 443), out)

    def test_routed_only_by_its_own_routes(self):
        state = tunnel.parse_state(STATE + "10.20.0.0/16 via 192.0.2.1 dev br0\n")
        self.assertTrue(tunnel.routed(state, "10.20.3.4"))
        self.assertFalse(tunnel.routed(state, "172.16.0.5"))  # (the default route only)
        self.assertFalse(tunnel.routed(state, "192.0.2.44"))  # (its own subnet)

    def test_typed_address_host_key_names_the_tunnel_too(self):
        self.assertEqual(tunnel.target_alias(login(), "192.168.1.20"), "203.0.113.10-2222-192.168.1.20")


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

    def test_tunnel_password_only_from_a_terminal(self):
        opts = core.parse_args(["--tunnel", "203.0.113.10:2222", "--tunnel-user", "admin"])
        logged = []
        with mock.patch.dict(os.environ, {"OPENDISCO_TUNNEL_PASSWORD": "secret"}), \
                mock.patch.object(core.sys.stdin, "isatty", return_value=False), \
                mock.patch("opendisco.sshrun.available", return_value=True), \
                mock.patch("getpass.getpass") as asked, mock.patch.object(tunnel, "test") as tried:
            self.assertEqual(core.tunnel_cli(opts, logged.append), 2)
        asked.assert_not_called()
        tried.assert_not_called()
        self.assertIn("terminal", logged[-1])


if __name__ == "__main__":
    unittest.main()
