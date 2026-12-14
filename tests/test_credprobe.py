"""Comprehensive headless test suite for src/opendisco/credprobe.py (#53-#60).

Exercises Ubiquiti factory-login detection end-to-end:
- One factory login per device (ubnt/ubnt), every factory pair still recognised
- Ubiquiti identification (primary/secondary OUIs, console, ubnt_packets, via, non-Ubiquiti)
- SSH error / exit-code / auth state machine & FACTORY-LOGIN preservation/clearing invariants
- Deep checks OFF targeted TCP banner probing
- checked-set poisoning prevention & bypass conditions
- Existing saved login still probing factory defaults
- Credential & host-key hygiene (never saving factory logins, 0o700 dir, host_key_alias)
- Multi-IP ordering/fallback, MAC-less devices, routed via_map, unhashable Device targets
- Parallel probe_inventory(), cooperative stop without CancelledError logs, multi-round stats
- Isolated subprocess imports without credstore / sshrun / asyncssh (iOS / bare Linux)
"""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, credprobe, devicetools, sshcommon  # noqa: E402


def _ubnt_device(ip="192.168.1.50", mac="24:a4:3c:11:22:33", ssh_port=22, **kwargs):
    d = core.Device(key=mac or ip, mac=mac, ips=[ip] if ip else [])
    if ssh_port is not None:
        d.ports = [ssh_port]
        d.services = {ssh_port: "ssh"}
    for k, v in kwargs.items():
        setattr(d, k, v)
    return d


class _FakeCredStore:
    def __init__(self, initial=None, avail=True, save_result=True, raise_on_save=False):
        self.data = dict(initial or {})
        self.avail = avail
        self.save_result = save_result
        self.raise_on_save = raise_on_save
        self.saved_calls = []

    def available(self):
        return self.avail

    def load(self, account):
        return self.data.get(account)

    def save(self, account, user, password):
        self.saved_calls.append((account, user, password))
        if self.raise_on_save:
            raise RuntimeError("keyring write failed")
        if not self.save_result:
            return False
        self.data[account] = password
        return True


class _FakeSSH:
    Login = sshcommon.Login
    SSHError = sshcommon.SSHError
    Result = sshcommon.Result

    def __init__(self, handler, avail=True):
        self._handler = handler
        self._avail = avail
        self.calls = []

    def available(self):
        return self._avail

    def run(self, login, command, timeout=60, stop=None, connect_timeout=None):
        self.calls.append((login, command, timeout, connect_timeout))
        return self._handler(login, command, timeout, stop, connect_timeout)


class CredProbeBaseTest(unittest.TestCase):
    def setUp(self):
        with core.FACTORY_LOGINS_LOCK:
            self._saved_factory = dict(core.FACTORY_LOGINS_FOUND)
            core.FACTORY_LOGINS_FOUND.clear()
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.kh_path = self.tmp_dir / "kh_dir" / "known_hosts"
        self._delay_patch = mock.patch.object(credprobe, "INTER_ATTEMPT_DELAY", 0.0)
        self._delay_patch.start()

    def tearDown(self):
        self._delay_patch.stop()
        with core.FACTORY_LOGINS_LOCK:
            core.FACTORY_LOGINS_FOUND.clear()
            core.FACTORY_LOGINS_FOUND.update(self._saved_factory)
        self._tmp.cleanup()


class TestVendorAndFactoryPairs(CredProbeBaseTest):
    def test_is_ubiquiti_detection_paths_and_non_ubiquiti_rejection(self):
        # Primary Ubiquiti OUI
        d_oui = core.Device(key="24:a4:3c:01:02:03", mac="24:a4:3c:01:02:03", ips=["10.0.0.1"])
        self.assertTrue(credprobe.is_ubiquiti(d_oui))

        # Secondary MAC in other_macs has Ubiquiti OUI
        d_other = core.Device(key="02:00:00:00:00:01", mac="02:00:00:00:00:01", ips=["10.0.0.2"])
        d_other.other_macs.add("74:83:c2:aa:bb:cc")
        self.assertTrue(credprobe.is_ubiquiti(d_other))

        # Console flag without MAC
        d_console = core.Device(key="10.0.0.3", mac=None, ips=["10.0.0.3"])
        d_console.console = True
        self.assertTrue(credprobe.is_ubiquiti(d_console))

        # ubnt_packets > 0
        d_pkt = core.Device(key="10.0.0.4", mac=None, ips=["10.0.0.4"])
        d_pkt.ubnt_packets = 1
        self.assertTrue(credprobe.is_ubiquiti(d_pkt))

        # via includes "ubnt"
        d_via = core.Device(key="10.0.0.5", mac=None, ips=["10.0.0.5"])
        d_via.via.add("ubnt")
        self.assertTrue(credprobe.is_ubiquiti(d_via))

        # Non-Ubiquiti devices MUST be rejected
        for mac, info in [
            ("d4:ca:6d:11:22:33", {"hostname": "MikroTik-Router"}),
            ("00:1a:2b:33:44:55", {"hostname": "cisco-switch"}),
            (None, {"hostname": "generic-linux"}),
        ]:
            d_non = core.Device(key=mac or "10.0.0.99", mac=mac, ips=["10.0.0.99"])
            d_non.info.update(info)
            self.assertFalse(credprobe.is_ubiquiti(d_non), f"Should reject {mac}/{info}")

    def test_one_factory_login_per_device_whatever_its_family(self):
        # Every factory pair is still recognised as factory wherever it came from
        expected_all = [("ubnt", "ubnt"), ("ui", "ui"), ("root", "ubnt"), ("root", "ui")]
        self.assertEqual(credprobe.FACTORY_PAIRS, expected_all)
        self.assertEqual(frozenset(expected_all), core.FACTORY_LOGIN_PAIRS)
        self.assertEqual(set(expected_all), devicetools.FACTORY_LOGINS)
        self.assertEqual((credprobe.MAX_ATTEMPTS, credprobe.MAX_FACTORY_PER_DEVICE), (1, 1))

        d_cons = core.Device(key="24:a4:3c:00:00:10", mac="24:a4:3c:00:00:10", ips=["10.0.0.10"])
        d_cons.console = True
        d_gw = core.Device(key="24:a4:3c:00:00:11", mac="24:a4:3c:00:00:11", ips=["10.0.0.11"])
        d_gw.info["platform"] = "UDMPRO"
        d_ap = core.Device(key="24:a4:3c:00:00:13", mac="24:a4:3c:00:00:13", ips=["10.0.0.13"])
        d_ap.info["platform"] = "U7PG2"
        d_ap.info["firmware"] = "BZ.qca956x.6.6.77"
        d_airmax = core.Device(key="24:a4:3c:00:00:14", mac="24:a4:3c:00:00:14", ips=["10.0.0.14"])
        d_airmax.info["firmware"] = "WA.ar934x.v8.7.11"
        for d in (d_cons, d_gw, d_ap, d_airmax):
            self.assertEqual(credprobe.factory_pairs_for(d), [("ubnt", "ubnt")])

class TestSSHStateMachineAndHygiene(CredProbeBaseTest):
    def test_non_auth_errors_and_exit_255_never_clear_factory_warning(self):
        non_auth_cases = [
            ("timeout", sshcommon.SSHError("timed out", "timeout")),
            ("refused", sshcommon.SSHError("refused", "refused")),
            ("unreachable", sshcommon.SSHError("no route", "unreachable")),
            ("key", sshcommon.SSHError("host key mismatch", "key")),
            ("algorithms", sshcommon.SSHError("no matching kex", "algorithms")),
            ("forwarding", sshcommon.SSHError("port forward failed", "forwarding")),
            ("other", sshcommon.SSHError("unexpected ssh error", "other")),
            ("cancelled", sshcommon.SSHError("stopped", "cancelled")),
            ("runtime", RuntimeError("boom")),
            ("exit255", sshcommon.Result(255, "", "connection closed")),
        ]
        for label, outcome in non_auth_cases:
            with self.subTest(case=label):
                mac = "24:a4:3c:10:00:01"
                d = _ubnt_device(ip="192.168.1.51", mac=mac)
                with core.FACTORY_LOGINS_LOCK:
                    core.FACTORY_LOGINS_FOUND[mac] = ["ubnt", "ubnt"]

                def handler(login, cmd, timeout, stop, ct, _out=outcome):
                    if isinstance(_out, BaseException):
                        raise _out
                    return _out

                fake_ssh = _FakeSSH(handler)
                with (
                    mock.patch.object(credprobe, "sshrun", fake_ssh),
                ):
                    res = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)

                self.assertFalse(res)
                self.assertIn(mac, core.FACTORY_LOGINS_FOUND, f"{label} MUST NOT clear warning")

    def test_edgeswitch_non_255_exit_codes_count_as_authenticated_hit(self):
        for code in (0, 1, 127):
            with self.subTest(exit_code=code):
                mac = f"24:a4:3c:20:00:{code:02x}"
                d = _ubnt_device(ip="192.168.1.52", mac=mac)
                fake_ssh = _FakeSSH(lambda login, cmd, t, s, ct, _c=code: sshcommon.Result(_c, "CLI>", ""))
                with mock.patch.object(credprobe, "sshrun", fake_ssh):
                    res = credprobe.probe_device(d, True, [], True, known_hosts=self.kh_path)
                self.assertTrue(res)
                self.assertEqual(res.status, "hit")
                self.assertTrue(res.is_factory)
                self.assertEqual(core.FACTORY_LOGINS_FOUND.get(mac), ["ubnt", "ubnt"])

    def test_ui_ui_warning_preserved_unless_ui_ui_explicitly_auth_rejected(self):
        mac = "24:a4:3c:30:00:01"
        d = _ubnt_device(ip="192.168.1.53", mac=mac)
        with core.FACTORY_LOGINS_LOCK:
            core.FACTORY_LOGINS_FOUND[mac] = ["ui", "ui"]

        # Because existing_factory is prioritized first, if ("ui", "ui") hits timeout, warning stays
        def handler_timeout(login, cmd, t, s, ct):
            if (login.user, login.password) == ("ui", "ui"):
                raise sshcommon.SSHError("timeout", "timeout")
            raise sshcommon.SSHError("denied", "auth")

        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler_timeout)),
        ):
            res = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)
        self.assertEqual(res.status, "unreachable")
        self.assertEqual(core.FACTORY_LOGINS_FOUND.get(mac), ["ui", "ui"])

        # Now when ("ui", "ui") is explicitly auth-rejected, warning IS cleared
        with mock.patch.object(
            credprobe, "sshrun", _FakeSSH(lambda *a: (_ for _ in ()).throw(sshcommon.SSHError("denied", "auth")))
        ):
            res2 = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)
        self.assertEqual(res2.status, "rejected")
        self.assertNotIn(mac, core.FACTORY_LOGINS_FOUND)

    def test_renamed_login_clears_stale_factory_warning_only_when_factory_rejected(self):
        mac = "24:a4:3c:40:00:01"
        d = _ubnt_device(ip="192.168.1.54", mac=mac)
        d.other_macs.add("24:a4:3c:40:00:02")
        with core.FACTORY_LOGINS_LOCK:
            core.FACTORY_LOGINS_FOUND["24:a4:3c:40:00:02"] = ["ubnt", "ubnt"]

        def handler(login, cmd, t, s, ct):
            if (login.user, login.password) == ("admin", "N3wS3cret!"):
                return sshcommon.Result(0, "", "")
            raise sshcommon.SSHError("denied", "auth")

        # When factory=False, admin login succeeding MUST NOT clear existing factory warning
        with mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)):
            res_nofact = credprobe.probe_device(
                d, factory=False, extra_logins=[("admin", "N3wS3cret!")], save=False, known_hosts=self.kh_path
            )
        self.assertTrue(res_nofact)
        self.assertIn("24:a4:3c:40:00:02", core.FACTORY_LOGINS_FOUND)

        # When factory=True, ubnt/ubnt is explicitly rejected then admin succeeds -> clears across all MACs
        with mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)):
            res_fact = credprobe.probe_device(
                d, factory=True, extra_logins=[("admin", "N3wS3cret!")], save=False, known_hosts=self.kh_path
            )
        self.assertTrue(res_fact)
        self.assertEqual(res_fact.user, "admin")
        self.assertFalse(res_fact.is_factory)
        self.assertNotIn("24:a4:3c:40:00:02", core.FACTORY_LOGINS_FOUND)
        self.assertNotIn(mac, core.FACTORY_LOGINS_FOUND)

    def test_existing_saved_login_still_probes_factory_defaults(self):
        mac = "24:a4:3c:50:00:01"
        d = _ubnt_device(ip="192.168.1.55", mac=mac)
        store = _FakeCredStore(initial={mac: "stored-pass"})
        tried = []

        def handler(login, cmd, t, s, ct):
            tried.append((login.user, login.password))
            raise sshcommon.SSHError("denied", "auth")

        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)),
            mock.patch.object(credprobe, "credstore", store),
        ):
            res = credprobe.probe_device(
                d, factory=True, extra_logins=[("ops", "extra-pass")], save=True,
                recheck=False, known_hosts=self.kh_path,
            )
        self.assertEqual(res.status, "rejected")
        self.assertIn(("ubnt", "ubnt"), tried)
        # Redundant extra_logins skipped when already saved and not recheck
        self.assertNotIn(("ops", "extra-pass"), tried)

        # With recheck=True, extra_logins ARE included too
        tried.clear()
        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)),
            mock.patch.object(credprobe, "credstore", store),
        ):
            credprobe.probe_device(
                d, factory=True, extra_logins=[("ops", "extra-pass")], save=True,
                recheck=True, known_hosts=self.kh_path,
            )
        self.assertIn(("ubnt", "ubnt"), tried)
        self.assertIn(("ops", "extra-pass"), tried)

    def test_factory_never_saved_and_credstore_save_false_handled(self):
        mac = "24:a4:3c:60:00:01"
        d = _ubnt_device(ip="192.168.1.56", mac=mac)
        store = _FakeCredStore(save_result=True)

        # Factory hit: NEVER saved to credstore even with save=True
        fake_ssh = _FakeSSH(lambda *a: sshcommon.Result(0, "", ""))
        with (
            mock.patch.object(credprobe, "sshrun", fake_ssh),
            mock.patch.object(credprobe, "credstore", store),
        ):
            res = credprobe.probe_device(d, factory=True, extra_logins=[], save=True, known_hosts=self.kh_path)
        self.assertTrue(res)
        self.assertTrue(res.is_factory)
        self.assertIsNone(res.saved_cred)
        self.assertEqual(store.saved_calls, [])

        # Non-factory hit when credstore.save() returns False -> saved_cred is None
        store_refuse = _FakeCredStore(save_result=False)
        logs = []
        with (
            mock.patch.object(credprobe, "sshrun", fake_ssh),
            mock.patch.object(credprobe, "credstore", store_refuse),
        ):
            res2 = credprobe.probe_device(
                d, factory=False, extra_logins=[("ops", "StrongPass!")], save=True,
                log=logs.append, known_hosts=self.kh_path,
            )
        self.assertTrue(res2)
        self.assertIsNone(res2.saved_cred)
        self.assertTrue(any("refused" in m for m in logs))

        # Non-factory hit when credstore.save() succeeds -> saved_cred populated
        store_ok = _FakeCredStore(save_result=True)
        with (
            mock.patch.object(credprobe, "sshrun", fake_ssh),
            mock.patch.object(credprobe, "credstore", store_ok),
        ):
            res3 = credprobe.probe_device(
                d, factory=False, extra_logins=[("ops", "StrongPass!")], save=True, known_hosts=self.kh_path
            )
        self.assertTrue(res3)
        self.assertEqual(res3.saved_cred, (mac, "ops", 22))
        self.assertEqual(store_ok.data[mac], "StrongPass!")

    def test_host_key_alias_known_hosts_dir_0700_and_connect_timeout(self):
        mac = "24:A4:3C:70:00:01"
        d = _ubnt_device(ip="192.168.1.57", mac=mac)
        fake_ssh = _FakeSSH(lambda *a: sshcommon.Result(0, "", ""))
        with mock.patch.object(credprobe, "sshrun", fake_ssh):
            res = credprobe.probe_device(d, factory=True, extra_logins=[], save=False, known_hosts=self.kh_path)
        self.assertTrue(res)
        self.assertEqual(len(fake_ssh.calls), 1)
        login, _cmd, timeout, ct = fake_ssh.calls[0]
        self.assertEqual(login.alias, "ubnt-24a43c700001")
        self.assertEqual(login.known_hosts, self.kh_path)
        self.assertEqual(timeout, credprobe.SSH_CMD_TIMEOUT)
        self.assertEqual(ct, credprobe.SSH_CONNECT_TIMEOUT)
        mode = stat.S_IMODE(self.kh_path.parent.stat().st_mode)
        self.assertEqual(mode, 0o700)

        # Legacy stub without connect_timeout kwarg still works
        legacy_calls = []

        class _LegacySSH:
            Login = sshcommon.Login
            SSHError = sshcommon.SSHError

            @staticmethod
            def run(login, command, timeout=60, stop=None):
                legacy_calls.append(login.user)
                return sshcommon.Result(0, "", "")

        with mock.patch.object(credprobe, "sshrun", _LegacySSH):
            res2 = credprobe.probe_device(d, factory=True, extra_logins=[], save=False, known_hosts=self.kh_path)
        self.assertTrue(res2)
        self.assertEqual(legacy_calls, ["ubnt"])

    def test_load_saved_logins_validation_and_empty_password(self):
        store = _FakeCredStore(initial={
            "login:a1b2c3d4": "",
            "login:deadbeef": "pw123",
            "login:baduser1": "pw",
        })
        entries = [
            {"id": "a1b2c3d4", "user": "ubnt"},
            {"id": "deadbeef", "user": "ops"},
            {"id": "deadbeef", "user": "ops"},  # duplicate
            {"id": "../traversal", "user": "ops"},  # invalid id
            {"id": "baduser1", "user": "bad\nProxyCommand=id"},  # invalid user
            {"id": "baduser1", "user": "-oBadFlag"},  # leading dash
            "not-a-dict",
        ]
        pairs = credprobe.load_saved_logins(entries, store=store)
        self.assertEqual(pairs, [("ubnt", ""), ("ops", "pw123")])


class TestDeepChecksOffMultiIPAndMacless(CredProbeBaseTest):
    def test_deep_checks_off_tcp_banner_check_without_mutating_ports(self):
        d = core.Device(key="24:a4:3c:80:00:01", mac="24:a4:3c:80:00:01", ips=["192.168.1.60"])
        self.assertIsNone(d.ports)

        # Non-SSH banner on 22 -> skipped_no_port, d.ports stays None
        with (
            mock.patch.object(credprobe, "_tcp_probe_port", return_value=("http", "nginx")),
            mock.patch.object(credprobe, "sshrun", _FakeSSH(lambda *a: sshcommon.Result(0, "", ""))),
        ):
            res = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)
        self.assertEqual(res.status, "skipped_no_port")
        self.assertIsNone(d.ports)

        # SSH banner on 22 -> hits without mutating d.ports
        with (
            mock.patch.object(credprobe, "_tcp_probe_port", return_value=("ssh", "SSH-2.0-dropbear")),
            mock.patch.object(credprobe, "sshrun", _FakeSSH(lambda *a: sshcommon.Result(0, "", ""))),
        ):
            res2 = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)
        self.assertTrue(res2)
        self.assertEqual(res2.port, 22)
        self.assertIsNone(d.ports)

    def test_multi_ip_ordering_and_fallback(self):
        d = core.Device(key="24:a4:3c:80:00:03", mac="24:a4:3c:80:00:03", ips=["192.168.172.1"])
        d.info["firmware"] = "WA.ar934x.v8.7.11"
        d.info["interfaces"] = [{"ip": "192.168.172.1", "mac": "24:a4:3c:80:00:ff"}]
        d.add_ip("169.254.1.2")
        d.add_ip("10.10.0.5")
        d.ports = [22]
        d.services = {22: "ssh"}

        ordered = credprobe._candidate_ips(d)
        # LAN first, link-local second, confirmed airMAX Wi-Fi IP skipped when LAN exists
        self.assertEqual(ordered[0], "10.10.0.5")
        self.assertIn("169.254.1.2", ordered)
        self.assertNotIn("192.168.172.1", ordered)

        # Fallback: first IP unreachable -> second IP succeeds
        seen_ips = []

        def handler(login, cmd, t, s, ct):
            seen_ips.append(login.ip)
            if login.ip == "10.10.0.5":
                raise sshcommon.SSHError("no route", "unreachable")
            return sshcommon.Result(0, "", "")

        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)),
        ):
            res = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)
        self.assertTrue(res)
        self.assertEqual(seen_ips, ["10.10.0.5", "169.254.1.2"])

    def test_macless_ubiquiti_device_tracks_and_clears_factory_login(self):
        d = core.Device(key="192.168.1.65", mac=None, ips=["192.168.1.65"])
        d.console = True
        d.ports = [22]
        d.services = {22: "ssh"}
        store = _FakeCredStore(save_result=True)

        fake_ssh_hit = _FakeSSH(lambda *a: sshcommon.Result(0, "", ""))
        with (
            mock.patch.object(credprobe, "sshrun", fake_ssh_hit),
            mock.patch.object(credprobe, "credstore", store),
        ):
            res = credprobe.probe_device(d, True, [], True, known_hosts=self.kh_path)
        self.assertTrue(res)
        self.assertEqual(d.factory_login, ("ubnt", "ubnt"))
        self.assertEqual(fake_ssh_hit.calls[0][0].alias, "192.168.1.65")
        self.assertEqual(store.saved_calls, [])

        # Auth rejection clears d.factory_login
        fake_ssh_rej = _FakeSSH(lambda *a: (_ for _ in ()).throw(sshcommon.SSHError("denied", "auth")))
        with mock.patch.object(credprobe, "sshrun", fake_ssh_rej):
            res2 = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)
        self.assertEqual(res2.status, "rejected")
        self.assertIsNone(d.factory_login)


class TestInventoryConcurrencyCheckedAndTargets(CredProbeBaseTest):
    def _make_opts(self, **overrides):
        base = dict(
            check_default_login=True,
            selected_logins=[],
            save_device_credentials=True,
            known_hosts=self.kh_path,
            probe_saved_logins={},
            ssh_ports=[22],
            https_ports=[443],
        )
        base.update(overrides)
        return SimpleNamespace(**base)

    def test_checked_not_poisoned_on_transient_errors_and_bypasses(self):
        inv = core.Inventory()
        d_unreach = _ubnt_device(ip="10.0.1.1", mac="24:a4:3c:a1:00:01")
        d_rej = _ubnt_device(ip="10.0.1.2", mac="24:a4:3c:a1:00:02")
        d_default = _ubnt_device(ip="10.0.1.3", mac="24:a4:3c:a1:00:03")
        d_default.info["is_default"] = True
        d_fallback = _ubnt_device(ip=core.FALLBACK_IP, mac="24:a4:3c:a1:00:04")
        d_flagged = _ubnt_device(ip="10.0.1.5", mac="24:a4:3c:a1:00:05")
        with core.FACTORY_LOGINS_LOCK:
            core.FACTORY_LOGINS_FOUND["24:a4:3c:a1:00:05"] = ["ubnt", "ubnt"]

        for d in (d_unreach, d_rej, d_default, d_fallback, d_flagged):
            inv.devices[d.key] = d

        # Pre-populate checked with the 3 bypass devices to prove they STILL get probed
        checked = {
            "24:a4:3c:a1:00:03",
            "24:a4:3c:a1:00:04",
            "24:a4:3c:a1:00:05",
        }
        probed_ips = []

        def handler(login, cmd, t, s, ct):
            probed_ips.append(login.ip)
            if login.ip == "10.0.1.1":
                raise sshcommon.SSHError("timeout", "unreachable")
            raise sshcommon.SSHError("denied", "auth")

        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)),
        ):
            credprobe.probe_inventory(inv, self._make_opts(), checked=checked)

        # Unreachable device MUST NOT poison checked; rejected device IS added
        self.assertNotIn("24:a4:3c:a1:00:01", checked)
        self.assertIn("24:a4:3c:a1:00:02", checked)
        # All 3 bypass devices WERE probed despite being in checked
        self.assertIn("10.0.1.3", probed_ips)
        self.assertIn(core.FALLBACK_IP, probed_ips)
        self.assertIn("10.0.1.5", probed_ips)

    def test_targets_set_unhashable_device_and_routed_via_map(self):
        inv = core.Inventory()
        mac = "24:a4:3c:b1:00:01"
        d = core.Device(key=mac, mac=mac, ips=["10.20.0.5"])
        d.ports = None  # Routed device without local port scan
        inv.devices[d.key] = d
        hop = sshcommon.Login("10.0.0.1", 22, "admin", "pw", "ubnt-001122334455", self.kh_path)

        seen_via = []

        def handler(login, cmd, t, s, ct):
            seen_via.append((login.ip, login.port, login.via))
            return sshcommon.Result(0, "", "")

        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)),
            mock.patch.object(credprobe, "_tcp_probe_port", side_effect=AssertionError("Must not local TCP-probe routed hop")),
        ):
            # Passing a set of MACs / keys must NEVER raise TypeError: unhashable type: 'Device'
            hits = credprobe.probe_inventory(
                inv,
                self._make_opts(save_device_credentials=False),
                targets={mac},
                via_map={mac: (hop,)},
            )
        self.assertEqual(hits, 1)
        self.assertEqual(len(seen_via), 1)
        self.assertEqual(seen_via[0][0], "10.20.0.5")
        self.assertEqual(seen_via[0][1], 22)
        self.assertEqual(seen_via[0][2], (hop,))

    def test_parallel_probe_inventory_fast_stop_zero_cancelled_logs_and_multiround_stats(self):
        inv = core.Inventory()
        for i in range(12):
            d = _ubnt_device(ip=f"10.0.2.{i + 1}", mac=f"24:a4:3c:c1:00:{i:02x}")
            inv.devices[d.key] = d

        # 1. Parallel timing: 12 devices * 80ms with 6 workers should take ~0.2s, well under 1.0s
        def slow_hit(login, cmd, t, s, ct):
            time.sleep(0.08)
            return sshcommon.Result(0, "", "")

        stats = {}
        t0 = time.monotonic()
        with mock.patch.object(credprobe, "sshrun", _FakeSSH(slow_hit)):
            hits = credprobe.probe_inventory(
                inv, self._make_opts(save_device_credentials=False), stats=stats
            )
        elapsed = time.monotonic() - t0
        self.assertEqual(hits, 12)
        self.assertLess(elapsed, 1.0, f"Expected parallel execution <1s, took {elapsed:.2f}s")
        self.assertEqual(stats, {"probed": 12, "hits": 12, "saved": 0})

        # 2. Multi-round stats accumulation (does not overwrite prior round)
        inv2 = core.Inventory()
        d_extra = _ubnt_device(ip="10.0.2.99", mac="24:a4:3c:c1:00:99")
        inv2.devices[d_extra.key] = d_extra
        store = _FakeCredStore(save_result=True)
        saved_cb = []
        opts2 = self._make_opts(
            check_default_login=False,
            selected_logins=[("ops", "Secr3t")],
            save_device_credentials=True,
        )
        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(lambda *a: sshcommon.Result(0, "", ""))),
            mock.patch.object(credprobe, "credstore", store),
        ):
            # A saved login goes to no device a scan finds, only to one picked by hand
            self.assertEqual(credprobe.probe_inventory(inv2, opts2, stats=dict(stats)), 0)
            opts2.hand_picked = True
            hits2 = credprobe.probe_inventory(
                inv2, opts2, on_saved=lambda m, u, p: saved_cb.append((m, u, p)), stats=stats,
                targets={"24:a4:3c:c1:00:99"},
            )
        self.assertEqual(hits2, 1)
        self.assertEqual(stats, {"probed": 13, "hits": 13, "saved": 1})
        self.assertEqual(saved_cb, [("24:a4:3c:c1:00:99", "ops", 22)])
        self.assertEqual(opts2.probe_saved_logins, {"24:a4:3c:c1:00:99": {"user": "ops", "port": 22}})

        # 3. Cooperative stop: fast exit & ZERO CancelledError worker error logs
        stop = threading.Event()
        logs = []

        def interruptible(login, cmd, t, s, ct):
            if s is not None:
                s.wait(1.0)
            raise sshcommon.SSHError("stopped", "cancelled")

        def trigger_stop():
            time.sleep(0.05)
            stop.set()

        t_stop = threading.Thread(target=trigger_stop, daemon=True)
        t_stop.start()
        t1 = time.monotonic()
        with mock.patch.object(credprobe, "sshrun", _FakeSSH(interruptible)):
            credprobe.probe_inventory(inv, self._make_opts(), log=logs.append, stop=stop)
        stop_elapsed = time.monotonic() - t1
        t_stop.join(timeout=1.0)
        self.assertLess(stop_elapsed, 0.8)
        self.assertFalse(any("worker error" in m.lower() for m in logs), f"Unexpected worker errors: {logs}")


class TestIsolatedSubprocessImport(unittest.TestCase):
    def test_import_without_credstore_sshrun_asyncssh(self):
        repo_src = str(Path(__file__).resolve().parent.parent / "src")
        code = (
            f"import sys\n"
            f"sys.path.insert(0, {repo_src!r})\n"
            "for mod in ('opendisco.credstore', 'opendisco.sshrun', 'asyncssh'):\n"
            "    sys.modules[mod] = None\n"
            "from opendisco import credprobe\n"
            "assert credprobe.credstore is None, credprobe.credstore\n"
            "assert credprobe.sshrun is None, credprobe.sshrun\n"
            "assert credprobe.ssh_backend_available() is False\n"
            "assert credprobe.has_saved_login('24:a4:3c:11:22:33') is False\n"
            "print('ISOLATED_OK')\n"
        )
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=repo_src)
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("ISOLATED_OK", proc.stdout)


class TestWave4CredprobeRegressions(CredProbeBaseTest):
    def test_f5_multi_ip_secondary_probed_when_deep_checks_on_empty_ports(self):
        d = core.Device(key="24:a4:3c:f5:00:01", mac="24:a4:3c:f5:00:01", ips=["169.254.1.20", "10.0.5.42"])
        d.ports = []
        d.services = {}
        tcp_calls = []

        def fake_tcp(ip, port, timeout=1.5):
            tcp_calls.append((ip, port))
            if (ip, port) == ("10.0.5.42", 22):
                return ("ssh", "SSH-2.0-dropbear")
            return (None, "")

        fake_ssh = _FakeSSH(lambda *a: sshcommon.Result(0, "", ""))
        with (
            mock.patch.object(credprobe, "_tcp_probe_port", side_effect=fake_tcp),
            mock.patch.object(credprobe, "sshrun", fake_ssh),
        ):
            res = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)
        self.assertEqual(res.status, "hit")
        self.assertIn(("10.0.5.42", 22), tcp_calls)

    def test_f9_cli_alias_round_marks_probed_ubiquiti_keys_when_checked_is_none(self):
        import ipaddress

        inv = core.Inventory()
        u = _ubnt_device(ip="10.99.0.10", mac="24:a4:3c:f9:00:01")
        u_nomac = core.Device(key="ip:10.99.0.11", mac=None, ips=["10.99.0.11"])
        u_nomac.console = True
        u_nomac.ports = [22]
        u_nomac.services = {22: "ssh"}
        cisco = core.Device(key="00:1a:2b:99:00:01", mac="00:1a:2b:99:00:01", ips=["10.99.0.12"])
        cisco.lldp["system"] = "Cisco Switch"
        for dev in (u, u_nomac, cisco):
            inv.devices[dev.key] = dev

        opts = core.parse_args(["--check-default-login"])
        probed_this_scan: set = set()
        stats = {"probed": 0}
        fake_ssh = _FakeSSH(lambda *a: (_ for _ in ()).throw(sshcommon.SSHError("denied", "auth")))
        with (
            mock.patch.object(credprobe, "sshrun", fake_ssh),
        ):
            core._probe_alias_round(
                inv, [ipaddress.IPv4Network("10.99.0.0/24")], {}, opts, lambda m: None,
                probed_this_scan=probed_this_scan, checked=None, stats=stats,
            )
        self.assertIn(u.key, probed_this_scan)
        self.assertIn(u_nomac.key, probed_this_scan)
        self.assertNotIn(cisco.key, probed_this_scan)
        self.assertEqual(stats["probed"], 2)

    def test_f12_cli_check_default_login_help_text_matches_current_behavior(self):
        import contextlib
        import io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit):
                core.parse_args(["--help"])
        help_text = " ".join(buf.getvalue().split())
        self.assertIn("ubnt/ubnt", help_text)
        self.assertIn("one attempt per device", help_text)
        self.assertNotIn("HTTPS/HTTP", help_text)
        self.assertIn("never saved", help_text)


if __name__ == "__main__":
    unittest.main()


class TestOneAttemptPerPairPerDevice(CredProbeBaseTest):
    """Each login pair reaches a device at most once, over all its IPs and protocols; the user's
    saved logins never go over the web fallback; the probe keeps its own known_hosts."""

    def test_no_pair_sent_twice_and_saved_logins_ssh_only(self):
        d = _ubnt_device(ip="10.0.2.1", mac="24:a4:3c:a2:00:01", console=True)
        d.add_ip("169.254.2.1")
        sent = []

        def handler(login, cmd, t, s, ct):
            sent.append(("ssh", login.ip, login.user, login.password))
            if len(sent) <= 2:
                raise sshcommon.SSHError("denied", "auth")
            raise sshcommon.SSHError("dropped", "timeout")  # e.g. fail2ban after two

        def http(d_, ip, candidates, **kw):
            for user, password in candidates:
                sent.append(("http", ip, user, password))
            return credprobe.ProbeResult("unreachable")

        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)),
            mock.patch.object(credprobe, "has_saved_login", return_value=False),
        ):
            res = credprobe.probe_device(d, True, [("admin", "S4vedPass!")], False,
                                         known_hosts=self.kh_path)
        pairs = [(u, p) for _, _, u, p in sent]
        self.assertEqual(len(pairs), len(set(pairs)), sent)
        self.assertEqual(res.attempts, len(set(pairs)))
        self.assertNotIn(("http", "admin", "S4vedPass!"), [(k, u, p) for k, _, u, p in sent])
        for kind, _, user, password in sent:
            if kind == "http":
                self.assertTrue(credprobe._is_factory_pair(user, password))

    def test_device_marked_checked_once_a_login_was_sent(self):
        inv = core.Inventory()
        d = _ubnt_device(ip="10.0.2.2", mac="24:a4:3c:a2:00:02")
        inv.devices[d.key] = d

        def handler(login, cmd, t, s, ct):
            raise sshcommon.SSHError("dropped", "timeout")

        checked = set()
        opts = SimpleNamespace(check_default_login=True, selected_logins=[], save_device_credentials=False,
                               probe_saved_logins={}, ssh_ports=[22], https_ports=[443])
        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)),
        ):
            credprobe.probe_inventory(inv, opts, checked=checked)
        self.assertIn("24:a4:3c:a2:00:02", checked)

    def test_probe_ignores_the_apps_known_hosts(self):
        self.assertNotEqual(credprobe.PROBE_KNOWN_HOSTS.name, "known_hosts")
        d = _ubnt_device(ip="10.0.2.3", mac="24:a4:3c:a2:00:03")
        app_kh = self.tmp_dir / "app" / "known_hosts"
        probe_kh = self.tmp_dir / "probe" / "probe_known_hosts"
        used = []

        def handler(login, cmd, t, s, ct):
            used.append(Path(login.known_hosts))
            raise sshcommon.SSHError("denied", "auth")

        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)),
            mock.patch.object(credprobe, "PROBE_KNOWN_HOSTS", probe_kh),
        ):
            credprobe.probe_device(d, True, [], False, opts=SimpleNamespace(known_hosts=app_kh))
        self.assertTrue(used)
        self.assertTrue(all(p == probe_kh for p in used), used)

    def test_hard_cap_of_five_factory_logins_per_mac_over_a_scan(self):
        inv = core.Inventory()
        d = _ubnt_device(ip="10.0.2.4", mac="24:a4:3c:a2:00:04", console=True)
        d.add_ip("169.254.2.4")
        inv.devices[d.key] = d
        sent = []

        def handler(login, cmd, t, s, ct):
            sent.append((login.ip, login.user, login.password))
            raise sshcommon.SSHError("denied", "auth")

        def http(d_, ip, candidates, **kw):
            sent.extend((ip, u, p) for u, p in candidates)
            return credprobe.ProbeResult("rejected")

        opts = SimpleNamespace(check_default_login=True, selected_logins=[], save_device_credentials=False,
                               probe_saved_logins={}, ssh_ports=[22], https_ports=[443])
        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)),
        ):
            for _round in range(4):  # alias/VLAN rounds, the final phase, a Recheck on the same opts
                credprobe.probe_inventory(inv, opts, targets={"24:a4:3c:a2:00:04"})
        self.assertEqual(len(sent), credprobe.MAX_FACTORY_PER_DEVICE, sent)
        self.assertEqual(opts.cred_ledger["24:a4:3c:a2:00:04"], credprobe.MAX_FACTORY_PER_DEVICE)


class TestCheckedDevicesRemembered(CredProbeBaseTest):
    """A MAC that was checked is not checked again, in this scan, a rescan or after a restart
    (the app keeps cred_checked and cred_attempts with its settings), unless it answers at
    another address or shows signs of a factory reset."""

    def _opts(self, attempts):
        return SimpleNamespace(check_default_login=True, selected_logins=[], save_device_credentials=False,
                               probe_saved_logins={}, ssh_ports=[22], https_ports=[443],
                               cred_attempts=attempts)

    def _run(self, inv, opts, checked):
        sent = []

        def handler(login, cmd, t, s, ct):
            sent.append(login.ip)
            raise sshcommon.SSHError("denied", "auth")

        with (
            mock.patch.object(credprobe, "sshrun", _FakeSSH(handler)),
        ):
            credprobe.probe_inventory(inv, opts, checked=checked)
        return sent

    def test_recorded_then_skipped_then_rechecked_at_a_new_address(self):
        mac = "24:a4:3c:a3:00:01"
        inv = core.Inventory()
        d = _ubnt_device(ip="10.0.3.1", mac=mac)
        inv.devices[d.key] = d
        checked, attempts = set(), {}

        first = self._run(inv, self._opts(attempts), checked)
        self.assertEqual(set(first), {"10.0.3.1"})
        self.assertIn(mac, checked)
        self.assertEqual(attempts[mac], {"ip": "10.0.3.1", "attempts": len(first)})

        # A rescan, or the app reopened with the same saved lists: nothing is sent.
        saved = (sorted(checked), {m: dict(r) for m, r in attempts.items()})
        self.assertEqual(self._run(inv, self._opts(dict(saved[1])), set(saved[0])), [])

        # Same MAC at another address: checked again, and the record follows it.
        inv2 = core.Inventory()
        moved = _ubnt_device(ip="10.0.3.9", mac=mac)
        inv2.devices[moved.key] = moved
        attempts2 = {m: dict(r) for m, r in saved[1].items()}
        again = self._run(inv2, self._opts(attempts2), set(saved[0]))
        self.assertEqual(set(again), {"10.0.3.9"})
        self.assertEqual(attempts2[mac], {"ip": "10.0.3.9", "attempts": len(first) + len(again)})

    def test_signs_of_factory_reset_check_a_known_mac_again(self):
        mac = "24:a4:3c:a3:00:02"
        inv = core.Inventory()
        d = _ubnt_device(ip="10.0.3.2", mac=mac)
        d.info["is_default"] = True
        inv.devices[d.key] = d
        attempts = {mac: {"ip": "10.0.3.2", "attempts": 1}}
        self.assertEqual(set(self._run(inv, self._opts(attempts), {mac})), {"10.0.3.2"})
