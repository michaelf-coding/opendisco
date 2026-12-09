"""Comprehensive headless test suite for src/opendisco/credprobe.py (#53-#60).

Exercises Ubiquiti factory-login detection end-to-end:
- All 4 factory pairs & device-family ordering
- Ubiquiti identification (primary/secondary OUIs, console, ubnt_packets, via, non-Ubiquiti)
- SSH error / exit-code / auth state machine & FACTORY-LOGIN preservation/clearing invariants
- Deep checks OFF targeted TCP banner probing & web port discovery
- checked-set poisoning prevention & bypass conditions
- Existing saved login still probing factory defaults
- Credential & host-key hygiene (never saving factory logins, 0o700 dir, host_key_alias)
- All 4 Ubiquiti HTTPS/HTTP profiles over real local TLS/HTTP ThreadingTCPServer
  including true positives AND false-positive traps + SSRF redirect checks
- Multi-IP ordering/fallback, MAC-less devices, routed via_map, unhashable Device targets
- Parallel probe_inventory(), cooperative stop without CancelledError logs, multi-round stats
- Isolated subprocess imports without credstore / sshrun / asyncssh (iOS / bare Linux)
"""

from __future__ import annotations

import datetime
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import socketserver
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, credprobe, devicetools, sshcommon  # noqa: E402


def _make_self_signed_cert(folder: Path) -> tuple[Path, Path]:
    """Generate a temporary self-signed TLS cert/key for 127.0.0.1."""
    cert_path = folder / "server.crt"
    key_path = folder / "server.key"
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import ipaddress

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return cert_path, key_path
    except Exception:
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key_path), "-out", str(cert_path),
                "-days", "1", "-subj", "/CN=127.0.0.1",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return cert_path, key_path


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _start_mock_server(handler_cls, tls_files: tuple[Path, Path] | None = None):
    srv = _ThreadedHTTPServer(("127.0.0.1", 0), handler_cls)
    if tls_files is not None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(tls_files[0]), keyfile=str(tls_files[1]))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, port, t


def _stop_mock_server(srv, t):
    srv.shutdown()
    srv.server_close()
    t.join(timeout=2.0)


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

    def test_factory_pairs_family_ordering_and_gateway_fw_platform(self):
        # All 4 factory pairs are registered in FACTORY_PAIRS & devicetools & core
        expected_all = [("ubnt", "ubnt"), ("ui", "ui"), ("root", "ubnt"), ("root", "ui")]
        self.assertEqual(credprobe.FACTORY_PAIRS, expected_all)
        self.assertEqual(frozenset(expected_all), core.FACTORY_LOGIN_PAIRS)
        self.assertEqual(set(expected_all), devicetools.FACTORY_LOGINS)

        # UniFi OS console gets all 4
        d_cons = core.Device(key="24:a4:3c:00:00:10", mac="24:a4:3c:00:00:10", ips=["10.0.0.10"])
        d_cons.console = True
        self.assertEqual(credprobe.factory_pairs_for(d_cons), expected_all)

        # Gateway where model_code is human-readable but fw_platform is UDMPRO
        d_gw = core.Device(key="24:a4:3c:00:00:11", mac="24:a4:3c:00:00:11", ips=["10.0.0.11"])
        d_gw.info["model"] = "UniFi Dream Machine Pro"
        d_gw.info["platform"] = "UDMPRO"
        self.assertEqual(credprobe.factory_pairs_for(d_gw), expected_all)

        # Gateway via model_code USG / UCG
        for code in ("USG", "UCG-Ultra", "UXG-Pro", "UNVR"):
            d_g = core.Device(key="24:a4:3c:00:00:12", mac="24:a4:3c:00:00:12", ips=["10.0.0.12"])
            d_g.info["model"] = code
            self.assertEqual(credprobe.factory_pairs_for(d_g), expected_all)

        # UniFi AP / Switch gets ubnt/ubnt + ui/ui
        d_ap = core.Device(key="24:a4:3c:00:00:13", mac="24:a4:3c:00:00:13", ips=["10.0.0.13"])
        d_ap.info["platform"] = "U7PG2"
        d_ap.info["firmware"] = "BZ.qca956x.6.6.77"
        self.assertEqual(credprobe.factory_pairs_for(d_ap), [("ubnt", "ubnt"), ("ui", "ui")])

        # airMAX / EdgeOS / EdgeSwitch gets only ubnt/ubnt
        d_airmax = core.Device(key="24:a4:3c:00:00:14", mac="24:a4:3c:00:00:14", ips=["10.0.0.14"])
        d_airmax.info["firmware"] = "WA.ar934x.v8.7.11"
        self.assertEqual(credprobe.factory_pairs_for(d_airmax), [("ubnt", "ubnt")])

        d_edge = core.Device(key="24:a4:3c:00:00:15", mac="24:a4:3c:00:00:15", ips=["10.0.0.15"])
        d_edge.info["platform"] = "EdgeRouter-X"
        d_edge.info["firmware"] = "EdgeRouter.ER-e50.v2.0.9"
        self.assertEqual(credprobe.factory_pairs_for(d_edge), [("ubnt", "ubnt")])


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
                    mock.patch.object(credprobe, "_probe_http_login", return_value=None),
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
            mock.patch.object(credprobe, "_probe_http_login", return_value=None),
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
            mock.patch.object(credprobe, "_probe_http_login", return_value=None),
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

    def test_find_web_port_prefers_https_over_said_http(self):
        d = core.Device(key="24:a4:3c:80:00:02", mac="24:a4:3c:80:00:02", ips=["192.168.1.61"])
        d.info["web_port"] = 80
        d.ports = None

        probed = []

        def fake_probe(ip, port, timeout=1.5):
            probed.append(port)
            if port == 443:
                return ("https", "TLS")
            return ("http", "HTTP")

        with mock.patch.object(credprobe, "_tcp_probe_port", side_effect=fake_probe):
            res = credprobe._find_web_port(d, "192.168.1.61")
        self.assertEqual(res, (443, True))
        self.assertEqual(probed[0], 443)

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
            mock.patch.object(credprobe, "_probe_http_login", return_value=None),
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


class TestHTTPSProfilesAndTraps(CredProbeBaseTest):
    @classmethod
    def setUpClass(cls):
        cls._cert_dir = tempfile.TemporaryDirectory()
        cls.tls_files = _make_self_signed_cert(Path(cls._cert_dir.name))

    @classmethod
    def tearDownClass(cls):
        cls._cert_dir.cleanup()

    def _run_https_probe(self, handler_cls, use_tls=True, recheck=False, device=None, candidates=None):
        srv, port, thread = _start_mock_server(handler_cls, self.tls_files if use_tls else None)
        try:
            d = device or core.Device(key="24:a4:3c:90:00:01", mac="24:a4:3c:90:00:01", ips=["127.0.0.1"])
            proto = "https" if use_tls else "http"
            d.ports = [port]
            d.services = {port: proto}
            cands = candidates if candidates is not None else [("ubnt", "ubnt")]
            return credprobe._probe_http_login(d, "127.0.0.1", cands, port=port, use_tls=use_tls, recheck=recheck)
        finally:
            _stop_mock_server(srv, thread)

    def test_unifi_os_true_positive_logout_and_false_positive_traps(self):
        logout_seen = []

        class UniFiGood(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/api/system":
                    body = json.dumps({"hardware": {"shortname": "UDMPRO"}, "isSetup": True}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-CSRF-Token", "csrf-123")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                if self.path == "/api/auth/logout":
                    logout_seen.append(self.headers.get("Cookie", ""))
                    self.send_response(200)
                    self.end_headers()
                    return
                if self.path == "/api/auth/login":
                    data = json.loads(raw.decode())
                    if data["username"] == "ubnt" and data["password"] == "ubnt":
                        body = json.dumps({"unique_id": "u-1", "username": "ubnt", "roles": ["admin"]}).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Set-Cookie", "TOKEN=jwt-secret-token; Path=/; HttpOnly")
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    body = json.dumps({"code": "AUTHENTICATION_FAILED_INVALID_CREDENTIALS"}).encode()
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)

        res = self._run_https_probe(UniFiGood, candidates=[("ui", "ui"), ("ubnt", "ubnt")])
        self.assertIsNotNone(res)
        self.assertEqual(res.status, "hit")
        self.assertEqual((res.user, res.password), ("ubnt", "ubnt"))
        self.assertTrue(logout_seen)

        # Trap 1: 200 JSON with error / empty roles / deleted cookie MUST NOT be a hit
        for trap_body, trap_cookie in [
            ({"username": "ubnt", "error": "invalid credentials"}, ""),
            ({"username": "ubnt", "code": "AUTHENTICATION_FAILED"}, ""),
            ({"username": "ubnt", "success": False}, ""),
            ({"username": "ubnt", "roles": []}, "TOKEN=deleted; Max-Age=0"),
            ({"username": "ubnt", "roles": []}, "TOKEN=; Max-Age=0"),
        ]:
            class UniFiTrap(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    if self.path == "/api/system":
                        body = json.dumps({"ucoreVersion": "4.0", "isSetup": True}).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_response(200)
                    self.end_headers()

                def do_POST(self):
                    self.rfile.read(int(self.headers.get("Content-Length", "0")))
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    if trap_cookie:
                        self.send_header("Set-Cookie", trap_cookie)
                    self.end_headers()
                    self.wfile.write(json.dumps(trap_body).encode())

            res_trap = self._run_https_probe(UniFiTrap)
            self.assertIsNotNone(res_trap)
            self.assertNotEqual(res_trap.status, "hit", f"Trap triggered false positive: {trap_body} / {trap_cookie}")

    def test_airos8_true_positive_and_public_status_trap(self):
        class AirOS8Good(BaseHTTPRequestHandler):
            authed_tokens = set()

            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/api/auth":
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-CSRF-ID", "csrf8")
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                if self.path == "/status.cgi":
                    if self.headers.get("X-Auth-Token") in self.authed_tokens:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"host": {"hostname": "LBE-5AC"}}).encode())
                        return
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Set-Cookie", "AIROS_DEADBE=sess0; Path=/")
                self.end_headers()

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if self.path == "/api/auth":
                    body = json.loads(raw.decode())
                    if body == {"username": "ubnt", "password": "ubnt"}:
                        tok = "tok-valid-1"
                        self.authed_tokens.add(tok)
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("X-Auth-Token", tok)
                        self.end_headers()
                        self.wfile.write(b'{"ok": true}')
                        return
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()

        res = self._run_https_probe(AirOS8Good)
        self.assertEqual(res.status, "hit")

        # Trap: unauthenticated /status.cgi returns host JSON without credentials -> MUST NOT be hit!
        class AirOS8PublicStatusTrap(AirOS8Good):
            def do_GET(self):
                if self.path == "/status.cgi":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"host": {"hostname": "public-status"}}).encode())
                    return
                super().do_GET()

        res_pub = self._run_https_probe(AirOS8PublicStatusTrap)
        self.assertEqual(res_pub.status, "error")

        # Trap: 200 HTML login page on POST /api/auth -> rejected, not hit
        class AirOS8HtmlLoginTrap(AirOS8Good):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b'<form><input name="username"><input name="password"></form>')

        res_html = self._run_https_probe(AirOS8HtmlLoginTrap)
        self.assertEqual(res_html.status, "rejected")

    def test_airos6_multipart_and_urlencoded_plus_traps(self):
        seen_ctypes = []

        class AirOS6Multipart(BaseHTTPRequestHandler):
            authed = set()

            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/login.cgi":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Set-Cookie", "AIROS_SESSIONID=s6mp; Path=/")
                    self.end_headers()
                    self.wfile.write(
                        b'<form enctype="multipart/form-data"><input name="username"><input name="password"></form>'
                    )
                    return
                if self.path == "/status.cgi":
                    if "AIROS_SESSIONID=s6mp" in self.headers.get("Cookie", "") and "s6mp" in self.authed:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"host": {"hostname": "NSM5"}}).encode())
                        return
                    self.send_response(302)
                    self.send_header("Location", "/login.cgi")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                ct = self.headers.get("Content-Type", "")
                seen_ctypes.append(ct)
                body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8", "replace")
                if ct.startswith("multipart/form-data; boundary=") and 'name="username"' in body and "\r\nubnt\r\n" in body:
                    self.authed.add("s6mp")
                    self.send_response(302)
                    self.send_header("Location", "/status.cgi")
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header("Location", "/login.cgi")
                self.end_headers()

        res_mp = self._run_https_probe(AirOS6Multipart)
        self.assertEqual(res_mp.status, "hit")
        self.assertTrue(any(c.startswith("multipart/form-data; boundary=") for c in seen_ctypes))

        # Explicit urlencoded form
        seen_url = []

        class AirOS6UrlEncoded(BaseHTTPRequestHandler):
            authed = set()

            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/login.cgi":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Set-Cookie", "AIROS_SESSIONID=s6url; Path=/")
                    self.end_headers()
                    self.wfile.write(
                        b'<form enctype="application/x-www-form-urlencoded"><input name="username"><input name="password"></form>'
                    )
                    return
                if self.path == "/status.cgi" and "s6url" in self.authed and "AIROS_SESSIONID=s6url" in self.headers.get("Cookie", ""):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"interfaces": []}).encode())
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                seen_url.append(self.headers.get("Content-Type", ""))
                body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
                qs = urllib.parse.parse_qs(body)
                if qs.get("username") == ["ubnt"] and qs.get("password") == ["ubnt"]:
                    self.authed.add("s6url")
                    self.send_response(302)
                    self.send_header("Location", "/status.cgi")
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header("Location", "/login.cgi")
                self.end_headers()

        res_url = self._run_https_probe(AirOS6UrlEncoded)
        self.assertEqual(res_url.status, "hit")
        self.assertEqual(seen_url, ["application/x-www-form-urlencoded"])

        # Trap: 302 redirect back to /login.cgi MUST be rejected, not hit
        class AirOS6LoginRedirectTrap(AirOS6Multipart):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(302)
                self.send_header("Location", "/login.cgi?error=1")
                self.end_headers()

        res_redir = self._run_https_probe(AirOS6LoginRedirectTrap)
        self.assertEqual(res_redir.status, "rejected")

    def test_edgeos_true_positive_and_traps(self):
        class EdgeOSGood(BaseHTTPRequestHandler):
            authed = set()

            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Set-Cookie", "PHPSESSID=edge123; Path=/")
                    self.end_headers()
                    self.wfile.write(b'<title>EdgeOS</title><form><input name="username"><input name="password"></form>')
                    return
                if self.path == "/api/edge/get.json?data=sys_info":
                    if "PHPSESSID=edge123" in self.headers.get("Cookie", "") and "edge123" in self.authed:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"success": True, "GET": {"sys_info": {}}}).encode())
                        return
                    self.send_response(403)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
                qs = urllib.parse.parse_qs(body)
                if qs.get("username") == ["ubnt"] and qs.get("password") == ["ubnt"]:
                    self.authed.add("edge123")
                    self.send_response(302)
                    self.send_header("Location", "/")
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()

        res = self._run_https_probe(EdgeOSGood)
        self.assertEqual(res.status, "hit")

        # Trap 1: 302 redirect to /login -> rejected
        res_bad = self._run_https_probe(EdgeOSGood, candidates=[("ubnt", "wrong")])
        self.assertEqual(res_bad.status, "rejected")

        # Trap 2: Public unauthenticated /api/edge/get.json -> error (NOT hit)
        class EdgeOSPublicTrap(EdgeOSGood):
            def do_GET(self):
                if self.path == "/api/edge/get.json?data=sys_info":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"success": True}).encode())
                    return
                super().do_GET()

        res_pub = self._run_https_probe(EdgeOSPublicTrap)
        self.assertEqual(res_pub.status, "error")

    def test_generic_server_receives_zero_posts(self):
        posts = []

        class GenericServer(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>Welcome to Apache</body></html>")

            def do_POST(self):
                posts.append(self.path)
                self.send_response(200)
                self.end_headers()

        res = self._run_https_probe(GenericServer)
        self.assertIsNone(res)
        self.assertEqual(posts, [])

    def test_same_ip_http_to_https_upgrade_and_cross_host_ssrf_rejection(self):
        # Verify helper directly for SSRF traps
        self.assertEqual(credprobe._same_host_https_redirect("127.0.0.1", "https://127.0.0.1:8443/"), 8443)
        self.assertIsNone(credprobe._same_host_https_redirect("127.0.0.1", "https://evil.example/"))
        self.assertIsNone(credprobe._same_host_https_redirect("127.0.0.1", "https://169.254.169.254/latest"))
        self.assertIsNone(credprobe._same_host_https_redirect("127.0.0.1", "http://127.0.0.1:8443/"))

        # End-to-end: HTTP server redirects same-IP to our live TLS UniFi OS server
        class UniFiTarget(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/api/system":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"ucoreVersion": "4.1", "isSetup": True}).encode())
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if self.path == "/api/auth/login":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"unique_id": "u-9", "roles": ["owner"]}).encode())
                    return
                self.send_response(200)
                self.end_headers()

        tls_srv, tls_port, tls_t = _start_mock_server(UniFiTarget, self.tls_files)
        try:
            class SameHostRedirector(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    self.send_response(301)
                    self.send_header("Location", f"https://127.0.0.1:{tls_port}/")
                    self.end_headers()

            res = self._run_https_probe(SameHostRedirector, use_tls=False)
            self.assertIsNotNone(res)
            self.assertEqual(res.status, "hit")
            self.assertEqual(res.proto, "https")
            self.assertEqual(res.port, tls_port)

            class CrossHostRedirector(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    self.send_response(302)
                    self.send_header("Location", f"https://127.0.0.2:{tls_port}/")
                    self.end_headers()

            res_ssrf = self._run_https_probe(CrossHostRedirector, use_tls=False)
            self.assertIsNone(res_ssrf)
        finally:
            _stop_mock_server(tls_srv, tls_t)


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
            mock.patch.object(credprobe, "_probe_http_login", return_value=None),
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
            hits2 = credprobe.probe_inventory(
                inv2, opts2, on_saved=lambda m, u, p: saved_cb.append((m, u, p)), stats=stats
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
    @classmethod
    def setUpClass(cls):
        cls._cert_dir = tempfile.TemporaryDirectory()
        cls.tls_files = _make_self_signed_cert(Path(cls._cert_dir.name))

    @classmethod
    def tearDownClass(cls):
        cls._cert_dir.cleanup()

    def test_f1_ssh_timeout_http_fallback_preserves_root_factory_and_skips_root_on_unifi_os(self):
        posted_users = []

        class UniFiRejectAll(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/api/system":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-CSRF-Token", "tok-1")
                    self.end_headers()
                    self.wfile.write(json.dumps({"hardware": {"shortname": "UDMPRO"}, "isSetup": True}).encode())
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                data = json.loads(raw.decode())
                posted_users.append(data.get("username"))
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"code": "AUTHENTICATION_FAILED_INVALID_CREDENTIALS"}).encode())

        srv, port, thread = _start_mock_server(UniFiRejectAll, self.tls_files)
        try:
            mac = "24:a4:3c:f1:00:01"
            d = core.Device(key=mac, mac=mac, ips=["127.0.0.1"])
            d.console = True
            d.ports = [22, port]
            d.services = {22: "ssh", port: "https"}
            with core.FACTORY_LOGINS_LOCK:
                core.FACTORY_LOGINS_FOUND[mac] = ["root", "ubnt"]

            fake_ssh = _FakeSSH(lambda *a: (_ for _ in ()).throw(sshcommon.SSHError("timed out", "timeout")))
            with (
                mock.patch.object(credprobe, "sshrun", fake_ssh),
                mock.patch.object(credprobe, "_probeable_ip", return_value=True),
            ):
                res = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)
            self.assertEqual(res.status, "unreachable")
            self.assertEqual(core.device_factory_login(d), ("root", "ubnt"))
            self.assertNotIn("root", posted_users)
        finally:
            _stop_mock_server(srv, thread)

    def test_f2_unifi_and_airos8_403_csrf_and_lockout_preserve_factory_login(self):
        for payload in (
            {"code": "CSRF_INVALID", "message": "Invalid CSRF token"},
            {"code": "AUTHENTICATION_FAILED_LIMIT_REACHED", "message": "Too many attempts"},
        ):
            with self.subTest(payload=payload):
                class UniFi403(BaseHTTPRequestHandler):
                    def log_message(self, *args):
                        pass

                    def do_GET(self):
                        if self.path == "/api/system":
                            self.send_response(200)
                            self.send_header("Content-Type", "application/json")
                            self.end_headers()
                            self.wfile.write(json.dumps({"ucoreVersion": "4.0", "isSetup": True}).encode())
                            return
                        self.send_response(404)
                        self.end_headers()

                    def do_POST(self):
                        self.rfile.read(int(self.headers.get("Content-Length", "0")))
                        self.send_response(403)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps(payload).encode())

                srv, port, thread = _start_mock_server(UniFi403, self.tls_files)
                try:
                    mac = "24:a4:3c:f2:00:01"
                    d = core.Device(key=mac, mac=mac, ips=["127.0.0.1"])
                    d.ports = [port]
                    d.services = {port: "https"}
                    with core.FACTORY_LOGINS_LOCK:
                        core.FACTORY_LOGINS_FOUND[mac] = ["ubnt", "ubnt"]
                    with (
                        mock.patch.object(credprobe, "ssh_backend_available", return_value=False),
                        mock.patch.object(credprobe, "_probeable_ip", return_value=True),
                    ):
                        res = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)
                    self.assertEqual(res.status, "error")
                    self.assertEqual(core.device_factory_login(d), ("ubnt", "ubnt"))
                finally:
                    _stop_mock_server(srv, thread)

        # airOS 8 403 -> error, preserves FACTORY-LOGIN
        class AirOS8_403(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/api/auth":
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-CSRF-ID", "csrf-8")
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                self.send_response(200)
                self.send_header("Set-Cookie", "AIROS_ABC123=s0; Path=/")
                self.end_headers()

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(403)
                self.end_headers()

        srv, port, thread = _start_mock_server(AirOS8_403, self.tls_files)
        try:
            mac = "24:a4:3c:f2:00:02"
            d = core.Device(key=mac, mac=mac, ips=["127.0.0.1"])
            d.ports = [port]
            d.services = {port: "https"}
            with core.FACTORY_LOGINS_LOCK:
                core.FACTORY_LOGINS_FOUND[mac] = ["ubnt", "ubnt"]
            with (
                mock.patch.object(credprobe, "ssh_backend_available", return_value=False),
                mock.patch.object(credprobe, "_probeable_ip", return_value=True),
            ):
                res = credprobe.probe_device(d, True, [], False, known_hosts=self.kh_path)
            self.assertEqual(res.status, "error")
            self.assertEqual(core.device_factory_login(d), ("ubnt", "ubnt"))
        finally:
            _stop_mock_server(srv, thread)

    def test_f3_wave_status_cgi_redirect_uses_api_status(self):
        class WaveSPA(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/api/auth":
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-CSRF-ID", "w-csrf")
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                if self.path == "/status.cgi":
                    self.send_response(302)
                    self.send_header("Location", "/")
                    self.end_headers()
                    return
                if self.path == "/api/status":
                    if self.headers.get("X-Auth-Token") == "wave-tok":
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"host": {"hostname": "Wave-AP"}}).encode())
                        return
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                body = json.loads(raw.decode())
                if self.path == "/api/auth" and body == {"username": "ubnt", "password": "ubnt"}:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-Auth-Token", "wave-tok")
                    self.end_headers()
                    self.wfile.write(b'{"ok": true}')
                    return
                self.send_response(401)
                self.end_headers()

            def do_DELETE(self):
                self.send_response(200)
                self.end_headers()

        srv, port, thread = _start_mock_server(WaveSPA, self.tls_files)
        try:
            d = core.Device(key="24:a4:3c:f3:00:01", mac="24:a4:3c:f3:00:01", ips=["127.0.0.1"])
            d.ports = [port]
            d.services = {port: "https"}
            res = credprobe._probe_http_login(d, "127.0.0.1", [("ubnt", "ubnt")], port=port, use_tls=True)
            self.assertIsNotNone(res)
            self.assertEqual(res.status, "hit")
        finally:
            _stop_mock_server(srv, thread)

    def test_f4_https_saved_login_hit_never_stores_web_port_as_ssh_port(self):
        class UniFiSaved(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/api/system":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"ucoreVersion": "4.0", "isSetup": True}).encode())
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if self.path == "/api/auth/login":
                    data = json.loads(raw.decode())
                    if data.get("username") == "netops" and data.get("password") == "Str0ng!":
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"unique_id": "u-1", "roles": ["admin"]}).encode())
                        return
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"code":"INVALID_CREDENTIALS"}')

        srv, port, thread = _start_mock_server(UniFiSaved, self.tls_files)
        try:
            mac = "24:a4:3c:f4:00:01"
            d = core.Device(key=mac, mac=mac, ips=["127.0.0.1"])
            d.ports = [port]
            d.services = {port: "https"}
            inv = core.Inventory()
            inv.devices[d.key] = d
            store = _FakeCredStore(save_result=True)
            saved_cb = []
            opts = SimpleNamespace(
                check_default_login=False,
                selected_logins=[("netops", "Str0ng!")],
                save_device_credentials=True,
                known_hosts=self.kh_path,
                probe_saved_logins={},
                ssh_ports=[22],
                https_ports=[port],
            )
            with (
                mock.patch.object(credprobe, "ssh_backend_available", return_value=False),
                mock.patch.object(credprobe, "credstore", store),
                mock.patch.object(credprobe, "_probeable_ip", return_value=True),
            ):
                hits = credprobe.probe_inventory(inv, opts, on_saved=lambda m, u, p: saved_cb.append((m, u, p)))
            # The user's own saved logins are never sent over the web fallback: SSH only.
            self.assertEqual(hits, 0)
            self.assertEqual(opts.probe_saved_logins, {})
            self.assertEqual(saved_cb, [])
            self.assertEqual(store.saved_calls, [])
        finally:
            _stop_mock_server(srv, thread)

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

    def test_f6_malformed_redirect_ports_rejected_cleanly(self):
        for bad_loc in (
            "https://127.0.0.1:99999/",
            "https://127.0.0.1:abc/",
            "https://127.0.0.1:-1/",
            "https://127.0.0.1:0/",
        ):
            self.assertIsNone(credprobe._same_host_https_redirect("127.0.0.1", bad_loc), bad_loc)

        class BadRedirectServer(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(301)
                self.send_header("Location", "https://127.0.0.1:99999/")
                self.end_headers()

        srv, port, thread = _start_mock_server(BadRedirectServer, None)
        try:
            d = core.Device(key="24:a4:3c:f6:00:01", mac="24:a4:3c:f6:00:01", ips=["127.0.0.1"])
            d.ports = [port]
            d.services = {port: "http"}
            res = credprobe._probe_http_login(d, "127.0.0.1", [("ubnt", "ubnt")], port=port, use_tls=False)
            self.assertIsNone(res)
        finally:
            _stop_mock_server(srv, thread)

    def test_f7_csrf_and_cookie_rotation_persisted_across_attempts(self):
        # 1. airOS 8 rotates X-CSRF-ID + AIROS_* cookie on attempt 1 (401)
        class AirOS8Rotating(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/api/auth":
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-CSRF-ID", "csrf-v1")
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                if self.path == "/api/status":
                    if self.headers.get("X-Auth-Token") == "rot-tok":
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"host": {"hostname": "Rot-AC"}}).encode())
                        return
                    self.send_response(401)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Set-Cookie", "AIROS_ROT=c1; Path=/")
                self.end_headers()

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                body = json.loads(raw.decode())
                if body == {"username": "ubnt", "password": "ubnt"}:
                    self.send_response(401)
                    self.send_header("X-CSRF-ID", "csrf-v2")
                    self.send_header("Set-Cookie", "AIROS_ROT=c2; Path=/")
                    self.end_headers()
                    return
                if (
                    body == {"username": "ui", "password": "ui"}
                    and self.headers.get("X-CSRF-ID") == "csrf-v2"
                    and "AIROS_ROT=c2" in self.headers.get("Cookie", "")
                ):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-Auth-Token", "rot-tok")
                    self.end_headers()
                    self.wfile.write(b'{"ok": true}')
                    return
                self.send_response(403)
                self.end_headers()

            def do_DELETE(self):
                self.send_response(200)
                self.end_headers()

        srv, port, thread = _start_mock_server(AirOS8Rotating, self.tls_files)
        try:
            d = core.Device(key="24:a4:3c:f7:00:01", mac="24:a4:3c:f7:00:01", ips=["127.0.0.1"])
            res = credprobe._probe_http_login(
                d, "127.0.0.1", [("ubnt", "ubnt"), ("ui", "ui")], port=port, use_tls=True
            )
            self.assertIsNotNone(res)
            self.assertEqual(res.status, "hit")
            self.assertEqual((res.user, res.password), ("ui", "ui"))
        finally:
            _stop_mock_server(srv, thread)

        # 2. EdgeOS rotates PHPSESSID on attempt 1 (200 login form)
        class EdgeOSRotating(BaseHTTPRequestHandler):
            authed = set()

            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Set-Cookie", "PHPSESSID=sess1; Path=/")
                    self.end_headers()
                    self.wfile.write(b'<title>EdgeOS</title><form><input name="username"><input name="password"></form>')
                    return
                if self.path == "/api/edge/get.json?data=sys_info":
                    if "PHPSESSID=sess2" in self.headers.get("Cookie", "") and "sess2" in self.authed:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"success": True}).encode())
                        return
                    self.send_response(403)
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                qs = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
                if qs.get("username") == ["ubnt"]:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Set-Cookie", "PHPSESSID=sess2; Path=/")
                    self.end_headers()
                    self.wfile.write(b'<form><input name="username"><input name="password"></form>')
                    return
                if qs.get("username") == ["admin"] and "PHPSESSID=sess2" in self.headers.get("Cookie", ""):
                    self.authed.add("sess2")
                    self.send_response(302)
                    self.send_header("Location", "/")
                    self.end_headers()
                    return
                self.send_response(403)
                self.end_headers()

        srv2, port2, thread2 = _start_mock_server(EdgeOSRotating, self.tls_files)
        try:
            d2 = core.Device(key="24:a4:3c:f7:00:02", mac="24:a4:3c:f7:00:02", ips=["127.0.0.1"])
            res2 = credprobe._probe_http_login(
                d2, "127.0.0.1", [("ubnt", "ubnt"), ("admin", "good")], port=port2, use_tls=True
            )
            self.assertIsNotNone(res2)
            self.assertEqual(res2.status, "hit")
            self.assertEqual((res2.user, res2.password), ("admin", "good"))
        finally:
            _stop_mock_server(srv2, thread2)

    def test_f8_airos6_multipart_not_shadowed_by_inline_js_urlencoded(self):
        seen_ct = []

        class AirOS6WithJS(BaseHTTPRequestHandler):
            authed = set()

            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path == "/login.cgi":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Set-Cookie", "AIROS_SESSIONID=jsmp; Path=/")
                    self.end_headers()
                    self.wfile.write(
                        b'<script>var ajaxCT = "application/x-www-form-urlencoded";</script>'
                        b'<form enctype="multipart/form-data"><input name="username"><input name="password"></form>'
                    )
                    return
                if (
                    self.path == "/status.cgi"
                    and "jsmp" in self.authed
                    and "AIROS_SESSIONID=jsmp" in self.headers.get("Cookie", "")
                ):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"host": {"hostname": "NS5M"}}).encode())
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                ct = self.headers.get("Content-Type", "")
                seen_ct.append(ct)
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if ct.startswith("multipart/form-data; boundary="):
                    self.authed.add("jsmp")
                    self.send_response(302)
                    self.send_header("Location", "/status.cgi")
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header("Location", "/login.cgi")
                self.end_headers()

        srv, port, thread = _start_mock_server(AirOS6WithJS, self.tls_files)
        try:
            d = core.Device(key="24:a4:3c:f8:00:01", mac="24:a4:3c:f8:00:01", ips=["127.0.0.1"])
            res = credprobe._probe_http_login(d, "127.0.0.1", [("ubnt", "ubnt")], port=port, use_tls=True)
            self.assertIsNotNone(res)
            self.assertEqual(res.status, "hit")
            self.assertTrue(any(c.startswith("multipart/form-data;") for c in seen_ct))
        finally:
            _stop_mock_server(srv, thread)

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
            mock.patch.object(credprobe, "_probe_http_login", return_value=None),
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
        help_text = buf.getvalue()
        self.assertIn("ui/ui", help_text)
        self.assertIn("root/ubnt", help_text)
        self.assertIn("HTTPS/HTTP", help_text)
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
            mock.patch.object(credprobe, "_probe_http_login", side_effect=http),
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
            mock.patch.object(credprobe, "_probe_http_login", return_value=None),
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
            mock.patch.object(credprobe, "_probe_http_login", return_value=None),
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
            mock.patch.object(credprobe, "_probe_http_login", side_effect=http),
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
            mock.patch.object(credprobe, "_probe_http_login", return_value=None),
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
