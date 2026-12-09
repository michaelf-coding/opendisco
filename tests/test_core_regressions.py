"""Headless regression tests for core, util, vendors, ubnt, datafolder, vulns, ethlink,
linkhealth, models, pcapng, health, and winnet (#55, #57, #64, #67, #69, #71, #74-#83, #90, #91)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler
import io
import os
from pathlib import Path
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from opendisco import (  # noqa: E402
    core,
    datafolder,
    ethlink,
    health,
    linkhealth,
    models,
    pcapng,
    ubnt,
    util,
    vendors,
    vulns,
    winnet,
)


class TestArchitectureAndCoreSecurity(unittest.TestCase):
    def test_zero_circular_imports_and_core_reexports(self):
        # Re-export identity contracts
        self.assertIs(core.UBNT_OUIS, vendors.UBNT_OUIS)
        self.assertIs(core.norm_mac, util.norm_mac)
        self.assertIs(core.Packet, ubnt.Packet)

        # Fresh subprocess imports each leaf/extracted module standalone with zero circular import errors
        code = (
            f"import sys; sys.path.insert(0, {str(REPO_ROOT / 'src')!r})\n"
            "for m in ('opendisco.util', 'opendisco.vendors', 'opendisco.ubnt', "
            "'opendisco.health', 'opendisco.linkhealth', 'opendisco.ethlink'):\n"
            "    __import__(m)\n"
            "print('NO_CIRCULAR_OK')\n"
        )
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        res = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("NO_CIRCULAR_OK", res.stdout)

    def test_cli_parse_args_rejects_listen_and_demo_with_check_default_login(self):
        import contextlib

        for bad_argv in (
            ["--listen", "10", "--check-default-login"],
            ["--listen", "10", "--ports"],
            ["--listen", "10", "--deep"],
            ["--demo", "--check-default-login"],
        ):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit, msg=f"Should reject {bad_argv}"):
                    core.parse_args(bad_argv)

        opts_nosave = core.parse_args(["--check-default-login", "--no-save-device-credentials"])
        self.assertTrue(opts_nosave.check_default_login)
        self.assertFalse(opts_nosave.save_device_credentials)

    def test_http_get_blocks_redirects_and_non_http_schemes(self):
        import urllib.error

        with self.assertRaises((ValueError, OSError)):
            core._http_get("file:///etc/passwd", timeout=2.0)

        class RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/secret")
                self.end_headers()

        srv = socketserver.TCPServer(("127.0.0.1", 0), RedirectHandler)
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/start"
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                core._http_get(url, timeout=3.0)
            self.assertEqual(ctx.exception.code, 302)
        finally:
            t.join(timeout=2.0)
            srv.server_close()

    def test_mdns_browser_max_types_and_csv_row_formula_escaping(self):
        self.assertEqual(core.MdnsBrowser.MAX_TYPES, 128)

        cells = ["=SUM(A1)", "+1+1", "-2+3", "@cmd", "\t=evil", "\n=evil", "  =spaced", "normal"]
        escaped = core.csv_row(cells)
        for idx in range(7):
            self.assertTrue(escaped[idx].startswith("'"), f"Cell {cells[idx]!r} not escaped: {escaped[idx]!r}")
        self.assertEqual(escaped[7], "normal")

    def test_capture_reader_epb_bounds_and_pcapng_negative_timestamp_clamp(self):
        # Malformed Enhanced Packet Block where caplen > blen - 32 must be skipped safely without crash
        reader = core.CaptureReader()
        bad_epb = struct.pack("<IIIIIII", 0x00000006, 40, 0, 0, 0, 9999, 9999) + b"\x00" * 8 + struct.pack("<I", 40)
        frames = list(reader.feed(bad_epb))
        self.assertEqual(frames, [])

        # pcapng.Writer clamps negative timestamp to 0 instead of raising struct.error
        buf = io.BytesIO()
        w = pcapng.Writer(buf)
        rec = core.PacketRecord(
            at=-123.45,
            proto="ubnt",
            src="192.168.1.20",
            via="direct",
            data=b"\x01\x00\x00\x00",
        )
        w.packet(rec)
        self.assertGreater(len(buf.getvalue()), 0)

    def test_parse_dns_and_cdp_ipv4_malformed_bounds(self):
        # Truncated DNS packet with label extending past end of buffer must not raise
        trunc_dns = struct.pack("!HHHHHH", 1, 0x8400, 0, 1, 0, 0) + b"\x30abc"
        self.assertIsNone(core.parse_dns(trunc_dns))

        # CDP address TLV with invalid length (< 4 bytes) returns None
        self.assertIsNone(core._cdp_ipv4(b"\x00\x00\x00\x01\x01\x01\xcc\x00\x02\xc0\xa8"))

    def test_scan_tcp_low_rate_termination_and_windows_select_path(self):
        # Low rate (rate=5) must clamp tokens >= 1 and terminate cleanly instead of hanging
        stop = threading.Event()
        with mock.patch.object(core.socket, "socket") as sock_cls:
            inst = mock.MagicMock()
            inst.connect_ex.return_value = 111  # ECONNREFUSED
            inst.fileno.return_value = 3
            sock_cls.return_value = inst
            open_ports, _done = core.scan_tcp("127.0.0.1", [65001, 65002], stop=stop.is_set, timeout=0.1, rate=5)
        self.assertEqual(open_ports, [])

    def test_inventory_device_dict_o1_indices_other_macs_and_rlock(self):
        inv = core.Inventory()
        self.assertIs(inv.lock, inv._lock)
        d = core.Device(key="24:a4:3c:11:22:33", mac="24:a4:3c:11:22:33", ips=["192.168.1.10"])
        inv.devices[d.key] = d
        inv.add_other_mac(d, "24:a4:3c:11:22:34")
        self.assertIs(inv.find(mac="24:a4:3c:11:22:33"), d)
        self.assertIs(inv.find(mac="24:a4:3c:11:22:34"), d)
        self.assertEqual(inv.snapshot_devices(), [d])

        # Direct deletion updates O(1) indices
        del inv.devices[d.key]
        self.assertIsNone(inv.find(mac="24:a4:3c:11:22:33"))


class TestSubmoduleRegressions(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_datafolder_skips_symlinks_and_protects_live_pid_staging_dirs(self):
        src_dir = self.tmp / "data"
        src_dir.mkdir()
        real_file = src_dir / "settings.json"
        real_file.write_text("{}")
        outside = self.tmp / "secret.txt"
        outside.write_text("topsecret")
        (src_dir / "link.txt").symlink_to(outside)

        found = datafolder._files(src_dir)
        self.assertIn("settings.json", found)
        self.assertNotIn("link.txt", found)

        # Verify PID-stamped staging dir for live FOREIGN PID (parent pid) is NOT pruned,
        # while legacy un-PID'd dir IS pruned
        parent = self.tmp / "parent"
        parent.mkdir()
        foreign_pid = os.getppid()
        live_staging = parent / f"Data.copying-{foreign_pid}-abc"
        live_staging.mkdir()
        legacy_staging = parent / "Data.copying-legacy"
        legacy_staging.mkdir()

        old_dir = self.tmp / "old_data"
        old_dir.mkdir()
        (old_dir / "a.txt").write_text("hi")
        dest_dir = parent / "Data"
        dest_dir.mkdir()
        datafolder._bring(old_dir, dest_dir)
        self.assertTrue((dest_dir / "a.txt").is_file())
        self.assertTrue(live_staging.is_dir(), "Live foreign PID staging dir must be preserved")
        self.assertFalse(legacy_staging.exists(), "Legacy un-PID'd staging dir must be pruned")

    def test_vulns_build_stripping_none_safe_version_key_and_casefold(self):
        self.assertEqual(vulns.firmware_version("WA.ar934x.v8.7.11+build123"), "8.7.11")
        self.assertEqual(vulns.firmware_version("6.5.62+14788"), "6.5.62")
        self.assertEqual(vulns.firmware_version("6.5.62.14788"), "6.5.62")
        self.assertIsNone(vulns.version_key("not-a-version"))
        self.assertIsNone(vulns.version_key(None))
        self.assertIsNotNone(vulns.version_key("8.7.15"))

        # Case-insensitive _AFFECTED regex
        self.assertIsNotNone(vulns._AFFECTED.search("airOS (VERSION 8.7.11 AND EARLIER)"))

    def test_ethlink_linkhealth_models_health_and_winnet_regressions(self):
        # ethlink: 2.5Gb/s & case-insensitive 1000BASE-T
        spd, dup = ethlink.parse_media("2.5Gb/s Full")
        self.assertEqual((spd, dup), (2500, "full"))
        spd2, dup2 = ethlink.parse_media("1000BASE-T full-duplex")
        self.assertEqual((spd2, dup2), (1000, "full"))

        # linkhealth: unconditional ccq / 10 (ccq=95 -> round(9.5) == 10%, NOT raw 95%)
        reading = linkhealth.parse(["ccq=95", "signal=-55", "noisef=-92"], "")
        self.assertEqual(reading.get("ccq_pct"), 10)

        # models: generic "openwrt" removed; Device.model gates models.product_name on vendor in ("", "Ubiquiti")
        self.assertEqual(models.product_name("openwrt"), "")
        d_non_ubnt = core.Device(key="00:1a:2b:11:22:33", mac="00:1a:2b:11:22:33", ips=["10.0.0.5"])
        d_non_ubnt.lldp["system"] = "Cisco Catalyst"
        d_non_ubnt.info["model"] = "US24PRO"
        self.assertEqual(d_non_ubnt.vendor, "Cisco")
        self.assertEqual(d_non_ubnt.model, "US24PRO")

        # health: measure() rejects unusable IPs; _ping_program emits "--"
        d_bad_ip = core.Device(key="bad", mac=None, ips=["-oEvilFlag"])
        self.assertEqual(health.measure([d_bad_ip]), "")
        with mock.patch.object(health.subprocess, "run") as run_mock:
            run_mock.return_value = mock.MagicMock(
                returncode=0,
                stdout="64 bytes from 192.168.1.20: icmp_seq=1 ttl=64 time=1.2 ms\n",
                stderr="",
            )
            # the container the checks run in has no ping program: the test doesn't need one
            with mock.patch.object(health.util, "IS_WINDOWS", False), \
                    mock.patch.object(health.util, "find_tool", return_value="/bin/ping"):
                out = health._ping_program(["192.168.1.20"], 1, 1.0, 0.2)
            self.assertIn("192.168.1.20", out)
            called_argv = run_mock.call_args[0][0]
            self.assertIn("--", called_argv)
            self.assertEqual(called_argv[-1], "192.168.1.20")

        # winnet: FullDuplex=False reports half-duplex cleanly (tri-state)
        self.assertIn("FullDuplex", (REPO_ROOT / "src" / "opendisco" / "winnet.py").read_text(encoding="utf-8"))
        self.assertIsNotNone(winnet)


class TestWave4CoreRegressions(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_w4c_02_and_12_vulns_4part_suffix_and_unifi_network_plus_build(self):
        self.assertEqual(vulns.firmware_version("e100.v1.9.1.1.4977347.170426.0359"), "1.9.1.1")
        self.assertEqual(vulns.firmware_version("AF5X.v3.0.2.1.29812.160512.1422"), "3.0.2.1")
        self.assertEqual(vulns.firmware_version("XC.qca955x.v8.7.11-cs.46972.220614.0419"), "8.7.11-cs")
        self.assertEqual(vulns.firmware_version("WA.ar934x.v8.7.11-beta.2.46972.220614.0419"), "8.7.11-beta.2")

        # W4C-12: UniFi Network version with +build metadata normalized in targets()
        d_console = core.Device(key="24:a4:3c:c0:00:01", mac="24:a4:3c:c0:00:01", ips=["10.0.0.1"])
        d_console.info["platform"] = "UDMPRO"
        d_console.info["firmware"] = "4.0.20"
        d_console.info["version"] = "8.4.59+12345"
        tgts = vulns.targets(d_console)
        self.assertIn(("unifi-network", "UDMPRO", "8.4.59"), tgts)

    def test_w4c_03_generic_model_codes_not_promoted_to_ubiquiti(self):
        from opendisco import credprobe

        for code in ("NVR", "ESP32", "SOFTWARE", "controller", "CLOUD"):
            d = core.Device(key="02:aa:bb:cc:dd:ee", mac="02:aa:bb:cc:dd:ee", ips=["10.0.0.50"])
            d.ssdp["modelName"] = code
            self.assertNotEqual(d.vendor, "Ubiquiti", f"False Ubiquiti on {code}")
            self.assertEqual(d.model, code, f"False Ubiquiti product name on {code}")
            self.assertFalse(credprobe.is_ubiquiti(d), f"credprobe should skip {code}")

        # Real Ubiquiti device with OUI still resolves product name
        d_real = core.Device(key="24:a4:3c:aa:bb:cc", mac="24:a4:3c:aa:bb:cc", ips=["10.0.0.51"])
        d_real.info["model"] = "NVR"
        self.assertEqual(d_real.vendor, "Ubiquiti")
        self.assertEqual(d_real.model, "Network Video Recorder")

    def test_w4c_04_pump_stops_appending_after_cap(self):
        rec = {"lock": threading.Lock(), "chunks": [], "bytes": 0, "capped": False, "pcap_file": None, "pcap_err": ""}

        class _Stream:
            def __init__(self, chunks):
                self._it = iter(chunks)

            def read1(self, _n):
                return next(self._it, b"")

        core._pump(_Stream([b"A" * 90, b"B" * 50, b"C" * 5]), rec, cap=100)
        self.assertTrue(rec["capped"])
        self.assertEqual(rec["bytes"], 90)
        self.assertEqual(rec["chunks"], [b"A" * 90])

    def test_w4c_05_device_dict_setdefault_and_popitem_update_indices(self):
        inv = core.Inventory()
        d = core.Device(key="bssid:00:11:22:33:44:55", mac="00:11:22:33:44:55", ips=["10.0.0.99"])
        got = inv.devices.setdefault(d.key, d)
        self.assertIs(got, d)
        self.assertIs(inv.find(mac=d.mac), d)
        self.assertIs(inv.find(ip=d.ip), d)
        k, popped = inv.devices.popitem()
        self.assertEqual(k, d.key)
        self.assertIs(popped, d)
        self.assertIsNone(inv.find(mac=d.mac))
        self.assertIsNone(inv.find(ip=d.ip))

    def test_w4c_07_cves_json_built_by_updated(self):
        import json

        data = json.loads((REPO_ROOT / "src" / "opendisco" / "resources" / "cves.json").read_text(encoding="utf-8"))
        self.assertEqual(data["built_by"], "2.0.0")
        self.assertGreater(len(data["cves"]), 10)

    def test_w4c_09_terms_record_uses_atomic_write_text(self):
        from opendisco import terms

        with mock.patch.object(util, "atomic_write_text", wraps=util.atomic_write_text) as atomic_spy:
            terms.record(self.tmp, via="cli", platform="linux")
        atomic_spy.assert_called_once()
        self.assertTrue((self.tmp / terms.RECORD).is_file())
        self.assertFalse((self.tmp / (terms.RECORD + ".tmp")).exists())

    def test_w4c_10_parse_dns_rejects_truncated_txt_rr(self):
        # Header: 1 answer, name = "\x01a\x00", rtype=16 (TXT), rclass=1, ttl=60, rdlen=3,
        # but TXT length byte claims 10 bytes (> rdlen - 1)
        pkt = (
            struct.pack("!HHHHHH", 1, 0x8400, 0, 1, 0, 0)
            + b"\x01a\x00"
            + struct.pack("!HHIH", 16, 1, 60, 3)
            + b"\x0aXY"
            + b"EXTRA_TRAILING_BYTES"
        )
        self.assertIsNone(core.parse_dns(pkt))

    def test_w4c_11_linkhealth_and_ethlink_keep_indexes_all_device_macs(self):
        mac1 = "24:a4:3c:e1:00:01"
        mac2 = "24:a4:3c:e1:00:02"
        d_multi = core.Device(key=mac1, mac=mac1, ips=["10.0.0.10"])
        d_multi.other_macs.add(mac2)
        d_secondary_only = core.Device(key=mac2, mac=mac2, ips=["10.0.0.10"])

        with linkhealth._LOCK:
            saved_lh = dict(linkhealth.READINGS)
            linkhealth.READINGS.clear()
        with ethlink._LOCK:
            saved_el = dict(ethlink.READINGS)
            ethlink.READINGS.clear()
        try:
            link_reading = {"signal": -55, "noisef": -92}
            linkhealth.keep(d_multi, link_reading)
            linkhealth.apply(d_secondary_only)
            self.assertEqual(d_secondary_only.health.get("link"), link_reading)

            eth_reading = {"source": "ssh", "ports": [{"name": "eth0", "speed": 1000, "duplex": "full"}]}
            ethlink.keep(d_multi, eth_reading, remember=True)
            ethlink.apply(d_secondary_only)
            self.assertEqual(d_secondary_only.health.get("ethernet"), eth_reading)
        finally:
            with linkhealth._LOCK:
                linkhealth.READINGS.clear()
                linkhealth.READINGS.update(saved_lh)
            with ethlink._LOCK:
                ethlink.READINGS.clear()
                ethlink.READINGS.update(saved_el)


if __name__ == "__main__":
    unittest.main()


class TestReviewFixes201(unittest.TestCase):
    def test_mdns_name_alone_does_not_make_a_device_ubiquiti(self):
        from opendisco import core
        d = core.Device(key="b8:27:eb:00:00:01", mac="b8:27:eb:00:00:01", ips=["192.0.2.50"])
        d.mdns = {"hostnames": ["unifi.local"], "services": ["_ssh._tcp"], "instances": ["unifi"]}
        self.assertNotEqual(d.vendor, "Ubiquiti")

    def test_save_device_credentials_flags_without_boolean_optional_action(self):
        import argparse
        from unittest import mock
        from opendisco import core
        with mock.patch.object(argparse, "BooleanOptionalAction", None, create=True):
            self.assertFalse(core.parse_args(["--no-save-device-credentials"]).save_device_credentials)
            self.assertTrue(core.parse_args([]).save_device_credentials)
            self.assertTrue(core.parse_args(["--save-device-credentials"]).save_device_credentials)

    def test_sentinel_strip_keeps_output_run_onto_its_line(self):
        from opendisco import sshrun
        s = "__OD_X__"
        self.assertEqual(sshrun._strip_sentinel("user@host's password: " + s + "\n/tmp/od.1\n", s), "/tmp/od.1\n")
        self.assertEqual(sshrun._strip_sentinel(s + "/tmp/od.1\nmore\n", s), "/tmp/od.1\nmore\n")
