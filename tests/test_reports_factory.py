"""Headless regression tests for FACTORY-LOGIN reporting, ETH-DOWNSHIFT, CVEs, and backups (#59, #73, #79, #82)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, devicetools, ethlink, fullexport, records  # noqa: E402


class ReportsFactoryBase(unittest.TestCase):
    def setUp(self):
        with core.FACTORY_LOGINS_LOCK:
            self._saved_factory = dict(core.FACTORY_LOGINS_FOUND)
            core.FACTORY_LOGINS_FOUND.clear()
        with ethlink._LOCK:
            self._saved_eth = dict(ethlink.READINGS)
            ethlink.READINGS.clear()
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        with core.FACTORY_LOGINS_LOCK:
            core.FACTORY_LOGINS_FOUND.clear()
            core.FACTORY_LOGINS_FOUND.update(self._saved_factory)
        with ethlink._LOCK:
            ethlink.READINGS.clear()
            ethlink.READINGS.update(self._saved_eth)
        self._tmp.cleanup()


class TestFactoryLoginReporting(ReportsFactoryBase):
    def test_factory_login_error_severity_red_alert_and_no_cleartext_password(self):
        mac = "24:a4:3c:11:22:33"
        d = core.Device(key=mac, mac=mac, ips=["192.168.1.50"])
        d.info["hostname"] = "Tower-AP"
        inv = core.Inventory()
        inv.devices[d.key] = d
        with core.FACTORY_LOGINS_LOCK:
            core.FACTORY_LOGINS_FOUND[mac] = ["ubnt", "ubnt"]

        opts = core.parse_args([])
        core.diagnose(inv, [], [], opts)

        fact_issues = [item for item in d.issues if item[1] == "FACTORY-LOGIN"]
        self.assertEqual(len(fact_issues), 1)
        level, code, msg = fact_issues[0]
        self.assertEqual(level, "error")
        self.assertEqual(code, "FACTORY-LOGIN")

        # No cleartext password leaked in factory_login_text
        text = core.factory_login_text("ubnt", "SuperSecretFactoryPass")
        self.assertIn("ubnt", text)
        self.assertNotIn("SuperSecretFactoryPass", text)
        self.assertNotIn("ubnt/ubnt", msg)

        # status_cell must prepend ALERT (red exclamation) and label Factory login
        cell, _coloured = core.status_cell(d, english=True)
        self.assertTrue(cell.startswith(core.ALERT), f"Expected ALERT prefix in {cell!r}")
        self.assertIn("Factory login", cell)

    def test_security_rows_report_and_csv_include_factory_login_and_default(self):
        mac1 = "24:a4:3c:11:22:44"
        d1 = core.Device(key=mac1, mac=mac1, ips=["192.168.1.60"])
        d1.info["hostname"] = "CPE-Factory"
        d1.issues = [("error", "FACTORY-LOGIN", core.factory_login_text("ubnt"))]

        mac2 = "24:a4:3c:11:22:55"
        d2 = core.Device(key=mac2, mac=mac2, ips=[core.FALLBACK_IP])
        d2.info["hostname"] = "CPE-Default"
        d2.issues = [("warn", "DEFAULT", "Factory defaults")]

        rows = records.security_rows([d1, d2])
        self.assertEqual(len(rows), 2)

        report = records.security_report([d1, d2])
        self.assertIn("CPE-Factory", report)
        self.assertIn("Factory login", report)
        self.assertIn("Factory logins", report)
        self.assertIn("CPE-Default", report)
        self.assertIn("Factory default", report)
        self.assertNotIn("ubnt/ubnt", report)

        csv_text = records.security_csv([d1, d2])
        parsed = list(csv.reader(io.StringIO(csv_text)))
        self.assertGreaterEqual(len(parsed), 3)
        self.assertEqual(parsed[0][-1], "Factory login")
        self.assertEqual(parsed[1][-1], "yes")
        self.assertEqual(parsed[2][-1], "default")

    def test_site_report_neutral_messages_when_not_run_vs_zero_probed(self):
        d = core.Device(key="24:a4:3c:11:22:66", mac="24:a4:3c:11:22:66", ips=["192.168.1.70"])
        inv = core.Inventory()
        inv.devices[d.key] = d

        # 1. Default-login check was NOT run
        opts_off = core.parse_args([])
        opts_off.check_default_login = False
        res_off = core.ScanResult(
            opts_off, [d], [], [], [], [], [], inv, None, 1.0,
            diag_args=([], [], opts_off, (), [], set(), []), cred_probed=0,
        )
        rep_off = records.site_report(res_off, site="Tower-A")
        self.assertIn("Default-login check was not run on this scan", rep_off)

        # 2. Default-login check ran, but cred_probed == 0 (with a Ubiquiti device present)
        opts_on = core.parse_args(["--check-default-login"])
        res_zero = core.ScanResult(
            opts_on, [d], [], [], [], [], [], inv, None, 1.0,
            diag_args=([], [], opts_on, (), [], set(), []), cred_probed=0,
        )
        rep_zero = records.site_report(res_zero, site="Tower-A")
        self.assertIn("Default-login check ran, but no Ubiquiti device could be probed", rep_zero)


class TestEthernetSectionCveFixAndMultiMacBackups(ReportsFactoryBase):
    def test_eth_downshift_rendered_in_site_report_and_summary_guards_empty_model(self):
        mac = "24:a4:3c:22:33:44"
        d = core.Device(key=mac, mac=mac, ips=["192.168.1.80"])
        d.info["hostname"] = "Backhaul-1"
        port = ethlink.from_lldp({"port": "eth0", "mac_phy": {"autoneg": 3, "advertised": 0x6C01, "mau": 16}})
        reading = ethlink.single(port)
        ethlink.keep(d, reading, remember=True)
        d.issues = list(ethlink.issues(d))
        self.assertTrue(any(tag == "ETH-DOWNSHIFT" for _lv, tag, _msg in d.issues))

        inv = core.Inventory()
        inv.devices[d.key] = d
        opts = core.parse_args([])
        res = core.ScanResult(
            opts, [d], [], [], [], [], [], inv, None, 1.0,
            diag_args=([], [], opts, (), [], set(), []),
        )
        report = records.site_report(res, site="Site-Eth")
        self.assertIn("Backhaul-1", report)
        self.assertIn("100", report)
        self.assertIn("Ethernet", report)

    def test_cve_fix_handles_none_version_key_without_crashing(self):
        from types import SimpleNamespace
        from opendisco import vulns

        d = core.Device(key="24:a4:3c:22:33:55", mac="24:a4:3c:22:33:55", ips=["192.168.1.81"])
        d.info["firmware"] = "WA.ar934x.v8.7.11"
        fam = vulns.device_family(d)[0]
        d.cves = [
            SimpleNamespace(id="CVE-2026-0001", advisory="SAA-1", fixed="not-a-version", family=fam, severity="high"),
            SimpleNamespace(id="CVE-2026-0002", advisory="SAA-2", fixed="8.7.15", family=fam, severity="high"),
        ]
        fix = records.cve_fix(d)
        self.assertIn("8.7.15", fix)

    def test_fullexport_cred_checked_and_multi_mac_backups_sorted_newest_first(self):
        import os
        import time

        self.assertIn("cred_checked", fullexport.LOGIN_SETTINGS)

        mac_primary = "24:a4:3c:33:44:01"
        mac_other = "24:a4:3c:33:44:02"
        d_primary = core.Device(key=mac_primary, mac=mac_primary, ips=["192.168.1.90"])
        d_primary.other_macs.add(mac_other)
        d_other = core.Device(key=mac_other, mac=mac_other, ips=["192.168.1.90"])

        b_root = self.tmp / "backups"
        with mock.patch.object(devicetools, "BACKUP_ROOT", b_root):
            # First prove fullexport finds a backup stored ONLY under other_macs
            b_other_only = devicetools.save_backup(d_other, "A" * 4096, "airos", "backup", root=b_root)
            extra = fullexport.chooser_extra([d_primary], self.tmp / "cache")
            self.assertNotIn("backups 0 KB", extra)

            # Now also save one on primary MAC with NEWER mtime, while setting sidecar "saved"
            # timestamps so b_other_only is NEWER in Backup.when metadata than b_primary.
            b_primary = devicetools.save_backup(d_primary, "B" * 1024, "airos", "backup", root=b_root)
            for b, ts in [(b_other_only, "2026-06-01T10:00:00+00:00"), (b_primary, "2025-01-01T10:00:00+00:00")]:
                meta_path = b.path.with_name(b.path.name + ".json")
                meta = json.loads(meta_path.read_text())
                meta["saved"] = ts
                meta_path.write_text(json.dumps(meta))
            now = time.time()
            os.utime(b_other_only.path, (now - 3600, now - 3600))
            os.utime(b_primary.path, (now + 3600, now + 3600))

            # records.backups_for must sort multi-MAC backups newest-first using Backup.when
            found = records.backups_for(d_primary)
            self.assertEqual(len(found), 2)
            self.assertEqual(found[0].resolve(), b_other_only.path.resolve())

            # W4C-08: fullexport._device_backups must also sort newest-first across MACs
            by_mac = dict(records.all_backups())
            fe_found = fullexport._device_backups(d_primary, by_mac)
            self.assertEqual(len(fe_found), 2)
            self.assertEqual(fe_found[0].resolve(), b_other_only.path.resolve())


if __name__ == "__main__":
    unittest.main()
