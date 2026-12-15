"""The activity log (auditlog) and the config redaction of the Full Export (records.redact_config)."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import auditlog, records, sshcommon  # noqa: E402
from opendisco.sshcommon import Login, SSHError  # noqa: E402

PASSWORD = "not-in-the-log-7731"


class ActivityLog(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp())
        sshcommon._LIMITS_MEMORY.clear()
        auditlog._LAST_OK.clear()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)
        sshcommon._LIMITS_MEMORY.clear()
        auditlog._LAST_OK.clear()

    def login(self, ip="192.0.2.20", probe=False):
        return Login(ip, 22, "admin", PASSWORD, ip, self.folder / "known_hosts", probe=probe)

    def entries(self):
        path = auditlog.log_path(self.folder)
        text = path.read_text(encoding="utf-8")
        self.assertNotIn(PASSWORD, text)
        return [json.loads(line) for line in text.splitlines()]

    def test_logins_rejected_worked_and_refused(self):
        @sshcommon.guarded
        def run(login, ok):
            if not ok:
                raise SSHError("rejected", "auth")
            return "done"

        login = self.login()
        for _n in range(sshcommon.LIMITS["user"][0]):
            with self.assertRaises(SSHError):
                run(login, False)
        with self.assertRaises(SSHError):
            run(login, True)  # refused: the device's limit is reached
        run(self.login("192.0.2.21"), True)
        run(self.login("192.0.2.21"), True)  # (a working login is logged once in a while, not every command)
        events = [(e["event"], e["device"]) for e in self.entries()]
        self.assertEqual(events, [("login rejected", "192.0.2.20")] * 3 + [("login refused by limit", "192.0.2.20"),
                                                                           ("login worked", "192.0.2.21")])
        self.assertEqual(self.entries()[0]["user"], "admin")

    def test_default_login_check_named(self):
        @sshcommon.guarded
        def run(login):
            raise SSHError("rejected", "auth")

        with self.assertRaises(SSHError):
            run(self.login(probe=True))
        self.assertEqual(self.entries()[0]["check"], "default login")

    def test_device_changes(self):
        @auditlog.audited("restart")
        def restart(login, d=None):
            return 1.0

        @auditlog.audited("write config")
        def write(login, text, apply, new_login=None):
            raise SSHError("connection lost", "connect")

        restart(self.login())
        with self.assertRaises(SSHError):
            write(self.login(), "x", True, new_login=self.login())
        found = [(e["event"], e["action"], e.get("outcome")) for e in self.entries()]
        self.assertEqual(found, [("change started", "restart", None), ("change ended", "restart", "done"),
                                 ("change started", "change login", None),
                                 ("change ended", "change login", "failed")])
        self.assertEqual(self.entries()[-1]["error"], "connect")

    def test_kept_small(self):
        path = auditlog.log_path(self.folder)
        path.write_bytes((b"x" * 99 + b"\n") * (auditlog.MAX_BYTES // 100 + 10))
        auditlog.record(self.login(), "login worked")
        size = path.stat().st_size
        self.assertLessEqual(size, auditlog.MAX_BYTES // 2 + 200)
        self.assertEqual(json.loads(path.read_text().splitlines()[-1])["event"], "login worked")


class Redaction(unittest.TestCase):
    def test_airos(self):
        text = ("users.1.name=ubnt\nusers.1.password=$1$salt$hash\naaa.1.wpa.psk=wifi-key\n"
                "aaa.1.radius.auth.1.secret=radius-key\nsnmp.community=site-a\nsshd.auth.passwd=enabled\n"
                "wpasupplicant.profile.1.network.1.key_mgmt.1.name=WPA-PSK\nwireless.1.ssid=Radio 1\n")
        out, removed = records.redact_config(text)
        self.assertEqual(removed, 4)
        for secret in ("$1$salt$hash", "wifi-key", "radius-key", "site-a"):
            self.assertNotIn(secret, out)
        for kept in ("users.1.name=ubnt", "sshd.auth.passwd=enabled", "key_mgmt.1.name=WPA-PSK",
                     "wireless.1.ssid=Radio 1"):
            self.assertIn(kept, out)

    def test_edgeos(self):
        text = ('system {\n    login {\n        user admin {\n            authentication {\n'
                '                encrypted-password $6$salt$hash\n                plaintext-password ""\n'
                '            }\n        }\n    }\n}\nservice {\n    snmp {\n        community site-a {\n'
                '            authorization ro\n        }\n    }\n}\n'
                'vpn {\n    ipsec {\n        site-to-site {\n            peer 192.0.2.1 {\n'
                '                authentication {\n                    pre-shared-secret "shared key"\n'
                '                }\n            }\n        }\n    }\n}\n')
        out, removed = records.redact_config(text)
        self.assertEqual(removed, 4)
        for secret in ("$6$salt$hash", "site-a", "shared key"):
            self.assertNotIn(secret, out)
        self.assertIn("community REMOVED {", out)
        self.assertEqual(out.count("{"), text.count("{"))


if __name__ == "__main__":
    unittest.main()
