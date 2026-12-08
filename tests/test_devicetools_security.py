"""Headless security & concurrency tests for devicetools.py (#53, #65, #66, #83, #90)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, devicetools, sshcommon  # noqa: E402


class DeviceToolsSecurityTest(unittest.TestCase):
    def setUp(self):
        with core.FACTORY_LOGINS_LOCK:
            self._saved_factory = dict(core.FACTORY_LOGINS_FOUND)
            core.FACTORY_LOGINS_FOUND.clear()
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        with core.FACTORY_LOGINS_LOCK:
            core.FACTORY_LOGINS_FOUND.clear()
            core.FACTORY_LOGINS_FOUND.update(self._saved_factory)
        self._tmp.cleanup()

    def test_multi_mac_and_macless_factory_login_tracking(self):
        mac1 = "24:a4:3c:11:00:01"
        mac2 = "24:a4:3c:11:00:02"
        d = core.Device(key=mac1, mac=mac1, ips=["192.168.1.20"])
        d.other_macs.add(mac2)
        with core.FACTORY_LOGINS_LOCK:
            core.FACTORY_LOGINS_FOUND[mac2] = ["ubnt", "ubnt"]

        login_fact = sshcommon.Login("192.168.1.20", 22, "ui", "ui", "ubnt-24a43c110001", self.tmp / "kh")
        self.assertTrue(devicetools.is_factory(login_fact))
        self.assertTrue(devicetools.note_login(d, login_fact))
        # Deduplicated to primary MAC
        self.assertEqual(core.FACTORY_LOGINS_FOUND.get(mac1), ["ui", "ui"])
        self.assertNotIn(mac2, core.FACTORY_LOGINS_FOUND)

        devicetools.forget_factory_login(d)
        self.assertNotIn(mac1, core.FACTORY_LOGINS_FOUND)
        self.assertIsNone(d.factory_login)

        # MAC-less device tracked via d.factory_login
        d_nomac = core.Device(key="192.168.1.21", mac=None, ips=["192.168.1.21"])
        self.assertTrue(devicetools.note_login(d_nomac, login_fact))
        self.assertEqual(d_nomac.factory_login, ("ui", "ui"))
        devicetools.forget_factory_login(d_nomac)
        self.assertIsNone(d_nomac.factory_login)

    def test_arrived_whole_and_install_firmware_fail_closed(self):
        fw = self.tmp / "firmware.bin"
        payload = b"UBNT-FIRMWARE-IMAGE-CONTENT" * 16
        fw.write_bytes(payload)
        md5_hex = hashlib.md5(payload).hexdigest()
        sha_hex = hashlib.sha256(payload).hexdigest()

        # Valid MD5 + SHA256 + exact size -> True
        good_said = f"md5={md5_hex}\nsha256={sha_hex}\nsize={len(payload)}\n"
        self.assertTrue(devicetools._arrived_whole(good_said, fw))

        # Mismatched SHA-256 -> False even if MD5 matches
        bad_sha = f"md5={md5_hex}\nsha256={'0' * 64}\nsize={len(payload)}\n"
        self.assertFalse(devicetools._arrived_whole(bad_sha, fw))

        # Mismatched MD5 -> False
        bad_md5 = f"md5={'f' * 32}\nsha256={sha_hex}\nsize={len(payload)}\n"
        self.assertFalse(devicetools._arrived_whole(bad_md5, fw))

        # Missing/zero size -> False
        self.assertFalse(devicetools._arrived_whole(f"md5={md5_hex}\nsize=0\n", fw))
        self.assertFalse(devicetools._arrived_whole("md5=\nsha256=\nsize=\n", fw))

        # install_firmware MUST fail closed without running any flash command
        d = core.Device(key="24:a4:3c:11:00:10", mac="24:a4:3c:11:00:10", ips=["192.168.1.30"])
        d.info["firmware"] = "WA.ar934x.v8.7.11"
        login = sshcommon.Login("192.168.1.30", 22, "ubnt", "pw", "ubnt-24a43c110010", self.tmp / "kh")
        commands = []

        def fake_run(lg, cmd, *args, **kwargs):
            commands.append(cmd)
            if "md5=" in cmd or "sha256=" in cmd:
                return sshcommon.Result(0, "md5=\nsha256=\nsize=0\n", "")
            return sshcommon.Result(0, "", "")

        with (
            mock.patch.object(devicetools.sshrun, "upload", return_value=None),
            mock.patch.object(devicetools.sshrun, "run", side_effect=fake_run),
        ):
            with self.assertRaises(devicetools.ToolError):
                devicetools.install_firmware(d, login, fw, report=lambda *a: None)

        # Must NEVER invoke flash commands (ubntbox / syswrapper / fwupdate) and must clean up /tmp/fwupdate.bin
        joined = "\n".join(commands)
        self.assertNotIn("fwupdate.real", joined)
        self.assertNotIn("syswrapper.sh", joined)
        self.assertNotIn("ubnt-systool", joined)
        self.assertIn("rm -f /tmp/fwupdate.bin", joined)

    def test_https_only_open_and_redirect_rejection(self):
        for bad_url in ("http://fw-update.ubnt.com/fw.bin", "file:///etc/passwd", "ftp://example.com/a"):
            with self.assertRaises(devicetools.ToolError):
                devicetools._open(bad_url)

        handler = devicetools._HttpsOnlyRedirectHandler()
        req = mock.MagicMock()
        req.full_url = "https://fw-update.ubnt.com/fw.bin"
        with self.assertRaises(devicetools.ToolError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://downgraded.example/fw.bin")
        with self.assertRaises(devicetools.ToolError):
            handler.redirect_request(req, None, 302, "Found", {}, "file:///etc/shadow")

    def test_private_remote_tempdirs_and_non_exec_sg_edgeos_scripts(self):
        script = devicetools.edgeos_script(
            apply=True,
            script="/tmp/opendisco-cfg.abc/run.sh",
            staged="/tmp/opendisco-cfg.abc/config.boot",
            workdir="/tmp/opendisco-cfg.abc",
        )
        # Non-exec sg wrapper + EXIT trap cleanup
        self.assertNotIn("exec sg ", script)
        self.assertIn("sg vyattacfg", script)
        self.assertIn("trap ", script)
        self.assertIn("rm -rf", script)

        login_script = devicetools.edgeos_login_script(
            ["set system login user ubnt authentication plaintext-password 'new'"],
            script="/tmp/opendisco-login.xyz/run.sh",
            workdir="/tmp/opendisco-login.xyz",
        )
        self.assertNotIn("exec sg ", login_script)
        self.assertIn("sg vyattacfg", login_script)
        self.assertIn("trap ", login_script)
        self.assertIn("rm -rf", login_script)

    def test_concurrent_save_backup_tz_parsing_and_backup_count_cache(self):
        mac = "24:a4:3c:22:00:01"
        d = core.Device(key=mac, mac=mac, ips=["192.168.1.40"])
        d.info["hostname"] = "Sector-North"
        b_root = self.tmp / "backups"

        # 6 concurrent save_backup() calls produce 6 distinct files
        with ThreadPoolExecutor(max_workers=6) as pool:
            saved = list(pool.map(lambda i: devicetools.save_backup(d, f"cfg-{i}", "airos", root=b_root), range(6)))
        paths = {b.path for b in saved}
        self.assertEqual(len(paths), 6)
        self.assertEqual(devicetools.backup_count(mac, root=b_root), 6)

        # Deleting one invalidates backup_count cache
        devicetools.delete_backup(saved[0])
        self.assertEqual(devicetools.backup_count(mac, root=b_root), 5)

        # Timezone %z offsets preserved (+0900 vs -0800 -> 17h UTC difference)
        tz_root = self.tmp / "tz_backups"
        mac_dir = tz_root / mac.replace(":", "-")
        mac_dir.mkdir(parents=True)
        for name, ts in [
            ("20260601-120000-a.cfg", "2026-06-01T12:00:00+0900"),
            ("20260601-120000-b.cfg", "2026-06-01T12:00:00-0800"),
        ]:
            (mac_dir / name).write_text("cfg")
            (mac_dir / (name + ".json")).write_text(
                json.dumps({"saved": ts, "kind": "airos", "reason": "backup", "mac": mac})
            )
        listed = devicetools.list_backups(mac, root=tz_root)
        self.assertEqual(len(listed), 2)
        t_plus9 = next(b.when for b in listed if b.path.name.endswith("-a.cfg"))
        t_minus8 = next(b.when for b in listed if b.path.name.endswith("-b.cfg"))
        delta_hours = abs(t_minus8 - t_plus9) / 3600.0
        self.assertAlmostEqual(delta_hours, 17.0, places=2)

    def test_back_up_all_respects_busy_lock(self):
        busy = {}
        busy_lock = threading.RLock()
        d1 = core.Device(key="24:a4:3c:33:00:01", mac="24:a4:3c:33:00:01", ips=["192.168.1.91"])
        d2 = core.Device(key="24:a4:3c:33:00:02", mac="24:a4:3c:33:00:02", ips=["192.168.1.92"])
        l1 = sshcommon.Login("192.168.1.91", 22, "ubnt", "pw", "ubnt-24a43c330001", self.tmp / "kh")
        l2 = sshcommon.Login("192.168.1.92", 22, "ubnt", "pw", "ubnt-24a43c330002", self.tmp / "kh")
        busy[d1.key] = "updating firmware"

        backed = []

        def fake_back_up(login, d, kind, stop=None):
            backed.append(d.key)
            return ("saved", None)

        b_root = self.tmp / "bulk_backups"
        jobs = [
            devicetools.BackupJob(d1, "airos", l1),
            devicetools.BackupJob(d2, "airos", l2),
        ]
        with (
            mock.patch.object(devicetools, "back_up", side_effect=fake_back_up),
            mock.patch.object(devicetools, "BACKUP_ROOT", b_root),
        ):
            devicetools.back_up_all(jobs, busy=busy, busy_lock=busy_lock)

        # d1 was already busy so skipped/failed; d2 backed up and cleaned out of busy
        self.assertEqual(backed, [d2.key])
        self.assertIn(d1.key, busy)
        self.assertNotIn(d2.key, busy)

    def test_w4b_9_arrived_whole_handles_uppercase_hex_digests(self):
        fw = self.tmp / "fw_upper.bin"
        payload = b"UBNT-UPPERCASE-HASH-TEST" * 8
        fw.write_bytes(payload)
        md5_upper = hashlib.md5(payload).hexdigest().upper()
        sha_upper = hashlib.sha256(payload).hexdigest().upper()

        self.assertTrue(devicetools._arrived_whole(f"md5={md5_upper}\nsha256={sha_upper}\nsize={len(payload)}\n", fw))
        self.assertFalse(devicetools._arrived_whole(f"md5={'F' * 32}\nsize={len(payload)}\n", fw))
        self.assertFalse(devicetools._arrived_whole(f"sha256={'A' * 64}\nsize={len(payload)}\n", fw))


if __name__ == "__main__":
    unittest.main()
