"""Export > Full Export… (fullexport.py) on the demo network, with made-up packets added: the .zip
opens and has every device's folder, its pcapng files parse with a packet for each one kept, the
manifest's hashes are right, no login goes in, and a failed write leaves nothing behind.

    python3 -m unittest discover -s tests -v
"""
import hashlib
import json
import shutil
import struct
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import auditlog, core, demo, devicetools, fullexport, pcapng, records  # noqa: E402

SECRET = "Example-Secret-4711"  # made up: it must not reach the .zip


def _checksum_ok(header: bytes) -> bool:
    return pcapng._checksum(header) == 0


class FullExport(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="opendisco-test-"))
        self.root_was = devicetools.BACKUP_ROOT
        devicetools.BACKUP_ROOT = self.folder / devicetools.BACKUP_FOLDER
        self.res = demo.scan(demo.network(self.folder / "fw"))
        self.notes = demo.seed(self.folder, self.res)
        now = time.time()
        talking = [d for d in self.res.devices if d.last_packet]
        self.many = talking[0]
        for d in talking:
            for n in range(15 if d is self.many else 2):
                self.res.inv.keep_packet(d, core.PacketRecord(now + n, "UBNT", f"{d.ip}:10001", "ubnt", "eth0", 0,
                                                              d.last_packet))
        self.sniffed = talking[1]
        frame = pcapng.rebuild(self.sniffed.last_packet, self.sniffed.ip, "192.0.2.10", 10001, 10001,
                               self.sniffed.mac)
        self.res.inv.keep_packet(self.sniffed, core.PacketRecord(now + 30, "UBNT", f"{self.sniffed.ip}:10001",
                                                                 "sniff", "eth0", 20, self.sniffed.last_packet, frame))
        self.sniffed.add_sample(core.PacketRecord(now + 31, "mDNS", f"{self.sniffed.ip}:5353", "mdns",
                                                  data=b"\x00" * 12))
        self.res.inv.keep_packet(None, core.PacketRecord(now + 40, "UBNT", "192.0.2.7:10001", "ubnt", "eth0", 0,
                                                         b"\x01\x00\x00\xff"))
        self.cache = self.folder / "cache"
        (self.cache / "firmware").mkdir(parents=True)
        (self.cache / "firmware" / "XC.v8.7.25.bin").write_bytes(b"made-up firmware\x00" * 100)
        self.settings = {"hidden": {self.many.key: {"ip": self.many.ip}}, "site_name": "Site A",
                         "sweep_subnets": ["198.51.100.0/24"], "check_firmware": True,
                         "device_logins": {self.many.mac: {"user": "demo", "port": 22}},
                         "factory_logins": {self.many.mac: ["ubnt", "ubnt"]}, "ssh_user": "demo",
                         "api_token": SECRET, "nested": {"password": SECRET}}
        self.app = SimpleNamespace()
        fullexport.keep_activity(self.app, self.many, "Reboot", "Rebooting…")

    def tearDown(self):
        devicetools.BACKUP_ROOT = self.root_was
        shutil.rmtree(self.folder, ignore_errors=True)

    def export(self, name="full.zip", **kw):
        path = self.folder / name
        extras = {"hidden": {self.many.key}, "activity": fullexport.activity(self.app), "settings": self.settings,
                  "data": self.folder, "cache": self.cache, **kw.pop("extras", {})}
        manifest = fullexport.write_full_export(path, self.res, self.notes, "12:00:00  Log text\n", "Site A", extras,
                                                **kw)
        return path, manifest

    def test_every_device_folder(self):
        path, manifest = self.export()
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            self.assertEqual(names[0], "index.html")
            for need in ("manifest.json", "site-report.html", "scan.json", "scan.csv", "security.html",
                         "security.csv", "notes.html", "notes.json", "log.txt", "packets/all.pcapng",
                         "packets/unreadable.txt", "app/settings.json", "app/cve-list.json", "app/about.json",
                         "firmware/XC.v8.7.25.bin"):
                self.assertIn(need, names)
            folders = sorted({n.split("/")[1] for n in names if n.startswith("devices/")})
            self.assertEqual(len(folders), len(self.res.devices))
            for folder in folders:
                for f in ("report.html", "device.json", "packets.txt", "packets.pcapng"):
                    self.assertIn(f"devices/{folder}/{f}", names)
            index = z.read("index.html").decode()
            for folder in folders:
                self.assertIn(f"devices/{folder}/report.html", index)
            north = [n for n in names if "/backups/" in n]
            self.assertEqual(len(north), 4)  # the demo's two backups, each with its .json
            self.assertTrue(any(n.endswith("/activity.txt") for n in names))
            self.assertIn("192.0.2.7", z.read("packets/unreadable.txt").decode())

    def test_packets(self):
        path, _manifest = self.export()
        with zipfile.ZipFile(path) as z:
            total = 0
            for d in self.res.devices:
                folder = next(n for n in z.namelist() if n.startswith("devices/") and n.endswith("/device.json")
                              and json.loads(z.read(n))["mac"] == d.mac)
                top = folder.rsplit("/", 1)[0]
                blocks = pcapng.blocks(z.read(f"{top}/packets.pcapng"))
                self.assertEqual(blocks[0][0], pcapng.SHB)
                epbs = [body for kind, body in blocks if kind == pcapng.EPB]
                self.assertEqual(len(epbs), len(d.packets) + len(d.samples))
                total += len(epbs)
                self.assertEqual(len(json.loads(z.read(folder))["packets"]), len(d.packets))
                for body in epbs:
                    caplen = struct.unpack_from("<I", body, 12)[0]
                    frame = body[20:20 + caplen]
                    self.assertEqual(frame[12:14], b"\x08\x00")
                    self.assertTrue(_checksum_ok(frame[14:34]))
            blocks = pcapng.blocks(z.read("packets/all.pcapng"))
            kinds = [kind for kind, _body in blocks]
            self.assertLess(kinds.index(pcapng.IDB), kinds.index(pcapng.EPB))
            self.assertEqual(kinds.count(pcapng.EPB), total + 1)  # and the unreadable one
            stamps = [struct.unpack_from("<II", body, 4) for kind, body in blocks if kind == pcapng.EPB]
            self.assertEqual(stamps, sorted(stamps))
            self.assertIn(pcapng.REBUILT.encode(), z.read("packets/all.pcapng"))
            scan = json.loads(z.read("scan.json"))
            self.assertEqual(max(len(d["packets"]) for d in scan["devices"]), len(self.many.packets))
        self.assertGreater(len(self.many.packets), 10)
        self.assertEqual(len(core.device_to_dict(self.many)["packets"]), 10)  # the other exports as before

    def test_sniffed_frame_kept_as_captured(self):
        rec = next(r for r in self.sniffed.packets if r.frame)
        self.assertEqual(pcapng.frame_of(rec, self.sniffed.mac), (rec.frame, False))

    def test_manifest_hashes(self):
        path, manifest = self.export()
        with zipfile.ZipFile(path) as z:
            listed = {f["path"]: f for f in json.loads(z.read("manifest.json"))["files"]}
            for name in z.namelist():
                if name == "manifest.json":
                    continue
                data = z.read(name)
                self.assertEqual(listed[name]["sha256"], hashlib.sha256(data).hexdigest(), name)
                self.assertEqual(listed[name]["bytes"], len(data), name)
        self.assertTrue(any("SSH" in item["what"] for item in manifest["left_out"]))

    def test_no_logins(self):
        path, manifest = self.export()
        with zipfile.ZipFile(path) as z:
            settings = json.loads(z.read("app/settings.json"))
            self.assertEqual(settings["site_name"], "Site A")
            self.assertIn(self.many.key, settings["hidden"])
            self.assertEqual(settings["sweep_subnets"], ["198.51.100.0/24"])
            for key in ("device_logins", "factory_logins", "ssh_user", "api_token"):
                self.assertNotIn(key, settings)
            self.assertNotIn("password", settings["nested"])
            for name in z.namelist():
                data = z.read(name)
                self.assertNotIn(SECRET.encode(), data, name)
                if "/backups/" not in name:
                    self.assertNotIn(b'"password"', data, name)
        dropped = next(item["what"] for item in manifest["left_out"] if item["what"].startswith("settings.json"))
        self.assertIn("device_logins", dropped)

    def test_backups_without_secrets(self):
        backup = next(p for _mac, paths in records.all_backups() for p in paths)
        Path(backup).write_text("users.1.name=ubnt\nusers.1.password=$1$salt$hash\naaa.1.wpa.psk=wifi-key\n"
                                "wireless.1.ssid=Radio 1\n", encoding="utf-8")
        path, manifest = self.export(extras={"settings": self.settings})
        with zipfile.ZipFile(path) as z:
            name = next(n for n in z.namelist() if "/backups/" in n and n.endswith("/" + Path(backup).name))
            text = z.read(name).decode()
            self.assertNotIn("$1$salt$hash", text)
            self.assertNotIn("wifi-key", text)
            self.assertIn("users.1.name=ubnt", text)
            self.assertIn("wireless.1.ssid=Radio 1", text)
            self.assertEqual(json.loads(z.read(name + ".json"))["secrets_removed"], 2)
        self.assertTrue(any(item["what"].startswith("Secrets in the config backups") for item in manifest["left_out"]))

    def test_activity_log_included(self):
        log = auditlog.log_path(self.folder)
        log.write_text('{"event": "login worked", "device": "192.0.2.20", "user": "admin"}\n', encoding="utf-8")
        path, _manifest = self.export()
        with zipfile.ZipFile(path) as z:
            self.assertIn("login worked", z.read("app/activity.log").decode())
            self.assertIn("app/activity.log", z.read("index.html").decode())

    def test_firmware_left_out(self):
        path, manifest = self.export(extras={"firmware": False})
        with zipfile.ZipFile(path) as z:
            self.assertFalse(any(n.startswith("firmware/") for n in z.namelist()))
        self.assertTrue(any("firmware" in item["what"].lower() for item in manifest["left_out"]))

    def test_atomic(self):
        path = self.folder / "full.zip"
        path.write_bytes(b"the earlier one")
        with mock.patch.object(records, "site_report", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(OSError):
                self.export()
        self.assertEqual(path.read_bytes(), b"the earlier one")
        self.assertEqual([p.name for p in self.folder.iterdir() if p.name.startswith(".opendisco-full-")], [])

    def test_demo_stamped_once(self):
        path, _manifest = self.export(demo=True)
        demo.stamp_file(path)  # as the app's _save_export does: a Full Export is stamped already
        with zipfile.ZipFile(path) as z:
            self.assertEqual(z.namelist()[:2], ["DEMO.txt", "index.html"])
            listed = {f["path"]: f["sha256"] for f in json.loads(z.read("manifest.json"))["files"]}
            for name in z.namelist():
                if name != "manifest.json":
                    self.assertEqual(listed[name], hashlib.sha256(z.read(name)).hexdigest(), name)

    def test_names(self):
        self.assertRegex(fullexport.file_name("Site A"), r"^opendisco-full-Site-A-\d{8}-\d{4}\.zip$")
        self.assertRegex(fullexport.file_name(""), r"^opendisco-full-\d{8}-\d{4}\.zip$")


if __name__ == "__main__":
    unittest.main()
