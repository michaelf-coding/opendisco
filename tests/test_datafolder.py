"""Bringing the app's data over from an earlier folder (datafolder.move_old_data): on Windows from
%LOCALAPPDATA%\\Nekobyte-Coding\\OpenDisco (1.4.1 to 1.8.3) or \\Unknown\\OpenDisco (earlier) to
\\Michael-Froehlke\\OpenDisco, with nothing lost when a try is cut short.

    python3 -m unittest discover -s tests -v
"""
import filecmp
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import datafolder  # noqa: E402


class MoveOldData(unittest.TestCase):
    def setUp(self):
        self.top = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.top, True)
        self.addCleanup(setattr, datafolder, "in_use", None)
        self.old = self.top / "Nekobyte-Coding" / "OpenDisco" / "Data"
        (self.old / "config-backups" / "aa-bb-cc-dd-ee-ff").mkdir(parents=True)
        (self.old / "settings.json").write_text('{"hidden": ["aa:bb:cc:dd:ee:ff"]}')
        (self.old / "known_hosts").write_text("host key")
        (self.old / "config-backups" / "aa-bb-cc-dd-ee-ff" / "1.cfg").write_bytes(b"\0cfg" * 1000)
        older = self.top / "Unknown" / "OpenDisco" / "Data"
        older.mkdir(parents=True)
        (older / "settings.json").write_text("{}")
        self.new = self.top / "Michael-Froehlke" / "OpenDisco" / "Data"

    def marker(self):
        return json.loads((self.new / datafolder.MARKER).read_text())

    def assertSameFiles(self, a, b):
        fa, fb = datafolder._files(a), datafolder._files(b)
        self.assertEqual(set(fa), set(fb))
        for rel in fa:
            self.assertTrue(filecmp.cmp(fa[rel], fb[rel], shallow=False), rel)

    def assertNoStaging(self):
        self.assertEqual(list(self.new.parent.glob(f"Data{datafolder.STAGING}*")), [])

    def test_brings_the_newest_earlier_folder_once_and_keeps_it(self):
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertSameFiles(self.old, self.new)  # Nekobyte-Coding's, not Unknown's
        self.assertTrue(self.marker()["done"])
        self.assertTrue((self.old / "settings.json").exists())  # the earlier folder stays
        self.assertNoStaging()
        (self.old / "settings.json").write_text("changed since")
        self.assertEqual(datafolder.move_old_data(self.new), self.new)  # done: not again
        self.assertIn("hidden", (self.new / "settings.json").read_text())

    def test_a_folder_in_use_is_left_alone(self):
        self.new.mkdir(parents=True)
        (self.new / "settings.json").write_text("this version's")
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertEqual((self.new / "settings.json").read_text(), "this version's")
        self.assertFalse((self.new / "known_hosts").exists())
        self.assertTrue(self.marker()["done"])

    def test_a_bad_copy_uses_the_earlier_folder_and_tries_again(self):
        with mock.patch.object(datafolder.filecmp, "cmp", return_value=False):
            self.assertEqual(datafolder.move_old_data(self.new), self.old)
        self.assertEqual(datafolder.in_use, self.old)
        self.assertEqual((self.marker()["done"], self.marker()["from"]), (False, str(self.old)))
        self.assertEqual([p.name for p in self.new.iterdir()], [datafolder.MARKER])
        self.assertNoStaging()
        (self.old / "settings.json").write_text('{"saved": "while the earlier folder was used"}')
        datafolder.in_use = None
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertSameFiles(self.old, self.new)
        self.assertIsNone(datafolder.in_use)

    def test_a_try_cut_short_is_redone_from_the_earlier_folder(self):
        self.new.mkdir(parents=True)
        (self.new / "settings.json").write_text("half")
        (self.new / "config-backups").mkdir()
        (self.new / datafolder.MARKER).write_text(json.dumps({"done": False, "from": str(self.old)}))
        (self.new.parent / f"Data{datafolder.STAGING}left").mkdir()
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertSameFiles(self.old, self.new)
        self.assertNoStaging()

    def test_a_first_install(self):
        shutil.rmtree(self.top / "Nekobyte-Coding")
        shutil.rmtree(self.top / "Unknown")
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertTrue(self.marker()["done"])

    def test_no_new_folder_uses_the_earlier_one(self):
        (self.top / "Michael-Froehlke").write_text("a file where the folder goes")
        self.assertEqual(datafolder.move_old_data(self.new), self.old)

    def test_the_portable_linux_python_is_not_data(self):
        old, new = self.top / "ubnt-discover", self.top / "opendisco"
        (old / "python" / "bin").mkdir(parents=True)
        (old / "networks.txt").write_text("10.0.0.0/24")
        (new / "python").mkdir(parents=True)  # the new version's own, before any data
        self.assertEqual(datafolder.move_old_data(new), new)
        self.assertTrue((new / "networks.txt").exists())
        self.assertFalse((new / "python" / "bin").exists())

    def test_a_folder_holding_only_finders_or_explorers_files_is_not_in_use(self):
        # A .DS_Store from opening the new folder in Finder made it count as in use: the earlier
        # folder was skipped, and marked so for good (#104)
        self.new.mkdir(parents=True)
        for name in (".DS_Store", "._settings.json", "Thumbs.db", "desktop.ini", ".localized"):
            (self.new / name).write_bytes(b"\0")
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertEqual((self.new / "settings.json").read_text(), (self.old / "settings.json").read_text())
        self.assertEqual((self.marker()["done"], self.marker()["from"]), (True, str(self.old)))

    def test_an_earlier_folder_holding_only_finders_files_is_passed_over(self):
        newer = self.top / "Michael-Froehlke-not" / "x"  # (any path: earlier_folders is what decides)
        newer.mkdir(parents=True)
        (newer / ".DS_Store").write_bytes(b"\0")
        with mock.patch.object(datafolder, "earlier_folders", return_value=[newer, self.old]):
            self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertEqual(self.marker()["from"], str(self.old))
        self.assertTrue((self.new / "known_hosts").exists())

    def skipped(self, settings, networks=None):
        """The new folder as 2.0.0 to 2.1.0 left it after skipping the earlier one: marked done with
        nothing brought, then started afresh (terms agreed to, settings and networks written)."""
        self.new.mkdir(parents=True)
        (self.new / ".DS_Store").write_bytes(b"\0")
        datafolder._write(self.new / datafolder.MARKER, {"done": True, "from": None})
        (self.new / "terms.json").write_text('{"accepted": ["this version"]}')
        (self.new / "settings.json").write_text(json.dumps(settings))
        (self.new / "networks.txt").write_bytes(networks or datafolder.DEFAULT_NETWORKS.read_bytes())
        (self.old / "terms.json").write_text('{"accepted": ["the earlier one"]}')
        (self.old / "settings.json").write_text(json.dumps({"hidden": {"aa:bb:cc:dd:ee:ff": "AP"},
                                                            "language": "ja", "ssh_user": "ubnt"}))
        (self.old / "networks.txt").write_text("10.9.0.0/24 # the earlier version's own\n")

    def test_an_earlier_folder_skipped_by_an_earlier_version_is_brought_over_now(self):
        self.skipped({"hidden": {"11:22:33:44:55:66": "x"}, "language": "system", "cred_checked": []})
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertEqual((self.new / "known_hosts").read_text(), "host key")
        self.assertTrue(filecmp.cmp(self.old / "config-backups" / "aa-bb-cc-dd-ee-ff" / "1.cfg",
                                    self.new / "config-backups" / "aa-bb-cc-dd-ee-ff" / "1.cfg", shallow=False))
        self.assertEqual(json.loads((self.new / "settings.json").read_text()),
                         {"hidden": {"11:22:33:44:55:66": "x"}, "language": "system", "cred_checked": [],
                          "ssh_user": "ubnt"})  # the missing ones added, those set since kept
        self.assertEqual((self.new / "networks.txt").read_text(), "10.9.0.0/24 # the earlier version's own\n")
        self.assertEqual((self.new / "terms.json").read_text(), '{"accepted": ["this version"]}')
        self.assertEqual(self.marker(), {**self.marker(), "done": True, "from": str(self.old), "recovered": True})
        self.assertEqual(sorted(p.name for p in self.new.glob(".*.part")), [])
        (self.old / "notes.txt").write_text("added to the earlier folder since")  # once only
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertFalse((self.new / "notes.txt").exists())
        self.assertIsNone(datafolder.in_use)

    def test_a_skipped_earlier_folder_never_overwrites_what_is_saved_since(self):
        self.skipped({"hidden": {"11:22:33:44:55:66": "saved since"}, "ssh_user": "admin"}, b"10.1.0.0/24\n")
        (self.new / "known_hosts").write_text("a key saved since")
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertEqual(json.loads((self.new / "settings.json").read_text()),
                         {"hidden": {"11:22:33:44:55:66": "saved since"}, "ssh_user": "admin", "language": "ja"})
        self.assertEqual((self.new / "networks.txt").read_text(), "10.1.0.0/24\n")
        self.assertEqual((self.new / "known_hosts").read_text(), "a key saved since")
        self.assertTrue((self.new / "config-backups" / "aa-bb-cc-dd-ee-ff" / "1.cfg").exists())

    def test_logins_and_hidden_devices_emptied_since_stay_empty(self):
        cleared = {"hidden": {}, "saved_logins": [], "device_logins": {}, "factory_logins": {}}
        self.skipped({**cleared, "ssh_user": "", "cred_checked": []})
        (self.old / "settings.json").write_text(json.dumps({
            "hidden": {"aa:bb:cc:dd:ee:ff": "AP"}, "saved_logins": [{"id": "1", "label": "x", "user": "ubnt"}],
            "device_logins": {"aa:bb:cc:dd:ee:ff": "ubnt"}, "factory_logins": {"aa:bb:cc:dd:ee:ff": ["ubnt"]},
            "ssh_user": "ubnt", "cred_checked": ["aa:bb:cc:dd:ee:ff"]}))
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertEqual(json.loads((self.new / "settings.json").read_text()),
                         {**cleared, "ssh_user": "ubnt", "cred_checked": ["aa:bb:cc:dd:ee:ff"]})

    def test_a_skipped_earlier_folder_that_cannot_be_brought_is_tried_again(self):
        self.skipped({})
        with mock.patch.object(datafolder, "_copy_checked", side_effect=OSError("disk full")):
            self.assertEqual(datafolder.move_old_data(self.new), self.new)  # the new folder all the same
        self.assertIsNone(datafolder.in_use)
        self.assertEqual((self.marker()["done"], self.marker()["from"]), (True, None))
        self.assertEqual(datafolder.move_old_data(self.new), self.new)
        self.assertEqual((self.new / "known_hosts").read_text(), "host key")
        self.assertTrue(self.marker()["recovered"])

    def test_a_first_install_is_not_written_again_each_time(self):
        shutil.rmtree(self.top / "Nekobyte-Coding")
        shutil.rmtree(self.top / "Unknown")
        datafolder.move_old_data(self.new)
        written = self.marker()["time"]
        with mock.patch.object(datafolder, "_write") as write:
            self.assertEqual(datafolder.move_old_data(self.new), self.new)
        write.assert_not_called()
        self.assertEqual(self.marker()["time"], written)

    def test_windows_folder(self):
        with mock.patch.object(datafolder.sys, "platform", "win32"), \
                mock.patch.dict(datafolder.os.environ, {"LOCALAPPDATA": str(self.top)}):
            self.assertEqual(datafolder.default_dir(), self.new)


if __name__ == "__main__":
    unittest.main()
