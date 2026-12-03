"""The device tools' shared window frame (toolframe.py): the header's lines for a device, and the
named steps of a long job: which step a report of the tool's belongs to, and which marks the list
shows for it.

    python3 -m unittest discover -s tests -v
"""
import ast
import sys
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from opendisco import core, i18n, toolframe  # noqa: E402
from opendisco.toolframe import DOING, DONE, FAILED, TODO  # noqa: E402

JOBS = {"firmware": toolframe.FIRMWARE, "reboot": toolframe.REBOOT, "upload": toolframe.UPLOAD,
        "new login": toolframe.NEW_LOGIN, "new login renamed": toolframe.NEW_LOGIN_RENAMED}


def device(mac="aa:bb:cc:00:00:01", ip="192.0.2.10", **info):
    return core.Device(key=mac or f"ip:{ip}", mac=mac, ips=[ip] if ip else [], info=dict(info))


def states(steps, current, **how):
    return [state for state, _name in toolframe.step_states(steps, current, **how)]


class Header(unittest.TestCase):
    def test_name_then_model_and_address(self):
        d = device(hostname="Tower1-Sector-South", model="Rocket Prism 5AC")
        self.assertEqual(toolframe.header(d), ("Tower1-Sector-South", "Rocket Prism 5AC · 192.0.2.10"))

    def test_no_name_the_model_is_the_name_and_isnt_said_twice(self):
        self.assertEqual(toolframe.header(device(model="NanoBeam 5AC")), ("NanoBeam 5AC", "192.0.2.10"))

    def test_no_name_or_model_the_address_is_the_name(self):
        self.assertEqual(toolframe.header(device()), ("192.0.2.10", ""))

    def test_no_address_the_mac_stands_in(self):
        self.assertEqual(toolframe.header(device(ip="", hostname="Spare")), ("Spare", "aa:bb:cc:00:00:01"))
        self.assertEqual(toolframe.header(device(ip="")), ("aa:bb:cc:00:00:01", ""))

    def test_no_model(self):
        self.assertEqual(toolframe.header(device(hostname="Spare")), ("Spare", "192.0.2.10"))


class Reports(unittest.TestCase):
    """Each step's reports are the tools' own texts: they must still be worded so there."""

    @classmethod
    def setUpClass(cls):
        cls.said = set()
        for name in ("devicetools.py", "devicegui.py"):
            tree = ast.parse((SRC / "opendisco" / name).read_text(encoding="utf-8"))
            cls.said |= {node.value for node in ast.walk(tree)
                         if isinstance(node, ast.Constant) and isinstance(node.value, str)}

    def test_every_report_is_one_the_tools_make(self):
        for job, steps in JOBS.items():
            for key, _name, reports in steps:
                self.assertTrue(reports, (job, key))
                for template in reports:
                    self.assertIn(template, self.said, f"{job}, {key}: the tools no longer say this")

    def test_the_installers_start_is_the_one_that_ends_cancel(self):
        from opendisco import devicetools
        install = dict((key, reports) for key, _name, reports in toolframe.FIRMWARE)["install"]
        for start in devicetools.INSTALL_STARTS:
            self.assertIn(start, install)

    def test_keys_and_names_are_unique_within_a_job(self):
        for job, steps in JOBS.items():
            keys = [key for key, _name, _reports in steps]
            self.assertEqual(len(keys), len(set(keys)), job)
            names = [name for _key, name, _reports in steps]
            self.assertEqual(len(names), len(set(names)), job)

    def test_a_report_belongs_to_one_step_of_its_job(self):
        for job, steps in JOBS.items():
            seen = {}
            for key, _name, reports in steps:
                for template in reports:
                    self.assertNotIn(template, seen, f"{job}: in {seen.get(template)} and {key}")
                    seen[template] = key


class Steps(unittest.TestCase):
    def tearDown(self):
        i18n.set_language("en")

    def test_which_step_a_report_is(self):
        fw = toolframe.FIRMWARE
        self.assertEqual(toolframe.step_of(fw, "Downloading firmware 8.7.25 from Ubiquiti…"), "download")
        self.assertEqual(toolframe.step_of(fw, "Downloaded and checked (SHA-256 0123456789abcdef…)."), "download")
        self.assertEqual(toolframe.step_of(fw, "Making room on the device…"), "copy")
        self.assertEqual(toolframe.step_of(fw, "Copying the firmware to /tmp/fwupdate.bin…"), "copy")
        self.assertEqual(toolframe.step_of(fw, "Checking the copy on the device…"), "check")
        self.assertEqual(toolframe.step_of(fw, "Starting the installation. The device restarts on its own: don't "
                                               "unplug it."), "install")
        self.assertEqual(toolframe.step_of(fw, "Installing: waiting for the device to restart… 12s"), "install")
        self.assertEqual(toolframe.step_of(fw, "Installing: EdgeOS is writing the new image… 40s"), "install")
        self.assertEqual(toolframe.step_of(fw, "Installing: the device is offline while it writes the firmware… 3s"),
                         "install")  # (what the tool calls installing is never marked done while it says so)
        self.assertEqual(toolframe.step_of(fw, "EdgeOS added v3.0.1 as the image it boots; v2.0.9 stays as the "
                                               "backup. Restarting it to run the new one…"), "restart")
        self.assertEqual(toolframe.step_of(toolframe.REBOOT, "Restarting it…"), "restart")
        self.assertEqual(toolframe.step_of(toolframe.REBOOT, "Restarting… 6s"), "restart")
        self.assertEqual(toolframe.step_of(toolframe.REBOOT, "Restarting: waiting for it to come back… 31s"), "back")
        self.assertEqual(toolframe.step_of(toolframe.UPLOAD, "Kept its current config as a backup (2026-11-26 "
                                                             "10:00:00)."), "backup")
        self.assertEqual(toolframe.step_of(toolframe.UPLOAD, "Saving it to flash…"), "write")
        self.assertEqual(toolframe.step_of(toolframe.NEW_LOGIN, "Logging in with the new login…"), "login")

    def test_edgeos_rename_deleting_the_old_login_is_its_own_step_and_its_commit_stays_there(self):
        steps = toolframe.NEW_LOGIN_RENAMED
        at = toolframe.advance(steps, "login", "Deleting the old login ubnt, logged in as admin…")
        self.assertEqual(at, "delete")
        self.assertEqual(toolframe.advance(steps, at, "Committing and saving it…"), "delete")

    def test_a_percent_just_under_100_isnt_shown_as_100(self):
        self.assertEqual(toolframe.status_text("Copying…", 99.7), "Copying… 99%")

    def test_a_report_the_list_does_not_know(self):
        for text in ("", None, "Back after 95 s.", "The device rejected the firmware file.", "Cancelling…",
                     "Restarting it… and more", "x Restarting it…"):
            self.assertIsNone(toolframe.step_of(toolframe.FIRMWARE, text), text)

    def test_reports_are_matched_in_the_apps_language(self):
        for code in ("es", "pt-BR", "ja"):
            i18n.set_language(code)
            for job, steps in JOBS.items():
                for key, _name, reports in steps:
                    for template in reports:
                        values = dict(version="8.7.25", checksum="0123456789abcdef", path="/tmp/fw.bin", seconds=12,
                                      image="v3.0.1", backup="v2.0.9", date="2026-11-26", error="timed out",
                                      old="ubnt", new="admin")
                        said = i18n.tr(template, **values)
                        self.assertNotEqual(said, template.format(**values),
                            f"{code}: not translated: {template}")
                        self.assertEqual(toolframe.step_of(steps, said), key, (code, job, said))
                        self.assertEqual(toolframe.step_of(steps, said + " 7s"), key, (code, job, said))

    def test_the_marks_never_go_back(self):
        fw, at = toolframe.FIRMWARE, None
        for text, expected in (("Downloading firmware 8.7.25 from Ubiquiti…", "download"),
                               ("Making room on the device…", "copy"),
                               ("Copying the firmware to /tmp/fwupdate.bin…", "copy"),
                               ("Something the list doesn't know", "copy"),
                               ("Downloading firmware 8.7.25 from Ubiquiti…", "copy"),  # (an earlier step's words)
                               ("Checking the copy on the device…", "check"),
                               ("Installing: waiting for the device to restart… 3s", "install"),
                               ("Installing: the device is offline while it writes the firmware… 9s", "install"),
                               ("Back after 95 s.", "install"),  # (the window's last line: finish marks them all)
                               ("Restarting it…", "restart")):
            at = toolframe.advance(fw, at, text)
            self.assertEqual(at, expected, text)

    def test_a_job_may_start_at_a_later_step(self):
        self.assertEqual(toolframe.advance(toolframe.FIRMWARE, None, "Checking the copy on the device…"), "check")
        self.assertIsNone(toolframe.advance(toolframe.FIRMWARE, None, "Cancelling…"))

    def test_marks_before_anything_is_reported(self):
        self.assertEqual(states(toolframe.FIRMWARE, None), [TODO] * 5)

    def test_marks_for_a_step_in_progress(self):
        self.assertEqual(states(toolframe.FIRMWARE, "download"), [DOING, TODO, TODO, TODO, TODO])
        self.assertEqual(states(toolframe.FIRMWARE, "check"), [DONE, DONE, DOING, TODO, TODO])
        self.assertEqual(states(toolframe.FIRMWARE, "restart"), [DONE, DONE, DONE, DONE, DOING])
        self.assertEqual(states(toolframe.REBOOT, "back"), [DONE, DOING])

    def test_marks_once_it_is_over(self):
        self.assertEqual(states(toolframe.FIRMWARE, "restart", finished=True), [DONE] * 5)
        self.assertEqual(states(toolframe.FIRMWARE, "copy", finished=True), [DONE] * 5)  # (over, whatever was said last)
        self.assertEqual(states(toolframe.REBOOT, None, finished=True), [DONE, DONE])

    def test_marks_when_it_failed(self):
        self.assertEqual(states(toolframe.FIRMWARE, "copy", finished=True, failed=True),
                         [DONE, FAILED, TODO, TODO, TODO])
        self.assertEqual(states(toolframe.FIRMWARE, "restart", finished=True, failed=True),
                         [DONE, DONE, DONE, DONE, FAILED])
        self.assertEqual(states(toolframe.FIRMWARE, None, finished=True, failed=True), [TODO] * 5)

    def test_an_unknown_step_marks_nothing(self):
        self.assertEqual(states(toolframe.REBOOT, "no such step"), [TODO, TODO])

    def test_the_list_as_text(self):
        self.assertEqual(toolframe.step_lines(toolframe.REBOOT, "back"), "✓ Restart\n▸ Wait for it to come back")
        self.assertEqual(toolframe.step_lines(toolframe.REBOOT, "restart", finished=True, failed=True),
                         "✗ Restart\n○ Wait for it to come back")
        self.assertEqual(toolframe.step_lines(toolframe.FIRMWARE, None).splitlines()[0], "○ Download")


class Status(unittest.TestCase):
    def test_what_it_says_and_how_far(self):
        self.assertEqual(toolframe.status_text("Copying the firmware to /tmp/fwupdate.bin…", 46.4),
                         "Copying the firmware to /tmp/fwupdate.bin… 46%")
        self.assertEqual(toolframe.status_text("Copying…", 0), "Copying… 0%")

    def test_no_percentage_given_or_nothing_left_to_count(self):
        self.assertEqual(toolframe.status_text("Checking the copy on the device…"), "Checking the copy on the device…")
        self.assertEqual(toolframe.status_text("Downloaded and checked.", 100), "Downloaded and checked.")
        self.assertEqual(toolframe.status_text("", 40), "")
        self.assertEqual(toolframe.status_text(None), "")


class LabelWidth(unittest.TestCase):
    def test_short_labels_keep_the_width_they_had(self):
        self.assertEqual(toolframe.label_width(["Username", "Password", "Port"]), 80)
        self.assertEqual(toolframe.label_width([]), 80)
        self.assertEqual(toolframe.label_width(["Again"], least=120), 120)

    def test_the_longest_label_is_shown_whole(self):
        wide = toolframe.label_width(["Puerto", "Nombre de usuario", "Contraseña"])
        self.assertGreater(wide, 120)  # (17 letters were cut short at 80)
        self.assertLess(wide, 160)
        self.assertEqual(wide, toolframe.label_width(["Nombre de usuario"]))

    def test_a_japanese_letter_counts_twice(self):
        self.assertEqual(toolframe.label_width(["保存したログイン"]), toolframe.label_width(["x" * 16]))


if __name__ == "__main__":
    unittest.main()
