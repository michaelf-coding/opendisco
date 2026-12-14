"""The desktops' Settings window in sections: every setting the one long window offered is still
offered, in exactly one section, with the same wording and the same settings.json key.

The first tests need no window (and run where Toga isn't installed): they walk what the old
window offered against settingsview's list, and read app.py as text for the window's parts. The
last ones build the app as a desktop does with Toga's dummy backend (nothing is drawn), open
Settings, and change, save and cancel; they run the app in a process of its own and are skipped
where Toga and its dummy backend aren't installed.

    python3 -m unittest discover -s tests -v
"""
import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from opendisco import i18n, mainview, records, savedlogins, settingsview  # noqa: E402

APP = (SRC / "opendisco" / "app.py").read_text(encoding="utf-8")

# What the one long Settings window offered (2.0.0), by the name settings.json keeps it under, and
# the capability the platform needed for it (None: every desktop).
OLD = {"language": None, "appearance": None, "check_app_updates": "updates", "check_cve_updates": None,
       "check_firmware": None, "keep_addresses": "aliases", "sweep_subnets": None, "subnets_per_vlan": "aliases",
       "networks": "aliases", "saved_logins": None, "save_device_credentials": None, "update_status": "updates",
       "nvd_notice": None}
# and what it said, each text once
OLD_TEXTS = ("Language", "A new language takes effect the next time OpenDisco opens.", "Appearance",
             "Check for OpenDisco updates when opening", "Check for new CVEs when opening",
             "Check firmware versions during scans", "Keep temporary addresses while OpenDisco is open",
             "Also sweep these subnets", "10.20.0.0/24   # a subnet or an address a line",
             "Subnets probed per VLAN", "Networks probed through temporary addresses", "Restore defaults",
             "Every scan also sweeps {targets}.", "Settings: a list with a mistake wasn't saved.")
EVERYTHING = {"platform": "linux", "mobile": False, "aliases": True, "updates": True}


def app_tree():
    return ast.parse(APP)


def assigned(name):
    """The value app.py gives a module-level name, as Python reads the text."""
    for node in app_tree().body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == name for t in node.targets):
            return node.value
    raise AssertionError(f"app.py has no {name}")


class EverySettingHasItsSection(unittest.TestCase):
    def test_each_old_setting_is_in_exactly_one_section(self):
        found = settingsview.offered(EVERYTHING)
        for name in OLD:
            where = [section for section, _title, shown in found if name in shown]
            self.assertEqual(len(where), 1, f"{name} is in {where}")
            self.assertEqual(sum(shown.count(name) for _section, _title, shown in found), 1, name)

    def test_nothing_is_offered_that_the_old_window_did_not_have(self):
        self.assertEqual(sorted(name for name, _section, _needs in settingsview.ITEMS), sorted(OLD))

    def test_each_is_offered_on_the_platforms_it_was(self):
        for updates in (True, False):
            for aliases in (True, False):
                caps = {"platform": "x", "mobile": False, "aliases": aliases, "updates": updates}
                shown = [name for _section, _title, names in settingsview.offered(caps) for name in names]
                for name, needs in OLD.items():
                    self.assertEqual(name in shown, needs is None or caps[needs], (name, caps))
                    self.assertEqual(settingsview.offers(name, caps), name in shown)

    def test_the_sections_are_the_ones_asked_for(self):
        found = {section: shown for section, _title, shown in settingsview.offered(EVERYTHING)}
        self.assertEqual(list(found), ["general", "scanning", "networks", "logins", "updates"])
        self.assertEqual(found["general"], ["language", "appearance", "check_app_updates", "check_cve_updates",
                                            "nvd_notice"])
        self.assertEqual(found["scanning"], ["check_firmware", "keep_addresses", "sweep_subnets", "subnets_per_vlan"])
        self.assertEqual(found["networks"], ["networks"])
        self.assertEqual(found["logins"], ["saved_logins", "save_device_credentials"])
        self.assertEqual(found["updates"], ["update_status"])
        self.assertEqual([title for _section, title in settingsview.SECTIONS],
                         ["General", "Scanning", "Networks", "Saved logins", "Updates"])

    def test_a_section_with_nothing_to_show_is_left_out(self):
        bare = {"platform": "x", "mobile": False, "aliases": False, "updates": False}
        self.assertEqual([section for section, _title, _shown in settingsview.offered(bare)],
                         ["general", "scanning", "logins"])

    def test_a_setting_the_list_does_not_know_goes_in_general(self):
        self.assertEqual(settingsview.section_of("a_new_switch"), "general")
        self.assertTrue(settingsview.offers("a_new_switch", {}))
        found = dict((section, shown) for section, _title, shown in settingsview.offered(EVERYTHING, ["a_new_switch"]))
        self.assertEqual(found["general"][-1], "a_new_switch")
        self.assertEqual(sum(shown.count("a_new_switch") for shown in found.values()), 1)

    def test_the_names_are_the_keys_settings_json_keeps(self):
        names = [name for name, _section, _needs in settingsview.ITEMS]
        for key in (i18n.SETTING, mainview.APPEARANCE_KEY, records.SWEEP_KEY, savedlogins.KEY):
            self.assertIn(key, names)
        self.assertEqual(ast.literal_eval(assigned("SUBNETS_KEY")), "subnets_per_vlan")
        self.assertIn("subnets_per_vlan", names)


class TheWindowIsMadeFromTheList(unittest.TestCase):
    """app.py can't be loaded without Toga, so it's read as text."""

    def test_every_switch_of_the_app_has_a_place(self):
        switches = [key.value for key in assigned("SETTINGS").keys]
        self.assertEqual(sorted(switches), ["check_app_updates", "check_cve_updates", "check_firmware",
                                            "keep_addresses"])
        names = [name for name, _section, _needs in settingsview.ITEMS]
        for key in switches:  # a switch added later is given its section here (till then: General)
            self.assertIn(key, names)

    def test_the_window_builds_a_part_for_each_thing_offered(self):
        window = next(node for node in ast.walk(app_tree())
                      if isinstance(node, ast.FunctionDef) and node.name == "_settings_window")
        built = {node.slice.value for node in ast.walk(window)
                 if isinstance(node, ast.Subscript) and getattr(node.value, "id", None) == "parts"
                 and isinstance(node.slice, ast.Constant)}
        switches = {key.value for key in assigned("SETTINGS").keys}  # (made in a loop over SETTINGS)
        self.assertEqual(built | switches, set(OLD))

    def test_the_wording_is_the_old_window_s(self):
        said = {node.value for node in ast.walk(app_tree()) if isinstance(node, ast.Constant)
                and isinstance(node.value, str)}
        for text in OLD_TEXTS:
            self.assertIn(text, said)

    def test_the_switches_ask_the_list_which_platforms_they_are_for(self):
        offers = next(node for node in ast.walk(app_tree())
                      if isinstance(node, ast.FunctionDef) and node.name == "_offers_setting")
        self.assertIn("settingsview.offers", ast.unparse(offers))


CHILD = r"""
import json, os, sys
sys.path.insert(0, sys.argv[1])
try:
    import toga, toga_dummy  # noqa: F401
except ImportError:
    print(json.dumps({"skip": "Toga and its dummy backend aren't installed"}))
    sys.exit(0)
from opendisco import core, terms
capabilities = core.capabilities
phone = sys.argv[2] == "phone"
core.capabilities = lambda: {**capabilities(), "platform": "testphone" if phone else "testdesk", "mobile": phone,
                             "aliases": not phone, "listen": False}
from opendisco import app as appmod
appmod.OpenDiscoApp._launch_checks = lambda self: None  # nothing on the network
appmod.OpenDiscoApp._let_shrink = lambda self, label, lines=False: None  # (asks the real backends' widgets)
terms.agreed = lambda folder: True
if sys.argv[2].startswith("language="):  # a settings.json someone edited by hand, there before the app opens
    load = appmod.OpenDiscoApp._load_settings

    def edited(self):
        self.settings_path.parent.mkdir(parents=True, exist_ok=True)
        self.settings_path.write_text(json.dumps({"language": json.loads(sys.argv[2][len("language="):]),
                                                  "check_firmware": False}))
        return load(self)
    appmod.OpenDiscoApp._load_settings = edited
app = appmod.main()
out = {}


def walk(widget):
    yield widget
    kind = type(widget).__name__
    inner = [widget.content] if kind == "ScrollContainer" else list(getattr(widget, "children", None) or [])
    for child in inner:
        if child is not None:
            yield from walk(child)


def of_kind(root, kind):
    return [w for w in walk(root) if type(w).__name__ == kind]


def texts(root, but=()):
    found = []
    for w in walk(root):
        if any(w is other for other in but):
            continue
        for text in (getattr(w, "text", None), getattr(w, "placeholder", None)):
            if text:
                found.append(" ".join(str(text).split()))
    return found


def saved():
    try:
        return json.loads(app.settings_path.read_text(encoding="utf-8"))
    except OSError:
        return {}


if sys.argv[2].startswith("language="):
    app.preferences()
    window = next(w for w in app.windows if w is not app.main_window and not w.closed)  # (its title translated)
    out["shown"] = of_kind(window.content, "Selection")[0].value
    out["in memory"] = [app.settings.get("language"), app.settings.get("check_firmware")]
    print(json.dumps(out))
    sys.exit(0)

if phone:
    app.preferences()
    page = app.main_window.content
    out["buttons"] = [b.text for b in of_kind(page, "Button")]
    out["switches"] = [s.text for s in of_kind(page, "Switch")]
    of_kind(page, "Switch")[0].value = False  # kept at once, as before
    out["saved at once"] = saved().get("check_app_updates")
    print(json.dumps(out))
    sys.exit(0)


def settings_window():
    app.preferences()
    return next(w for w in app.windows if w.title == "Settings" and not w.closed)


def sections(window):  # the list on the left: the first box that holds only buttons
    return next(list(w.children) for w in walk(window.content) if len(w.children) > 1
                and all(type(child).__name__ == "Button" for child in w.children))


def choose(window, n):
    sections(window)[n]._impl.simulate_press()


def press(window, text):
    next(b for b in of_kind(window.content, "Button") if b.text == text)._impl.simulate_press()


window = settings_window()
out["sections"] = [b.text for b in sections(window)]
out["last buttons"] = [b.text for b in of_kind(window.content, "Button")[-2:]]
out["first shown"] = [b.text for b in sections(window) if b.style.font_weight == "bold"]
pages = {}
for n, name in enumerate(out["sections"]):
    choose(window, n)
    pages[name] = texts(window.content, but=of_kind(window.content, "Button")[-2:] + sections(window))
out["pages"] = pages
out["open twice"] = [settings_window() is window, len([w for w in app.windows if w.title == "Settings"])]

# changes in three sections, one of them a list with a mistake: Save keeps the window, nothing is saved
app._save_settings()  # (a first start has no settings.json yet)
before = saved()
choose(window, 0)
language, look = of_kind(window.content, "Selection")
language.value = "Español"
out["language said"] = [w.text for w in of_kind(window.content, "Label") if "OpenDisco" in w.text]
look.value = "Dark"
out["dark before Save"] = app.settings.get("appearance")
choose(window, 1)
firmware, keep = of_kind(window.content, "Switch")
firmware.value = False
of_kind(window.content, "NumberInput")[0].value = 5
sweep = of_kind(window.content, "MultilineTextInput")[0]
sweep.value = "10.20.0.0/24\n10.99.0.0/33\n"
choose(window, 2)
networks = of_kind(window.content, "MultilineTextInput")[0]
file_before = app.networks_path.read_text(encoding="utf-8")
networks.value = file_before + "\n10.77.0.0/24\n"
choose(window, 0)
press(window, "Save")
out["mistake"] = {"closed": window.closed, "saved same": saved() == before,
                  "file same": app.networks_path.read_text(encoding="utf-8") == file_before,
                  "in memory": [app.settings.get("check_firmware", True), app.settings.get("language")],
                  "shown": [b.text for b in sections(window) if b.style.font_weight == "bold"],
                  "says": [text for text in texts(window.content) if "10.99.0.0/33" in text]}
sweep.value = "10.20.0.0/24\n"
press(window, "Save")
after = saved()
out["save"] = {"closed": window.closed, "new": {k: after[k] for k in after if after[k] != before.get(k)},
               "file": app.networks_path.read_text(encoding="utf-8") == file_before + "\n10.77.0.0/24\n",
               "open": app.close_settings is None and app.networks is None}

# settings.json can't be written (permission denied, a full disk): Save keeps the window open with
# what was picked, says so, and the settings stay as they were; Save again once it can be written
from opendisco import util
write = util.atomic_write_text
unwritable = {}
for name, error in (("denied", PermissionError(13, "Permission denied")), ("full", OSError(28, "No space left on device"))):
    def fail(*args, error=error, **kwargs):
        raise error
    util.atomic_write_text = fail
    before = saved()
    window = settings_window()
    choose(window, 0)
    of_kind(window.content, "Selection")[0].value = "日本語"
    choose(window, 1)
    of_kind(window.content, "Switch")[0].value = True
    if name == "full":  # the networks file too: it's written first, and stays written
        choose(window, 2)
        file_before = app.networks_path.read_text(encoding="utf-8")
        of_kind(window.content, "MultilineTextInput")[0].value = file_before + "10.88.0.0/24\n"
    press(window, "Save")
    unwritable[name] = {"closed": window.closed, "saved same": saved() == before,
                        "networks": [t for t in texts(window.content) if "Saved " in t and "networks.txt" in t],
                        "in memory": [app.settings.get("language"), app.settings.get("check_firmware")],
                        "says": [t for t in texts(window.content) if error.strerror in t]}
    choose(window, 1)
    unwritable[name]["picked"] = of_kind(window.content, "Switch")[0].value
    util.atomic_write_text = write
    press(window, "Save")
    unwritable[name]["again"] = {"closed": window.closed, "saved": [saved().get("language"),
                                                                    saved().get("check_firmware")]}
    if name == "full":
        unwritable[name]["networks file"] = "10.88.0.0/24" in app.networks_path.read_text(encoding="utf-8")
        app.networks_path.write_text(file_before, encoding="utf-8")
    window = settings_window()  # back as it was for the rest
    choose(window, 0)
    of_kind(window.content, "Selection")[0].value = "Español"
    choose(window, 1)
    of_kind(window.content, "Switch")[0].value = False
    press(window, "Save")
out["unwritable"] = unwritable

# Cancel: nothing changes
before = saved()
window = settings_window()
choose(window, 1)
out["reopened"] = [[s.value for s in of_kind(window.content, "Switch")],
                   int(of_kind(window.content, "NumberInput")[0].value),
                   of_kind(window.content, "MultilineTextInput")[0].value]
of_kind(window.content, "Switch")[1].value = False
of_kind(window.content, "MultilineTextInput")[0].value = "10.30.0.0/24\n"
choose(window, 0)
of_kind(window.content, "Selection")[1].value = "Light"
press(window, "Cancel")
out["cancel"] = {"closed": window.closed, "saved same": saved() == before,
                 "in memory": [app.settings.get("keep_addresses", True), app.settings.get("appearance"),
                               app.settings.get("sweep_subnets")]}

# closed from the title bar: as Cancel, nothing is saved
before = saved()
window = settings_window()
choose(window, 1)
of_kind(window.content, "Switch")[1].value = False
of_kind(window.content, "MultilineTextInput")[0].value = "not a subnet\n"
window._impl.simulate_close()
after = saved()
out["title bar"] = {"saved same": after == before, "in memory": app.settings.get("keep_addresses", True),
                    "open": app.close_settings is None}

# one more switch than the list knows: it shows, in General
appmod.SETTINGS["a_new_switch"] = "A new switch"
window = settings_window()
choose(window, 0)
out["new switch"] = [s.text for s in of_kind(window.content, "Switch")]
print(json.dumps(out))
"""


def run_child(kind):
    with tempfile.TemporaryDirectory(prefix="opendisco-test-") as home:
        env = {**os.environ, "TOGA_BACKEND": "toga_dummy", "HOME": home, "XDG_DATA_HOME": f"{home}/data",
               "XDG_CONFIG_HOME": f"{home}/config", "XDG_CACHE_HOME": f"{home}/cache", "LANG": "C", "LC_ALL": "C",
               "LANGUAGE": "en"}
        done = subprocess.run([sys.executable, "-c", CHILD, str(SRC), kind], env=env, capture_output=True, text=True,
                              timeout=120)
    lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
    out = json.loads(lines[-1]) if lines else {}
    if out.get("skip"):
        raise unittest.SkipTest(out["skip"])
    if done.returncode != 0 or not out:
        raise AssertionError(done.stderr[-2000:])
    return out


class TheDesktopWindow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = run_child("desktop")

    def test_the_sections_and_the_buttons(self):
        self.assertEqual(self.out["sections"], ["General", "Scanning", "Networks", "Saved logins", "Updates"])
        self.assertEqual(self.out["last buttons"], ["Cancel", "Save"])
        self.assertEqual(self.out["first shown"], ["General"])
        self.assertEqual(self.out["open twice"], [True, 1])

    def test_every_old_wording_is_offered_once(self):
        pages = self.out["pages"]
        where = {"Language": "General", "A new language takes effect the next time OpenDisco opens.": "General",
                 "Appearance": "General", "Check for OpenDisco updates when opening": "General",
                 "Check for new CVEs when opening": "General",
                 "Check firmware versions during scans": "Scanning",
                 "Keep temporary addresses while OpenDisco is open": "Scanning",
                 "Also sweep these subnets": "Scanning", "10.20.0.0/24 # a subnet or an address a line": "Scanning",
                 "Subnets probed per VLAN": "Scanning",
                 "Networks probed through temporary addresses": "Networks", "Restore defaults": "Networks",
                 "Saved logins": "Saved logins", "Add…": "Saved logins", "Edit…": "Saved logins",
                 "Remove": "Saved logins", "Remember working logins": "Saved logins"}
        for text, section in where.items():
            found = [name for name, said in pages.items() for line in said if line == text]
            self.assertEqual(found, [section], text)
        for start, section in (("This product uses the NVD API", "General"), ("Routed or VPN subnets", "Scanning"),
                               ("Trunk VLANs, Direct and Probe discovered networks", "Scanning"),
                               ("With Probe listed networks on", "Networks"), ("Updates: ", "Updates")):
            found = [name for name, said in pages.items() for line in said if line.startswith(start)]
            self.assertEqual(found, [section], start)

    def test_nothing_changes_until_save(self):
        self.assertIsNone(self.out["dark before Save"])
        self.assertEqual(len(self.out["language said"]), 1)
        self.assertEqual(len(self.out["language said"][0].splitlines()), 2)  # in the coming language too

    def test_save_with_a_list_that_cannot_be_used_saves_nothing_and_shows_it(self):
        mistake = self.out["mistake"]
        self.assertFalse(mistake["closed"])
        self.assertTrue(mistake["saved same"])
        self.assertTrue(mistake["file same"])
        self.assertEqual(mistake["in memory"], [True, None])
        self.assertEqual(mistake["shown"], ["Scanning"])
        self.assertEqual(len(mistake["says"]), 1)

    def test_save_applies_every_section_at_once_under_the_old_keys(self):
        save = self.out["save"]
        self.assertTrue(save["closed"])
        self.assertEqual(save["new"], {"language": "es", "appearance": "dark", "check_firmware": False,
                                       "subnets_per_vlan": 5, "sweep_subnets": ["10.20.0.0/24"]})
        self.assertTrue(save["file"])
        self.assertTrue(save["open"])
        self.assertEqual(self.out["reopened"], [[False, True], 5, "10.20.0.0/24"])

    def test_save_when_settings_cannot_be_written_keeps_the_window_and_the_old_settings(self):
        for name, said in self.out["unwritable"].items():
            with self.subTest(name):
                self.assertFalse(said["closed"])
                self.assertTrue(said["saved same"])
                self.assertEqual(said["in memory"], ["es", False])  # as they were, not as picked
                self.assertEqual(len(said["says"]), 1)
                self.assertIs(said["picked"], True)  # still there, to Save again
                self.assertEqual(said["again"], {"closed": True, "saved": ["ja", True]})
        self.assertEqual(self.out["unwritable"]["denied"]["networks"], [])
        self.assertEqual(len(self.out["unwritable"]["full"]["networks"]), 1)  # says the networks file was saved
        self.assertIs(self.out["unwritable"]["full"]["networks file"], True)

    def test_cancel_changes_nothing(self):
        cancel = self.out["cancel"]
        self.assertTrue(cancel["closed"])
        self.assertTrue(cancel["saved same"])
        self.assertEqual(cancel["in memory"], [True, "dark", ["10.20.0.0/24"]])

    def test_closed_from_the_title_bar_nothing_is_saved(self):
        closed = self.out["title bar"]
        self.assertTrue(closed["saved same"])
        self.assertIs(closed["in memory"], True)
        self.assertTrue(closed["open"])

    def test_a_switch_the_list_does_not_know_still_shows(self):
        self.assertEqual(self.out["new switch"][-1], "A new switch")


class AHandEditedLanguage(unittest.TestCase):
    def test_the_app_opens_with_the_systems_language_and_keeps_the_other_settings(self):
        for value in ([], {}, None, 7, "xx", '"ja"'):
            with self.subTest(value=value):
                out = run_child("language=" + (value if isinstance(value, str) and value.startswith('"')
                                               else json.dumps(value)))
                if value == '"ja"':
                    self.assertEqual(out["shown"], "日本語")
                    self.assertEqual(out["in memory"], ["ja", False])
                else:
                    self.assertEqual(out["shown"], "System")
                    self.assertEqual(out["in memory"], ["system", False])


class ThePhonesPage(unittest.TestCase):
    def test_phones_keep_their_one_page(self):
        out = run_child("phone")
        self.assertIn("Done", out["buttons"])
        self.assertNotIn("Cancel", out["buttons"])
        self.assertEqual(out["switches"], ["Check for OpenDisco updates when opening",
                                           "Check for new CVEs when opening", "Check firmware versions during scans"])
        self.assertIs(out["saved at once"], False)


if __name__ == "__main__":
    unittest.main()
