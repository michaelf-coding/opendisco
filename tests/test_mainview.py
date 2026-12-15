"""The desktop main window's list (mainview.py): the columns that show and their order, the filter
buttons with their counts, the status dots and the remembered layout.

    python3 -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, mainview, records  # noqa: E402

COLUMNS = list(core.EXPORT_COLUMNS)
CVE = SimpleNamespace(cve={"id": "CVE-2020-0000", "score": 9.8})  # a known CVE, as vulns.check lists them


def device(key, ip="", parent=None, issues=(), cves=None, newer=False, name="", firmware="", **kw):
    info = {**({"hostname": name} if name else {}), **({"firmware": firmware} if firmware else {})}
    d = core.Device(key=key, ips=[ip] if ip else [], info=info, **kw)
    d.issues = [tuple(issue) for issue in issues]
    d.cves = cves
    if newer:
        d.health["firmware"] = {"newer": True, "latest": "9.9.9", "current": "1.0.0"}
    if parent:
        d.found_by = {"key": parent, "ip": "", "how": "ssh"}
    return d


def keys(rows):
    return [(d.key, depth) for d, depth in rows]


class NameCell(unittest.TestCase):
    def test_the_name(self):
        self.assertEqual(mainview.name_text(device("a", "192.0.2.1", name="Tower1", mac="aa:bb:cc:00:00:01")), "Tower1")

    def test_no_name_shows_the_mac(self):
        # heard only by its MAC (Sniff, Direct): the MAC column starts hidden, so the name's cell says it
        self.assertEqual(mainview.name_text(device("aa:bb:cc:00:00:01", mac="aa:bb:cc:00:00:01")), "aa:bb:cc:00:00:01")
        self.assertEqual(mainview.name_text(device("a", "192.0.2.1", mac="aa:bb:cc:00:00:01")), "aa:bb:cc:00:00:01")

    def test_no_name_and_no_mac_shows_the_address(self):
        self.assertEqual(mainview.name_text(device("ip:192.0.2.7", "192.0.2.7")), "192.0.2.7")

    def test_nothing_known_is_empty(self):
        self.assertEqual(mainview.name_text(device("x")), "")

    def test_found_through_another_device_is_indented(self):
        d = device("b", "192.0.2.2", name="CPE", parent="a")
        self.assertEqual(mainview.name_text(d, 1), "└ CPE")
        self.assertEqual(mainview.name_text(d, 2), "    └ CPE")
        self.assertEqual(mainview.name_text(device("b", "192.0.2.2", parent="a"), 1), "└ 192.0.2.2")

    def test_a_note_is_marked_after_the_name(self):
        d = device("b", "192.0.2.2", name="CPE", note="on the roof")
        self.assertEqual(mainview.name_text(d), f"CPE {records.NOTE_MARK}")
        self.assertEqual(mainview.name_text(d, 2), f"    └ CPE {records.NOTE_MARK}")  # (the indent stays)


class Icon:
    """A status dot as Toga's GTK backend before 0.5.7 has it: asking whether two are equal raises."""

    def __eq__(self, other):
        raise AttributeError("'Icon' object has no attribute 'path'")

    __hash__ = object.__hash__


class ChangedCells(unittest.TestCase):
    def test_a_dot_that_changed_is_told_by_which_icon_it_is(self):
        red, green = Icon(), Icon()
        self.assertTrue(mainview.cell_changed((red, "Tower1"), (green, "Tower1")))  # (it raised here)
        self.assertFalse(mainview.cell_changed((red, "Tower1"), (red, "Tower1")))
        self.assertTrue(mainview.cell_changed((red, "Tower1"), (red, "Tower1 ✎")))
        self.assertTrue(mainview.cell_changed((red, "Tower1"), (green, "Tower2")))

    def test_plain_cells_by_their_text(self):
        self.assertFalse(mainview.cell_changed("10.60.12.1", "10.60.12.1"))
        self.assertTrue(mainview.cell_changed("3 ms", "4 ms"))
        self.assertTrue(mainview.cell_changed("", "OK"))

    def test_a_cell_that_gains_or_loses_its_dot(self):
        dot = Icon()
        self.assertTrue(mainview.cell_changed("Tower1", (dot, "Tower1")))
        self.assertTrue(mainview.cell_changed((dot, "Tower1"), "Tower1"))
        self.assertTrue(mainview.cell_changed(None, (dot, "Tower1")))


class Columns(unittest.TestCase):
    def test_default_columns(self):
        self.assertEqual(mainview.shown_columns(None, COLUMNS),
                         ["Name", "IP", "Model", "Firmware", "Latency", "Ethernet", "Status"])

    def test_default_columns_before_ethernet(self):
        columns = [c for c in COLUMNS if c != "Ethernet"]
        self.assertEqual(mainview.shown_columns(None, columns),
                         ["Name", "IP", "Model", "Firmware", "Latency", "Status"])

    def test_every_shown_column_sorts(self):
        devs = [core.Device(key="a", ips=["192.0.2.1"]), core.Device(key="b")]
        for heading in mainview.column_order(COLUMNS):
            for descending in (False, True):
                rows = records.sort_tree(mainview.filter_tree(devs), heading.lower(), descending)
                self.assertEqual(sorted(d.key for d, _depth in rows), ["a", "b"], heading)

    def test_every_column_is_listed_once(self):
        order = mainview.column_order(COLUMNS)
        self.assertEqual(order[:2], ["Name", "IP"])
        self.assertEqual(sorted(order), sorted(COLUMNS))

    def test_an_unknown_column_shows(self):
        # a later version's column, after Latency: on by default, and with a saved choice from before it
        columns = COLUMNS[:COLUMNS.index("Latency") + 1] + ["Link"] + COLUMNS[COLUMNS.index("Latency") + 1:]
        self.assertEqual(mainview.shown_columns(None, columns),
                         ["Name", "IP", "Model", "Firmware", "Latency", "Link", "Ethernet", "Status"])
        self.assertIn("Link", mainview.shown_columns(["vlan", "mac"], columns))

    def test_saved_choice(self):
        shown = mainview.shown_columns(["latency", "firmware"], COLUMNS)
        self.assertNotIn("Latency", shown)
        self.assertIn("MAC", shown)
        self.assertEqual(mainview.shown_columns([], COLUMNS), mainview.column_order(COLUMNS))

    def test_name_always_shows_and_strangers_are_dropped(self):
        self.assertEqual(mainview.hidden_columns(["name", "nonsense", 7, "via"], COLUMNS), {"via"})
        self.assertEqual(mainview.hidden_columns("vlan", COLUMNS),  # not a list: as at first
                         {c.lower() for c in mainview.HIDDEN_COLUMNS})

    def test_hidden_by_default_are_columns(self):
        self.assertLessEqual(set(mainview.HIDDEN_COLUMNS), set(COLUMNS))


class Cells(unittest.TestCase):
    def test_firmware_short_when_newer(self):
        d = device("a", newer=True, firmware="XC.v8.7.11.46972")
        d.health["firmware"]["current"] = "8.7.11"
        self.assertEqual(mainview.firmware_text(d), "8.7.11 ↑ 9.9.9")
        d.health["firmware"]["current"] = ""  # not told apart: the version as the device says it
        self.assertEqual(mainview.firmware_text(d), "8.7.11.46972 ↑ 9.9.9")

    def test_firmware_as_it_is_otherwise(self):
        self.assertEqual(mainview.firmware_text(device("a", firmware="8.7.11")), "8.7.11")
        d = device("b", firmware="8.7.25")
        d.health["firmware"] = {"newer": False, "latest": "8.7.25", "current": "8.7.25"}
        self.assertEqual(mainview.firmware_text(d), "8.7.25")
        self.assertEqual(mainview.firmware_text(device("c")), device("c").firmware)

    def test_the_list_and_the_exports_tell_a_newer_release_by_one_rule(self):
        from opendisco import health
        d = device("a", newer=True, firmware="XC.v8.7.11.46972")
        d.health["firmware"]["current"] = "8.7.11"
        self.assertEqual(health.newer_firmware(d), ("8.7.11", "9.9.9"))
        self.assertEqual(health.firmware_cell(d, english=True), "8.7.11 (latest: 9.9.9)")
        self.assertEqual(mainview.firmware_text(d), "8.7.11 ↑ 9.9.9")
        for same in (device("b", firmware="8.7.25"), device("c")):
            self.assertIsNone(health.newer_firmware(same))
            self.assertEqual(health.firmware_cell(same, english=True), same.firmware)
            self.assertEqual(mainview.firmware_text(same), same.firmware)
        d.health["firmware"] = {"newer": True}  # (left half filled, by other code or a test: no latest known)
        self.assertIsNone(health.newer_firmware(d))
        self.assertEqual(mainview.firmware_text(d), d.firmware)

    def test_status_without_the_exclamation_mark(self):
        d = device("a", issues=[("warn", "CVE", "CVE-2020-0000")], cves=[CVE])
        text = core.status_cell(d)[0]
        self.assertTrue(text.startswith(core.ALERT))
        self.assertEqual(mainview.status_text(text), core.status_label("CVE"))
        plain = core.status_cell(device("b"))[0]
        self.assertEqual(mainview.status_text(plain), plain)


class NarrowList(unittest.TestCase):
    NEED, LEAST = [200, 100, 120, 170, 60], [60, 40, 60, 80, 70]  # Name, IP, Model, Firmware, Latency

    def floors(self, width, need=None):
        return mainview.list_floors(need or self.NEED, self.LEAST, width, name=0, name_least=150, whole=[1],
                                    other_least=90)

    def test_readable_floors(self):
        floors, scrolls = self.floors(600)
        self.assertEqual(floors, [150, 100, 90, 90, 70])  # the name's letters, the address whole, a few letters
        self.assertFalse(scrolls)

    def test_none_keeps_more_than_it_needs_or_less_than_its_heading(self):
        floors, _scrolls = self.floors(600, need=[90, 100, 65, 170, 60])
        self.assertEqual(floors, [90, 100, 65, 90, 70])

    def test_scrolls_rather_than_cut_further(self):
        floors, scrolls = self.floors(480)
        self.assertTrue(scrolls)
        self.assertEqual(floors, [150, 100, 90, 90, 70])

    def test_without_a_name_column(self):
        floors, scrolls = mainview.list_floors(self.NEED, self.LEAST, 600)
        self.assertEqual(floors, self.LEAST)
        self.assertFalse(scrolls)


class Dots(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(mainview.dot_level(device("a")), "ok")
        self.assertEqual(mainview.dot_level(device("a", issues=[("note", "OFF-SUBNET", "")])), "note")
        self.assertEqual(mainview.dot_level(device("a", issues=[("note", "OFF-SUBNET", ""),
                                                                ("warn", "LOSS", "")])), "warn")
        self.assertEqual(mainview.dot_level(device("a", issues=[("warn", "LOSS", ""),
                                                                ("error", "IP-CONFLICT", "")])), "error")

    def test_a_cve_is_red(self):
        self.assertEqual(mainview.dot_level(device("a", issues=[("warn", "CVE", "")], cves=[CVE])), "error")
        self.assertEqual(mainview.dot_level(device("a", cves=[])), "ok")  # checked, none known

    def test_an_unknown_level_counts_as_a_warning(self):
        self.assertEqual(mainview.dot_level(device("a", issues=[("odd", "X", "")])), "warn")

    def test_every_level_has_a_dot_image(self):
        resources = Path(mainview.__file__).parent / "resources"
        for level in mainview.DOT_LEVELS:
            self.assertTrue((resources / f"dot-{level}.png").is_file(), level)


class Filters(unittest.TestCase):
    def devices(self):
        return [device("ok", "192.0.2.1"),
                device("warn", "192.0.2.2", issues=[("warn", "LOSS", "missed replies")]),
                device("note", "192.0.2.3", issues=[("note", "OFF-SUBNET", "elsewhere")]),
                device("cve", "192.0.2.4", issues=[("warn", "CVE", "CVE-2020-0000")], cves=[CVE]),
                device("fw", "192.0.2.5", newer=True),
                device("factory", "192.0.2.6", issues=[("error", "FACTORY-LOGIN", "ubnt / ubnt")])]

    def test_counts(self):
        self.assertEqual(mainview.filter_counts(self.devices()),
                         {"all": 6, "attention": 3, "cve": 1, "firmware": 1, "factory": 1})
        self.assertEqual(mainview.filter_counts([]), {"all": 0, "attention": 0, "cve": 0, "firmware": 0, "factory": 0})

    def test_each_filter(self):
        devs = self.devices()
        self.assertEqual(keys(mainview.filter_tree(devs, "", "all")), keys(records.filter_tree(devs, "")))
        self.assertEqual({k for k, _ in keys(mainview.filter_tree(devs, "", "attention"))}, {"warn", "cve", "factory"})
        self.assertEqual(keys(mainview.filter_tree(devs, "", "cve")), [("cve", 0)])
        self.assertEqual(keys(mainview.filter_tree(devs, "", "firmware")), [("fw", 0)])
        self.assertEqual(keys(mainview.filter_tree(devs, "", "factory")), [("factory", 0)])

    def test_attention_matches_the_site_report(self):
        devs = self.devices()
        self.assertEqual({k for k, _ in keys(mainview.filter_tree(devs, "", "attention"))},
                         {d.key for d in records.needs_attention(devs)})

    def test_combines_with_the_search(self):
        devs = self.devices()
        self.assertEqual(keys(mainview.filter_tree(devs, "192.0.2.4", "attention")), [("cve", 0)])
        self.assertEqual(mainview.filter_tree(devs, "192.0.2.1", "attention"), [])  # found, but nothing to attend to
        self.assertEqual(keys(mainview.filter_tree(devs, "192.0.2.5", "all")), [("fw", 0)])

    def test_a_child_keeps_its_parents(self):
        devs = [device("top", "192.0.2.1"), device("mid", "198.51.100.2", parent="top"),
                device("leaf", "198.51.100.3", parent="mid", issues=[("error", "IP-CONFLICT", "")]),
                device("other", "192.0.2.9")]
        self.assertEqual(keys(mainview.filter_tree(devs, "", "attention")), [("top", 0), ("mid", 1), ("leaf", 2)])
        self.assertEqual(mainview.filter_counts(devs)["attention"], 1)  # the parents are only kept in view

    def test_counts_are_within_the_search(self):
        devs = self.devices()
        self.assertEqual(mainview.filter_counts(devs, "192.0.2.4"),
                         {"all": 1, "attention": 1, "cve": 1, "firmware": 0, "factory": 0})
        self.assertEqual(mainview.filter_counts(devs, "no such device"),
                         {"all": 0, "attention": 0, "cve": 0, "firmware": 0, "factory": 0})

    def test_a_count_is_the_rows_that_match_not_the_parents_kept_for_them(self):
        devs = [device("top", "192.0.2.1", name="tower"), device("mid", "198.51.100.2", parent="top"),
                device("leaf", "198.51.100.3", name="leaf", parent="mid", issues=[("error", "IP-CONFLICT", "")]),
                device("other", "192.0.2.9", name="tower-two", issues=[("warn", "LOSS", "")])]
        for query in ("", "leaf", "tower", "198.51"):
            for name, _title in mainview.FILTERS:
                rows = mainview.filter_tree(devs, query, name)
                wanted = mainview._wanted(devs, name)
                matching = [d.key for d, _depth in rows if d.key in wanted and records.matches(d, query)]
                self.assertEqual(mainview.filter_counts(devs, query)[name], len(matching), (query, name))
                # and every other row is a device one of them was found through
                parents = {d.found_by.get("key") for d, _depth in rows}
                self.assertTrue(all(d.key in matching or d.key in parents for d, _depth in rows), (query, name))
        self.assertEqual(mainview.filter_counts(devs, "leaf")["all"], 1)  # three rows show: leaf under mid under top
        self.assertEqual(len(mainview.filter_tree(devs, "leaf", "all")), 3)

    def test_the_search_s_own_tree_takes_one_more_test(self):
        """records.filter_tree's keep: the filter buttons' rule, the parents kept as for the search;
        called without it, it's the search alone, as every other caller has it."""
        devs = [device("top", "192.0.2.1", name="tower"), device("mid", "198.51.100.2", parent="top"),
                device("leaf", "198.51.100.3", name="leaf", parent="mid", issues=[("error", "IP-CONFLICT", "")]),
                device("other", "192.0.2.9", name="tower-two", issues=[("warn", "LOSS", "")])]
        self.assertEqual(keys(records.filter_tree(devs, "", keep=lambda d: d.key == "leaf")),
                         [("top", 0), ("mid", 1), ("leaf", 2)])
        self.assertEqual(keys(records.filter_tree(devs, "tower", keep=lambda d: d.key == "leaf")), [])
        self.assertEqual(keys(records.filter_tree(devs, "", keep=lambda d: False)), [])
        self.assertEqual(keys(records.filter_tree(devs, "", keep=lambda d: True)), keys(records.filter_tree(devs, "")))
        self.assertEqual(len(records.filter_tree(devs, "")), 4)
        self.assertEqual(keys(records.filter_tree(devs, "tower")), [("top", 0), ("other", 0)])
        for query in ("", "leaf", "tower", "198.51", "nothing has this"):
            for name, _title in mainview.FILTERS:
                wanted = mainview._wanted(devs, name)
                by_key = {d.key: d for d in devs}
                kept = set()  # (the rule written out: a wanted device that matches, and what it was found through)
                for d in devs:
                    if d.key in wanted and records.matches(d, query):
                        while d is not None and d.key not in kept:
                            kept.add(d.key)
                            d = by_key.get(d.found_by.get("key"))
                self.assertEqual({d.key for d, _depth in mainview.filter_tree(devs, query, name)}, kept, (query, name))

    def test_an_unknown_filter_is_all(self):
        devs = self.devices()
        self.assertEqual(keys(mainview.filter_tree(devs, "", "nonsense")), keys(records.filter_tree(devs, "")))

    def test_titles_are_cores_words(self):
        self.assertEqual(mainview.filter_title("cve"), core.STATUS_LABELS["CVE"])
        self.assertEqual(mainview.filter_title("factory"), core.STATUS_LABELS["FACTORY-LOGIN"])
        self.assertEqual(mainview.filter_title("all"), "All")

    def test_sorting_still_applies(self):
        devs = [device("b", "192.0.2.2", name="beta", issues=[("warn", "LOSS", "")]),
                device("a", "192.0.2.9", name="alpha", issues=[("warn", "LOSS", "")]), device("c", "192.0.2.1")]
        rows = records.sort_tree(mainview.filter_tree(devs, "", "attention"), "name")
        self.assertEqual(keys(rows), [("a", 0), ("b", 0)])


class Layout(unittest.TestCase):
    def test_first_layout(self):
        self.assertEqual(mainview.layout(None), mainview.LAYOUT)
        self.assertEqual(mainview.layout("nonsense"), mainview.LAYOUT)

    def test_saved_and_clamped(self):
        found = mainview.layout({"list": 0.5, "upper": 0.99, "pane": False, "drawer": "yes", "extra": 1})
        self.assertEqual(found, {"list": 0.5, "upper": 0.85, "pane": False, "drawer": True})
        self.assertEqual(mainview.layout({"list": 0.01})["list"], 0.15)
        self.assertEqual(mainview.layout({"list": True, "upper": -3})["list"], mainview.LAYOUT["list"])
        self.assertEqual(mainview.layout({"upper": 7})["upper"], mainview.LAYOUT["upper"])

    def test_flex(self):
        self.assertEqual(mainview.flex(0.62), (620, 380))
        for share in (0.0001, 0.15, 0.5, 0.85, 0.9999):
            first, second = mainview.flex(share)
            self.assertTrue(first > 0 and second > 0 and first + second == 1000, share)

    def test_appearance(self):
        self.assertEqual(mainview.appearance(None), "system")
        self.assertEqual(mainview.appearance("dark"), "dark")
        self.assertEqual(mainview.appearance("purple"), "system")



WRONG = ([], ["dark"], {}, {"dark": True}, 0, 1, 2.5, True, False, None, "", "nonsense", [[]], [{}], [None, None])


class DividerKept(unittest.TestCase):
    """A divider that wasn't dragged keeps its saved place to the digit."""

    def test_a_pixel_off_is_where_it_was_put(self):
        self.assertEqual(mainview.kept_share(0.5, 272 / 546, 546), 0.5)  # (GTK: asked for half of 546, got 272)
        self.assertEqual(mainview.kept_share(0.7, 937 / 1340, 1340), 0.7)
        self.assertEqual(mainview.kept_share(0.64, 0.6391941391941391, 546), 0.64)
        self.assertEqual(mainview.kept_share(0.5, 275 / 546, 546), 0.5)  # two pixels
        self.assertEqual(mainview.kept_share(0.5, 271 / 546, 546), 0.5)

    def test_dragged_further_it_is_where_it_is_now(self):
        self.assertEqual(mainview.kept_share(0.5, 276 / 546, 546), 276 / 546)  # three pixels
        self.assertEqual(mainview.kept_share(0.7, 0.45, 1340), 0.45)
        self.assertEqual(mainview.kept_share(0.5, 0.2, None), 0.2)

    def test_without_the_length_a_small_share_of_the_split(self):
        self.assertEqual(mainview.kept_share(0.5, 0.4965, None), 0.5)
        self.assertEqual(mainview.kept_share(0.5, 0.495, None), 0.495)

    def test_kept_it_is_saved_as_it_was(self):
        saved = {"list": 0.7, "upper": 0.5, "pane": True, "drawer": True}
        after = mainview.layout({**saved, "list": mainview.kept_share(0.7, 937 / 1340, 1340),
                                 "upper": mainview.kept_share(0.5, 272 / 546, 546)})
        self.assertEqual(after, saved)  # nothing to write


class HandEditedSettings(unittest.TestCase):
    """settings.json can be edited by hand: a value of the wrong kind (a list, a dict, a number,
    null, a word where a number belongs) falls back to how the app starts, and never stops it."""

    def test_appearance(self):
        for saved in WRONG:
            self.assertEqual(mainview.appearance(saved), "system", repr(saved))
            self.assertIs(mainview.wants_dark(saved, False), False, repr(saved))
            self.assertIs(mainview.wants_dark(saved, True), True, repr(saved))
        for saved in mainview.APPEARANCES:
            self.assertEqual(mainview.appearance(saved), saved)

    def test_hidden_columns(self):
        first = mainview.hidden_columns(None, COLUMNS)
        for saved in ({}, {"vlan": True}, 0, 1, 2.5, True, False, None, "", "vlan"):
            self.assertEqual(mainview.hidden_columns(saved, COLUMNS), first, repr(saved))
            self.assertEqual(mainview.shown_columns(saved, COLUMNS), mainview.shown_columns(None, COLUMNS), repr(saved))
        for saved in ([[]], [{}], [None, None], [1, 2.5, True], ["nonsense"], [["vlan"]], [{"vlan": 1}]):
            self.assertEqual(mainview.hidden_columns(saved, COLUMNS), set(), repr(saved))  # a list, naming no column
        self.assertEqual(mainview.hidden_columns(["vlan", 7, None, ["mac"], "name"], COLUMNS), {"vlan"})

    def test_layout(self):
        for saved in WRONG + ("list", 0.5, [0.5, 0.5]):
            self.assertEqual(mainview.layout(saved), mainview.LAYOUT, repr(saved))
        for value in WRONG + ("0.5", [0.5], {"share": 0.5}, -1, 0, 1, 7, float("nan"), float("inf")):
            found = mainview.layout({"list": value, "upper": value, "pane": value, "drawer": value})
            for key in ("list", "upper"):
                if isinstance(value, float) and 0 < value < 1:
                    self.assertTrue(mainview.SHARE_LIMITS[0] <= found[key] <= mainview.SHARE_LIMITS[1], repr(value))
                else:
                    self.assertEqual(found[key], mainview.LAYOUT[key], repr(value))
            for key in ("pane", "drawer"):
                self.assertIs(found[key], value if isinstance(value, bool) else mainview.LAYOUT[key], repr(value))
            for first, second in map(mainview.flex, (found["list"], found["upper"])):
                self.assertTrue(first >= 1 and second >= 1, repr(value))

    def test_sort(self):
        accessors = [c.lower() for c in COLUMNS]
        for saved in WRONG + ("name", ["name"], ["name", True, 1], [["name"], True], [{"name": 1}, True], [7, True],
                              [None, True], ["nonsense", False], {"column": "name"}):
            self.assertIsNone(mainview.saved_sort(saved, accessors), repr(saved))
        self.assertEqual(mainview.saved_sort(["name", True], accessors), ("name", True))
        self.assertEqual(mainview.saved_sort(["ip", 0], accessors), ("ip", False))
        self.assertEqual(mainview.saved_sort(["ip", "yes"], accessors), ("ip", True))  # (anything for the direction)
        self.assertEqual(mainview.saved_sort(["ip", None], accessors), ("ip", False))


class Appearance(unittest.TestCase):
    def test_dark_and_light_as_chosen(self):
        for system in (False, True):
            for follows in (False, True):
                self.assertTrue(mainview.wants_dark("dark", system, follows))
                self.assertFalse(mainview.wants_dark("light", system, follows))

    def test_system_follows_the_system(self):
        self.assertTrue(mainview.wants_dark("system", True))
        self.assertFalse(mainview.wants_dark("system", False))
        self.assertTrue(mainview.wants_dark(None, True))  # nothing saved: System
        self.assertTrue(mainview.wants_dark("purple", True))

    def test_a_theme_dark_by_its_name(self):
        for name in ("Adwaita:dark", "Adwaita-dark", "Yaru-dark", "Breeze-Dark", "Arc-Dark-solid", "dark", "Mint_Dark"):
            self.assertTrue(mainview.dark_by_name(name), name)
        for name in ("Adwaita", "Adwaita:light", "HighContrast", "Darkness", "Yaru-bark", "", None):
            self.assertFalse(mainview.dark_by_name(name), name)

    def test_system_is_light_where_the_app_does_not_follow_it(self):
        # Windows: the painted dark look shows only when Dark is picked
        self.assertFalse(mainview.wants_dark("system", True, follows_system=False))
        self.assertFalse(mainview.wants_dark(None, True, follows_system=False))


class ColumnWidths(unittest.TestCase):
    """The widths both the Windows and the Linux list are fitted with (each measures its own way)."""
    TITLES = ["Name", "IP", "Model", "Firmware", "Status"]

    @staticmethod
    def as_it_was(need, least, width, shares, titles, name_least, other_least):
        """The block the two platforms each had, written out, to compare with."""
        if sum(need) <= width and sum(shares):
            spare = width - sum(need)
            return [n + spare * share / sum(shares) for n, share in zip(need, shares)]
        whole = [i for i, title in enumerate(titles) if title in ("Name", "IP", "MAC")]
        floors, scrolls = mainview.list_floors(need, least, width, titles.index("Name") if "Name" in titles else None,
                                               name_least, [i for i in whole if titles[i] != "Name"], other_least)
        return floors if scrolls else mainview.fit_columns(need, floors, width, whole)

    def test_room_left_over_goes_to_the_columns_by_their_shares(self):
        widths = mainview.column_widths([100, 90, 80, 70, 60], [40] * 5, 600, [1.5, 0, 1.0, 0, 0], self.TITLES, 150, 80)
        self.assertEqual(widths, [100 + 200 * 0.6, 90, 80 + 200 * 0.4, 70, 60])
        self.assertAlmostEqual(sum(widths), 600)

    def test_too_narrow_the_address_stays_whole_and_the_widest_give_way(self):
        need, least = [300, 110, 200, 180, 400], [50, 30, 50, 70, 50]
        widths = mainview.column_widths(need, least, 700, [1, 0, 1, 0, 0], self.TITLES, 150, 80)
        self.assertEqual(widths[1], 110)  # the address
        self.assertLessEqual(sum(widths), 700 + 1e-6)
        self.assertTrue(all(w >= floor for w, floor in zip(widths, least)))

    def test_narrower_than_the_floors_they_are_used_as_they_are(self):
        need, least = [300, 110, 200, 180, 400], [50, 30, 50, 70, 50]
        widths = mainview.column_widths(need, least, 300, [1, 0, 1, 0, 0], self.TITLES, 150, 80)
        self.assertEqual(widths, mainview.list_floors(need, least, 300, 0, 150, [1], 80)[0])
        self.assertGreater(sum(widths), 300)  # the list scrolls sideways

    def test_no_column_with_a_share_is_fitted_not_shared(self):
        need = [100, 90, 80, 70, 60]
        self.assertEqual(mainview.column_widths(need, [40] * 5, 600, [0] * 5, self.TITLES, 150, 80),
                         mainview.fit_columns(need, mainview.list_floors(need, [40] * 5, 600, 0, 150, [1], 80)[0],
                                              600, [0, 1]))

    def test_it_is_the_block_both_platforms_had(self):
        import random
        rng = random.Random(20261126)
        titles = ["Name", "IP", "VLAN", "Vendor", "MAC", "Model", "Firmware", "Uptime", "Via", "Status"]
        for _n in range(400):
            shown = [t for t in titles if t == "Name" or rng.random() < 0.6]
            least = [rng.randint(20, 90) for _t in shown]
            need = [head + rng.randint(0, 260) for head in least]
            shares = [rng.choice((0, 0, 0.6, 1.0, 1.4)) for _t in shown]
            width = rng.randint(200, 1800)
            name_least, other_least = rng.randint(100, 200), rng.randint(50, 100)
            self.assertEqual(mainview.column_widths(need, least, width, shares, shown, name_least, other_least),
                             self.as_it_was(need, least, width, shares, shown, name_least, other_least))

    def test_fit_columns_gives_way_from_the_widest_down(self):
        widths = mainview.fit_columns([300, 100, 200], [50, 50, 50], 450)
        self.assertEqual(widths[1], 100)
        self.assertAlmostEqual(widths[0], widths[2], places=3)
        self.assertAlmostEqual(sum(widths), 450, places=3)
        self.assertEqual(mainview.fit_columns([300, 100], [200, 100], 150), [100, 50])  # even the headings don't fit


class Widgets(unittest.TestCase):
    """The one walk of a window's widgets (the dark painter and the scroll bars' theme use it)."""

    @staticmethod
    def _widget(kind, name, children, content):
        widget = type(kind, (), {})()
        widget.name, widget.children, widget.content = name, list(children), content
        return widget

    def test_each_widget_before_what_it_holds_in_order(self):
        w = self._widget
        tabs = w("OptionContainer", "tabs", (), [SimpleNamespace(content=w("Label", "tab one", (), None)),
                                                 SimpleNamespace(content=None),
                                                 SimpleNamespace(content=w("Table", "tab three", (), None))])
        split = w("SplitContainer", "split", (), [w("Box", "left", [w("Button", "in left", (), None)], None), None])
        scroll = w("ScrollContainer", "scroll", (), w("Box", "scrolled", [w("Switch", "in scroll", (), None)], None))
        root = w("Box", "root", [w("Label", "first", (), None), tabs, split, scroll,
                                 w("ScrollContainer", "empty scroll", (), None)], None)
        self.assertEqual([widget.name for widget in mainview.widgets(root)],
                         ["root", "first", "tabs", "tab one", "tab three", "split", "left", "in left", "scroll",
                          "scrolled", "in scroll", "empty scroll"])

    def test_a_widget_alone(self):
        only = self._widget("Label", "only", (), None)
        self.assertEqual(list(mainview.widgets(only)), [only])


if __name__ == "__main__":
    unittest.main()


class SearchRoomTest(unittest.TestCase):
    """The desktop bar's search box takes the spare room up to its most width; the count gets the rest."""

    def test_takes_spare_room_without_count(self):
        self.assertEqual(mainview.search_room(300, 0), (300, 0))

    def test_stops_at_most_width(self):
        width, flex = mainview.search_room(1000, 0)
        self.assertEqual(width, mainview.SEARCH_WIDTHS[1])
        self.assertAlmostEqual(width * (1 + flex), 1000)  # the count takes the rest

    def test_leaves_the_count_its_words(self):
        width, flex = mainview.search_room(400, 60)
        self.assertEqual(width, 340)
        self.assertAlmostEqual(width * flex, 60)

    def test_never_below_least_width(self):
        width, flex = mainview.search_room(170, 60)
        self.assertEqual(width, mainview.SEARCH_WIDTHS[0])
        self.assertAlmostEqual(width * flex, 10)
        self.assertEqual(mainview.search_room(100, 0), (mainview.SEARCH_WIDTHS[0], 0))
