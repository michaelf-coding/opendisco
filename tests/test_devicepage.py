"""The desktops' device page (devicepage.py): the header's lines, the sentence that sums up a
device's issues, which cards the Overview shows and what they hold (nothing of Details left out),
the Tools tab's groups, and how it all reaches the page: as data that the page puts in as text,
whatever markup a device's name holds.

    python3 -m unittest discover -s tests -v
"""
import asyncio
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, demo, devicepage, vulns  # noqa: E402

CVE = ("warn", "CVE", "airOS 8.7.11 has 1 known vulnerability (1 high): CVE-2026-21639. Upgrade to 8.7.21 or later.")
WARN = ("warn", "LOW-SNR", "Low SNR on its station.")
NOTE = ("note", "WEAK-SIGNAL", "Weak signal on its station.")
ERROR = ("error", "IP-CONFLICT", "Two devices answer on this address.")


def device(mac="aa:bb:cc:00:00:01", ip="192.0.2.10", issues=(), cves=None, **info):
    d = core.Device(key=mac or f"ip:{ip}", mac=mac, ips=[ip] if ip else [], info=dict(info))
    d.issues = list(issues)
    d.cves = cves
    return d


def kinds(d):
    return [card["kind"] for card in devicepage.cards(d)]


def state(d, enabled=True):
    """A menu state as app.py's _menu_state gives it: every action, named and on or off."""
    return {name: (f"{title}  ({d.ip})", enabled) for name, title in filter(None, devicepage.ACTIONS)}


class Demo(unittest.TestCase):
    """The demo network's devices: made up, with firmware, links, notes and issues to show."""

    @classmethod
    def setUpClass(cls):
        cls.folder = Path(tempfile.mkdtemp(prefix="opendisco-test-"))
        res = demo.scan(demo.network(cls.folder / "fw"))
        cls.devices = {d.name: d for d in res.devices}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder, ignore_errors=True)


class Header(Demo):
    def test_title_is_the_name_then_the_model_then_the_address(self):
        self.assertEqual(devicepage.title(device(hostname="Tower1")), "Tower1")
        self.assertEqual(devicepage.title(device(model="NanoBeam 5AC")), "NanoBeam 5AC")
        self.assertEqual(devicepage.title(device()), "192.0.2.10")
        self.assertEqual(devicepage.title(device(ip="")), "aa:bb:cc:00:00:01")

    def test_subtitle_is_model_role_vendor(self):
        self.assertEqual(devicepage.subtitle(self.devices["Tower1-Sector-South"]),
                         "Rocket Prism 5AC · airMAX AC access point · Ubiquiti")
        self.assertEqual(devicepage.subtitle(self.devices["CPE-Mill-Road"]),
                         "PowerBeam 5AC · airMAX AC station · Ubiquiti")
        self.assertEqual(devicepage.subtitle(self.devices["Tower1-Router"]), "EdgeRouter X · EdgeRouter · Ubiquiti")

    def test_subtitle_leaves_out_what_is_not_known(self):
        self.assertEqual(devicepage.subtitle(device(mac=None)), "")
        d = device(model="Thing 5")  # no name: the model is the title, so it isn't said twice
        self.assertEqual(devicepage.title(d), "Thing 5")
        self.assertNotIn("Thing 5", devicepage.subtitle(d))

    def test_role_without_a_family_is_the_wireless_mode(self):
        self.assertEqual(devicepage.role(device(wlan_mode="station")), "station")
        self.assertEqual(devicepage.role(device(wlan_mode="mode 7")), "")

    def test_header_has_the_dot_the_addresses_and_the_quick_buttons(self):
        d = self.devices["Tower1-Sector-South"]
        head = devicepage.head(d, state(d))
        self.assertEqual(head["dot"], "error")
        self.assertEqual(head["name"], "Tower1-Sector-South")
        self.assertEqual(head["addresses"], ["10.60.12.11", "f4:92:bf:3c:41:22"])
        self.assertEqual([b["act"] for b in head["quick"]], ["web", "ssh", "ping", "rescan", "note"])
        self.assertEqual([b["text"] for b in head["quick"]], ["Open Web UI", "SSH…", "Ping", "Rescan", "Note…"])
        self.assertEqual(head["quick"][0]["tip"], "Open Web UI  (10.60.12.11)")  # what the menu calls it now

    def test_quick_buttons_are_off_when_the_menu_has_them_off(self):
        d = self.devices["Tower1-Sector-South"]
        self.assertEqual([b["on"] for b in devicepage.head(d, state(d, enabled=False))["quick"]], [False] * 5)
        self.assertEqual([b["on"] for b in devicepage.head(d, state(d))["quick"]], [True] * 5)

    def test_a_device_with_no_address_or_mac_has_none_in_its_header(self):
        self.assertEqual(devicepage.head(device(mac=None, ip=""), {})["addresses"], [])
        self.assertEqual(devicepage.head(device(mac=None), {})["quick"], [])  # (no menu state: no buttons)


class Issues(unittest.TestCase):
    def test_summary_counts_each_kind(self):
        d = device(issues=[NOTE, NOTE, WARN, WARN, CVE], cves=[object()])
        self.assertEqual(devicepage.issue_summary(d), "5 issues: 1 CVE, 2 warnings, 2 notices.")

    def test_summary_singular_and_plural(self):
        self.assertEqual(devicepage.issue_summary(device(issues=[WARN])), "1 issue: 1 warning.")
        self.assertEqual(devicepage.issue_summary(device(issues=[NOTE])), "1 issue: 1 notice.")
        self.assertEqual(devicepage.issue_summary(device(issues=[ERROR])), "1 issue: 1 error.")
        self.assertEqual(devicepage.issue_summary(device(issues=[ERROR, ERROR, NOTE])),
                         "3 issues: 2 errors, 1 notice.")
        self.assertEqual(devicepage.issue_summary(device(issues=[CVE], cves=[object()])), "1 issue: 1 CVE.")

    def test_summary_counts_the_cves_the_finding_names(self):
        d = device(issues=[WARN, CVE], cves=[object(), object()])
        self.assertEqual(devicepage.issue_summary(d), "2 issues: 2 CVEs, 1 warning.")

    def test_no_summary_without_issues(self):
        self.assertEqual(devicepage.issue_summary(device()), "")

    def test_an_unknown_level_counts_as_a_warning(self):
        self.assertEqual(devicepage.issue_summary(device(issues=[("loud", "X", "x")])), "1 issue: 1 warning.")

    def test_a_findings_level_is_the_status_dots(self):
        from opendisco import mainview
        self.assertIs(devicepage.issue_level, mainview.issue_level)
        for issues, cves in (([NOTE], None), ([NOTE, WARN], None), ([ERROR, NOTE], None), ([CVE], [object()]),
                             ([("loud", "X", "x")], None), ([], None)):
            d = device(issues=issues, cves=cves)
            worst = max(("ok", *(devicepage.issue_level(issue) for issue in issues)), key=core.LEVEL_ORDER.index)
            self.assertEqual(mainview.dot_level(d), worst, issues)

    def test_most_serious_first_and_the_scanners_order_within_a_level(self):
        d = device(issues=[NOTE, WARN, ("warn", "ETH-CRC", "CRC errors."), CVE, ERROR])
        self.assertEqual([issue[1] for issue in devicepage.ordered_issues(d)],
                         ["CVE", "IP-CONFLICT", "LOW-SNR", "ETH-CRC", "WEAK-SIGNAL"])

    def test_tab_title_has_the_count_or_none(self):
        self.assertEqual(devicepage.issues_title(device(issues=[WARN, NOTE])), "Issues (2)")
        self.assertEqual(devicepage.issues_title(device()), "Issues")

    def test_issue_blocks_keep_the_scanners_tag_title_and_words(self):
        d = device(issues=[NOTE, CVE], cves=[object()])
        self.assertEqual(devicepage.issues(d), [  # the most serious first
            {"level": "error", "tag": "CVE", "title": "CVE risk", "text": CVE[2]},
            {"level": "note", "tag": "WEAK-SIGNAL", "title": "Weak signal", "text": NOTE[2]}])

    def test_a_cve_is_opened_by_its_id_alone(self):
        # the page makes each CVE's name a button and says its id; the app builds the address
        self.assertIn(r"CVE = /\bCVE-[0-9]{4}-[0-9]{4,10}\b/g", devicepage._SCRIPT)
        for cve in ("CVE-2026-21639", "CVE-1999-0001", "CVE-2026-1234567890"):
            self.assertTrue(devicepage.CVE_ID.fullmatch(cve), cve)
        for other in ("CVE-2026-21639/../x", "cve-2026-21639", "CVE-26-1", "https://example.invalid/",
                      "CVE-2026-21639\n", " CVE-2026-21639", "CVE-2026-21639?x=1", "javascript:alert(1)",
                      "CVE-2026-12345678901",  # longer than an id gets
                      "CVE-２０２６-21639", "CVE-2026-２１６３９", "CVE-٢٠٢٦-21639"):  # digits, but not plain ones
            self.assertIsNone(devicepage.CVE_ID.fullmatch(other), other)

    def test_no_issues_is_an_empty_list_and_the_page_says_so(self):
        self.assertEqual(devicepage.issues(device()), [])
        self.assertEqual(devicepage.texts()["none"], "No issues found")


class Cards(Demo):
    def test_a_sector_shows_every_card(self):
        self.assertEqual(kinds(self.devices["Tower1-Sector-North"]),  # (it has a note)
                         ["summary", "firmware", "network", "wireless", "link", "note", "more"])

    def test_cards_only_where_there_is_something_to_show(self):
        self.assertEqual(kinds(self.devices["Tower1-Router"]), ["summary", "firmware", "network", "more"])
        self.assertEqual(kinds(self.devices["Tower1-Sector-South"]),
                         ["summary", "firmware", "network", "wireless", "link", "more"])
        self.assertEqual(kinds(device(mac=None)), ["summary", "network"])  # (known by its address alone)

    def test_summary_names_the_most_serious_issue_and_offers_the_rest(self):
        card = devicepage.cards(self.devices["Tower1-Sector-South"])[0]
        self.assertEqual(card["text"], "5 issues: 1 CVE, 2 warnings, 2 notices.")
        self.assertEqual((card["top"]["tag"], card["top"]["level"], card["top"]["title"]), ("CVE", "error", "CVE risk"))
        self.assertIn("CVE-2026-21639", card["top"]["text"])
        self.assertTrue(card["more"])  # (the page offers Show all, which goes to the Issues tab)
        self.assertEqual(devicepage.texts()["all"], "Show all")

    def test_one_issue_has_nothing_more_to_show(self):
        card = devicepage.cards(device(issues=[WARN]))[0]
        self.assertFalse(card["more"])
        self.assertEqual(card["top"], {"level": "warn", "tag": "LOW-SNR", "title": "Low SNR", "text": WARN[2]})

    def test_no_issues_is_a_quiet_line(self):
        d = self.devices["BH-Tower1-to-Tower2"]
        self.assertEqual(devicepage.cards(d)[0], {"kind": "summary", "text": "", "top": None, "more": False})

    def test_firmware_card_has_the_version_the_newer_one_and_the_update_button(self):
        d = self.devices["Tower1-Sector-South"]
        card = next(card for card in devicepage.cards(d) if card["kind"] == "firmware")
        self.assertEqual((card["current"], card["latest"]), ("8.7.11", "8.7.25"))
        self.assertIn("released 2026-08-06", " ".join(line for _label, lines in card["rows"] for line in lines))
        self.assertIsNone(card["update"])  # (no menu state given: no button)
        card = next(card for card in devicepage.cards(d, state(d)) if card["kind"] == "firmware")
        self.assertEqual(card["update"], {"act": "fw_update", "text": "Update…", "tip": "Update firmware…  (10.60.12.11)",
                                          "on": True})
        card = next(card for card in devicepage.cards(d, state(d, enabled=False)) if card["kind"] == "firmware")
        self.assertFalse(card["update"]["on"])

    def test_no_newer_firmware_no_arrow(self):
        d = self.devices["BH-Tower1-to-Tower2"]
        card = next(card for card in devicepage.cards(d) if card["kind"] == "firmware")
        self.assertEqual((card["current"], card["latest"]), ("2.6.1", ""))

    def test_network_card_rows_in_order(self):
        card = next(card for card in devicepage.cards(self.devices["Tower1-Sector-South"]) if card["kind"] == "network")
        self.assertEqual([label for label, _lines in card["rows"]],
                         ["VLAN", "Seen via", "Ethernet", "Latency", "Uptime", "HTTPS port", "SSH port",
                          "Open TCP ports", "Web UI URL"])

    def test_wireless_card_has_the_mode_the_ssid_and_the_radios_own_reading(self):
        card = next(card for card in devicepage.cards(self.devices["Tower1-Sector-South"]) if card["kind"] == "wireless")
        rows = dict(card["rows"])
        self.assertEqual(rows["ESSID"], ["Tower1-S"])
        self.assertEqual(rows["Wireless mode"], ["access point"])
        self.assertIn("5220 MHz", rows["Link"][1])

    def test_link_card_has_each_station_with_its_capacity(self):
        card = next(card for card in devicepage.cards(self.devices["Tower1-Sector-South"]) if card["kind"] == "link")
        peer, = card["peers"]
        self.assertIn("CPE-Mill-Road", peer["who"])
        self.assertTrue(any("CINR 12 dB" in line for line in peer["lines"]))
        self.assertEqual([(label, text, round(share, 2), low) for label, text, share, low in peer["bars"]],
                         [("Down", "117 of 433 Mbps", 0.27, True), ("Up", "87 of 433 Mbps", 0.2, True)])
        north = next(card for card in devicepage.cards(self.devices["Tower1-Sector-North"]) if card["kind"] == "link")
        self.assertEqual(len(north["peers"]), 2)
        self.assertEqual([low for _label, _text, _share, low in north["peers"][0]["bars"]], [False, False])

    def test_capacity_bars_only_with_an_expected_capacity(self):
        self.assertEqual(devicepage._capacity({"dl_capacity_mbps": 100.0, "ul_capacity_mbps": 80.0}), [])
        self.assertEqual(devicepage._capacity({"dl_capacity_mbps": 900.0, "dl_expected_mbps": 433.0})[0][2], 1.0)

    def test_note_card_has_the_note(self):
        card = next(card for card in devicepage.cards(self.devices["Tower1-Sector-North"]) if card["kind"] == "note")
        self.assertEqual(card["lines"], self.devices["Tower1-Sector-North"].note.splitlines())

    def test_known_cves_are_listed_under_more_details(self):
        d = self.devices["CPE-Grain-Elevator"]
        card = devicepage.cards(d)[-1]
        self.assertEqual(card["kind"], "more")
        label, lines = card["rows"][-1]
        self.assertEqual(label, "Known CVEs")
        self.assertEqual(lines[1:], vulns.detail_lines(d.cves))

    def test_nothing_details_shows_is_left_out(self):
        """Every row of Details, its CVE lines and its Diagnostics are given to the page: in a card
        of the Overview, or for the Diagnostics on the Issues tab."""
        for d in self.devices.values():
            cards = devicepage.cards(d)
            rows = [(label, line) for card in cards for label, lines in card.get("rows", ()) for line in lines]
            for card in cards:
                rows += [(card["title"], line) for line in card.get("lines", ())]  # (the note, under its card's name)
                for peer in card.get("peers", ()):
                    rows += [(peer["label"], peer["who"])] + [("", line) for line in peer["lines"]]
            for _key, label, value in core.detail_fields(d):
                self.assertIn(value, [line for _label, line in rows], f"{d.name}: {label} {value}")
                if label:
                    self.assertIn(label, [label for label, _line in rows], f"{d.name}: {label}")
            for line in vulns.detail_lines(d.cves or ()):
                self.assertIn(("Known CVEs", line), rows, d.name)
            self.assertEqual(sorted((issue["tag"], issue["text"]) for issue in devicepage.issues(d)),
                             sorted((tag, message) for _level, tag, message in d.issues), d.name)

    def test_each_details_row_is_in_one_card_only(self):
        for d in self.devices.values():
            cards = devicepage.cards(d)
            shown = sum(len(lines) for card in cards for _label, lines in card.get("rows", ()))
            shown += sum(len(card.get("lines", ())) for card in cards)
            shown += sum(1 + len(peer["lines"]) for card in cards for peer in card.get("peers", ()))
            cves = 1 + len(d.cves) if d.cves else 0  # (the Known CVEs row: its count, then a line each)
            self.assertEqual(shown - cves, len(core.detail_fields(d)), d.name)


class Tools(Demo):
    def test_every_menu_action_is_in_one_group(self):
        groups = devicepage.action_groups()
        placed = [name for _heading, names in groups for name in names]
        self.assertEqual(sorted(placed), sorted(devicepage.action_names()))
        self.assertEqual(len(placed), len(set(placed)))
        self.assertEqual([heading for heading, _names in groups],
                         ["Connect", "Diagnose", "Firmware and config", "Record"])

    def test_groups_as_the_design_lists_them(self):
        groups = dict(devicepage.action_groups())
        self.assertEqual(groups["Connect"], ["web", "ssh", "ping", "latency"])
        self.assertEqual(groups["Diagnose"][:3], ["link", "rescan", "scan_from"])
        self.assertEqual(groups["Firmware and config"][:2], ["fw_check", "fw_update"])
        self.assertEqual(groups["Record"], ["note", "export_device", "copy_ip", "copy_mac", "forget", "forget_login",
                                            "hide"])

    def test_an_action_the_groups_do_not_know_still_shows(self):
        actions = [*devicepage.ACTIONS, None, ("later", "A later version's action")]
        groups = devicepage.action_groups(actions)
        self.assertEqual(groups[-1][1][-1], "later")
        self.assertEqual(sum(len(names) for _heading, names in groups), len(devicepage.action_names(actions)))

    def test_an_action_the_menu_lacks_is_left_out(self):
        groups = dict(devicepage.action_groups([("web", "Open Web UI"), None, ("hide", "Hide device")]))
        self.assertEqual(groups, {"Connect": ["web"], "Record": ["hide"]})

    def test_buttons_are_named_and_greyed_out_as_the_menu_has_them(self):
        d = self.devices["Tower1-Sector-South"]
        menu = state(d)
        menu["rescan"] = ("Rescan device  (discovery can't travel over SSH)", False)
        groups = devicepage.tools(menu)
        self.assertEqual([group["heading"] for group in groups], ["Connect", "Diagnose", "Firmware and config", "Record"])
        buttons = {b["act"]: b for group in groups for b in group["buttons"]}
        self.assertEqual(sorted(buttons), sorted(devicepage.action_names()))
        self.assertEqual(buttons["rescan"], {"act": "rescan", "text": "Rescan device  (discovery can't travel over SSH)",
                                             "tip": "Rescan device  (discovery can't travel over SSH)", "on": False})
        self.assertEqual([name for name, b in buttons.items() if not b["on"]], ["rescan"])
        self.assertEqual(buttons["web"]["text"], "Open Web UI  (10.60.12.11)")
        for name, (text, enabled) in menu.items():  # the menu's own words and state, every one
            self.assertEqual((buttons[name]["text"], buttons[name]["on"]), (text, enabled), name)

    def test_a_group_with_nothing_for_this_device_is_left_out(self):
        groups = devicepage.tools({"web": ("Open Web UI", True)})
        self.assertEqual([(group["heading"], [b["act"] for b in group["buttons"]]) for group in groups],
                         [("Connect", ["web"])])


HOSTILE = '<img src=x onerror="window.pwned=1"></script><script>window.pwned=1</script>\u2028"\'&'


class Page(Demo):
    def hostile(self):
        """A device every word of which is markup: an image with an error handler, a closing
        script tag and a script of its own."""
        d = device(hostname=HOSTILE, essid=HOSTILE, model=HOSTILE, firmware=HOSTILE, platform=HOSTILE,
                   issues=[("warn", HOSTILE, f"{HOSTILE} CVE-2026-21639")])
        d.note = HOSTILE
        menu = {name: (f"{title} {HOSTILE}", True) for name, title in filter(None, devicepage.ACTIONS)}
        return d, devicepage.model(d, menu, packets=HOSTILE)

    def test_markup_in_what_a_device_says_is_given_to_the_page_as_text(self):
        d, found = self.hostile()
        # it reaches the page as it is, a string among strings: never worked into markup on the way
        self.assertEqual(found["head"]["name"], HOSTILE)
        firmware = next(card for card in found["overview"] if card["kind"] == "firmware")
        self.assertEqual(firmware["current"], HOSTILE)
        wireless = next(card for card in found["overview"] if card["kind"] == "wireless")
        self.assertEqual(dict(wireless["rows"])["ESSID"], [HOSTILE])
        self.assertEqual(found["packets"], HOSTILE)
        self.assertEqual(found["issues"][0]["tag"], HOSTILE)
        self.assertEqual(found["issues"][0]["text"], f"{HOSTILE} CVE-2026-21639")
        note = next(card for card in found["overview"] if card["kind"] == "note")
        self.assertEqual(note["lines"], HOSTILE.splitlines())
        self.assertTrue(all(HOSTILE in b["text"] and HOSTILE in b["tip"] for group in found["tools"] for b in group["buttons"]))

        def strings(value):
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for key, inner in value.items():
                    yield from strings(key)
                    yield from strings(inner)
            elif isinstance(value, (list, tuple)):
                for inner in value:
                    yield from strings(inner)

        # and nowhere in what the page is given has any of it been turned into something else
        markup = HOSTILE.split("\u2028")[0]  # (the note is given line by line, and U+2028 ends a line)
        for text in strings(found):
            self.assertNotIn("&lt;", text)
            self.assertEqual(text.count("<img"), text.count(markup), text[:60])
        json.dumps(found)  # plain data: strings, lists, dicts, numbers

    def test_what_is_sent_to_the_page_cannot_end_its_script_or_open_a_tag(self):
        d, found = self.hostile()
        sent = devicepage.as_script("show", found)
        self.assertTrue(sent.startswith("show({") and sent.endswith("})"))
        self.assertNotIn("<", sent)  # every one written as \u003c inside its string
        self.assertTrue(sent.isascii())  # (U+2028, which ends a line of JavaScript, included)
        self.assertEqual(json.loads(sent[len("show("):-1]), json.loads(json.dumps(found)))  # and it reads back whole
        self.assertEqual(devicepage.as_script("pick", "issues"), 'pick("issues")')
        self.assertEqual(devicepage.as_script("theme", True), "theme(true)")

    def test_the_pages_script_only_ever_puts_text_in(self):
        script = devicepage._SCRIPT
        for parses in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser", "createContextualFragment",
                       "srcdoc", "setAttribute", "eval(", "Function(", "setTimeout", "setInterval", "import("):
            self.assertNotIn(parses, script, parses)
        for goes in ("location", "href", "window.open", "fetch(", "XMLHttpRequest", "WebSocket", "sendBeacon", "<a ", "<form",
                     "<iframe", "<img", "http:", "https:"):
            self.assertNotIn(goes, script, goes)
            self.assertNotIn(goes, devicepage.page_html(), goes)
        self.assertIn("textContent = text", script)

    def test_the_page_itself_has_no_text_and_nothing_of_a_device(self):
        d, found = self.hostile()  # (made, and still nothing of it is in the page)
        page = devicepage.page_html()
        body = page[page.index("<body>"):page.index("<script")]
        self.assertEqual(re.sub(r"<[^>]*>", "", body), "")  # tags only: the tabs' names and the hint arrive as data
        self.assertNotIn("pwned", page)
        self.assertEqual(re.sub(r"nonce-[\w-]+|nonce=\"[\w-]+\"", "", page),
                         re.sub(r"nonce-[\w-]+|nonce=\"[\w-]+\"", "", devicepage.page_html()))  # the same page every time

    def test_model_for_a_device(self):
        d = self.devices["Tower1-Sector-South"]
        found = devicepage.model(d, state(d), "the packets")
        self.assertEqual(found["key"], d.key)
        self.assertEqual(found["titles"], {"overview": "Overview", "issues": "Issues (5)", "tools": "Tools",
                                           "packets": "Packets"})
        self.assertEqual(found["packets"], "the packets")
        self.assertEqual(found["texts"], {"empty": "Select a device to see its details", "none": "No issues found",
                                          "all": "Show all"})
        self.assertEqual(sorted(found), ["head", "issues", "key", "overview", "packets", "texts", "titles", "tools"])
        json.dumps(found)  # (all of it can be sent)

    def test_model_with_no_device_is_the_hint(self):
        self.assertEqual(devicepage.model(None), {"key": "", "texts": devicepage.texts()})

    def test_the_page_runs_only_its_own_script_and_loads_nothing(self):
        page = devicepage.page_html()
        nonce = re.search(r"script-src 'nonce-([\w-]+)'", page).group(1)
        for rule in ("default-src 'none'", f"style-src 'nonce-{nonce}'", "base-uri 'none'", "form-action 'none'"):
            self.assertIn(rule, page)
        self.assertNotIn("unsafe", page)
        self.assertEqual(re.findall(r"<script[^>]*>", page), [f'<script nonce="{nonce}">'])
        self.assertEqual(re.findall(r"<style[^>]*>", page), [f'<style nonce="{nonce}">'])
        self.assertNotEqual(nonce, re.search(r"script-src 'nonce-([\w-]+)'", devicepage.page_html()).group(1))
        for loads in ("src=", "@import", "url("):
            self.assertNotIn(loads, page, loads)

    def test_the_page_opens_light_or_dark(self):
        self.assertIn("<html class=dark>", devicepage.page_html(dark=True))
        self.assertIn("<html>", devicepage.page_html(dark=False))


TAKE = "typeof take === 'function' ? take() : null"


class Pane(unittest.TestCase):
    """The web view's side of it, with a made-up web view: what's sent, what its clicks do, and
    what happens when the page goes away or never comes up."""

    class Answer:
        """What a web view gives back for some JavaScript: awaited for its value, or let go."""

        def __init__(self, value):
            self.value = value

        def __await__(self):
            return self.value
            yield

    class View:
        """A web view whose page is up (unless up is False), answering what the real page would."""

        def __init__(self, **kwargs):
            self.ran, self.outbox, self.loads, self.up, self.breaks = [], [], [], True, False

        def set_content(self, url, content):
            self.loads.append((url, content))

        def evaluate_javascript(self, code):
            self.ran.append(code)
            if self.breaks:
                raise RuntimeError("the web view is gone")
            if code == "typeof take":
                return Pane.Answer("function" if self.up else "undefined")
            if code == TAKE:
                if not self.up:
                    return Pane.Answer(None)
                said, self.outbox = json.dumps(self.outbox), []
                return Pane.Answer(said)
            return Pane.Answer(None)

    def setUp(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self.kept = devicepage.LOAD_WITHIN

    def tearDown(self):
        devicepage.LOAD_WITHIN = self.kept
        self.loop.close()
        asyncio.set_event_loop(None)

    def pane(self, **kwargs):
        self.said, self.logged, self.gave_up = [], [], []
        toga = SimpleNamespace(WebView=self.View)
        return devicepage.Pane(toga, lambda **style: style, lambda *said: self.said.append(said),
                               log=self.logged.append, failed=lambda: self.gave_up.append(True), **kwargs)

    def run_pump(self, pane, seconds=0.5):
        async def run():
            pane._start_pump()
            await asyncio.sleep(seconds)
            for task in asyncio.all_tasks() - {asyncio.current_task()}:
                task.cancel()
            await asyncio.sleep(0)

        self.loop.run_until_complete(run())

    def shows(self, pane):
        return [json.loads(code[5:-1]) for code in pane.view.ran if code.startswith("show(")]

    def test_the_page_is_loaded_once_at_its_own_address(self):
        pane = self.pane()
        self.assertEqual([url for url, _content in pane.view.loads], ["https://device.invalid/"])
        self.assertIn("<script nonce=", pane.view.loads[0][1])

    def test_only_what_changed_is_sent(self):
        pane = self.pane()
        pane.ready = True
        pane.wanted = {"key": "a", "head": "one", "tools": "two"}
        pane._send()
        pane.wanted = {"key": "a", "head": "one", "tools": "three"}
        pane._send()
        pane._send()
        self.assertEqual(self.shows(pane), [{"key": "a", "head": "one", "tools": "two"}, {"tools": "three"}])

    def test_nothing_is_sent_before_the_page_has_loaded(self):
        pane = self.pane()
        pane.wanted = {"key": "a", "head": "one"}
        pane._send()
        pane.front("issues")
        self.assertEqual(pane.view.ran, [])
        self.run_pump(pane, 0.3)
        self.assertEqual(self.shows(pane), [{"key": "a", "head": "one"}])
        self.assertIn('pick("issues")', pane.view.ran)

    def test_clicks_reach_the_app_with_the_device_they_were_for(self):
        pane = self.pane()
        pane.wanted = {"key": "a"}
        pane.view.outbox = [["act", "ping", "a"], ["cve", "CVE-2026-21639", "a"], ["act", "hide", "another device"]]
        self.run_pump(pane, 0.3)
        self.assertEqual(self.said, [("act", "ping", "a"), ("cve", "CVE-2026-21639", "a"),
                                     ("act", "hide", "another device")])  # (the app drops the last: not the one selected)

    def test_anything_else_the_page_says_is_dropped(self):
        pane = self.pane()
        pane.wanted = {"key": "a"}
        pane.view.outbox = ["act", ["act"], ["act", "ping"], ["act", 5, "a"], {"act": "ping"}, ["act", "ping", "a", "more"],
                            None, [["act", "ping", "a"]]]
        self.run_pump(pane, 0.3)
        self.assertEqual(self.said, [])

    def test_the_page_is_not_asked_for_clicks_while_no_device_shows(self):
        pane = self.pane()
        pane.wanted = {"key": "", "empty": "Select a device to see its details"}
        self.run_pump(pane, 0.5)
        self.assertNotIn(TAKE, pane.view.ran)
        self.assertFalse(pane.pumping)

    def test_the_page_is_not_asked_for_clicks_while_the_pane_is_hidden(self):
        pane = self.pane(showing=lambda: False)
        pane.wanted = {"key": "a", "head": "one"}
        self.run_pump(pane, 0.5)
        self.assertNotIn(TAKE, pane.view.ran)
        self.assertEqual(self.shows(pane), [{"key": "a", "head": "one"}])  # (it's still kept up to date)

    def test_the_tick_comes_about_once_a_second(self):
        ticks = []
        pane = self.pane(on_tick=lambda: ticks.append(1))
        pane.wanted = {"key": "a"}
        self.run_pump(pane, 2.6)
        self.assertIn(len(ticks), (1, 2))

    def test_theme_is_sent_once_it_changes(self):
        pane = self.pane(dark=False)
        pane.ready = True
        pane.set_theme(False)
        pane.set_theme(True)
        self.assertEqual(pane.view.ran, ["theme(true)"])

    def test_a_page_that_goes_away_is_loaded_again_and_sent_everything_again(self):
        pane = self.pane()
        pane.wanted = {"key": "a", "head": "one", "tools": "two"}
        self.run_pump(pane, 0.3)
        self.assertEqual(len(pane.view.loads), 1)
        pane.view.up = False  # the view started over: an empty page, which answers null
        self.run_pump(pane, 0.3)
        self.assertEqual(len(pane.view.loads), 2)
        self.assertFalse(pane.ready)
        self.assertEqual(len(self.logged), 1)
        self.assertIn("loading it again", self.logged[0])
        pane.view.up = True  # the page loaded again comes up
        self.run_pump(pane, 0.3)
        self.assertTrue(pane.ready)
        self.assertEqual(self.shows(pane)[-1], {"key": "a", "head": "one", "tools": "two"})  # all of it, again
        self.assertEqual(self.gave_up, [])
        self.assertEqual(pane.failures, 0)

    def test_an_error_from_the_web_view_does_not_end_the_asking(self):
        pane = self.pane()
        pane.wanted = {"key": "a", "head": "one"}
        self.run_pump(pane, 0.3)
        pane.view.breaks = True
        self.run_pump(pane, 0.3)
        self.assertEqual(len(pane.view.loads), 2)  # taken as gone: loaded again
        pane.view.breaks = False
        self.run_pump(pane, 1.3)
        self.assertTrue(pane.ready)
        pane.view.outbox = [["act", "ping", "a"]]
        self.run_pump(pane, 0.3)
        self.assertEqual(self.said, [("act", "ping", "a")])

    def test_a_page_that_never_comes_up_is_given_up_on_once(self):
        devicepage.LOAD_WITHIN = 0.05
        pane = self.pane()
        pane.view.up = False
        pane.wanted = {"key": "a", "head": "one"}
        self.run_pump(pane, 1.2)
        self.assertEqual(self.gave_up, [True])
        self.assertTrue(pane.dead)
        self.assertEqual(len(pane.view.loads), 1 + devicepage.RELOADS)
        self.assertIn("as text", self.logged[-1])
        asked = len(pane.view.ran)
        pane.show({"key": "b", "head": "two"})  # nothing more is asked of it
        self.run_pump(pane, 0.3)
        self.assertEqual(len(pane.view.ran), asked)
        self.assertEqual(self.gave_up, [True])

    def test_navigation_is_refused_where_the_web_view_asks(self):
        class Asking(self.View):
            def __init__(self, **kwargs):
                super().__init__(**kwargs)
                self._impl = SimpleNamespace(_allowed_url=None)
                self.on_navigation_starting = None

            def set_content(self, url, content):
                super().set_content(url, content)
                self._impl._allowed_url = "about:blank"  # (as Toga's Windows web view leaves it)

        self.said, self.logged, self.gave_up = [], [], []
        pane = devicepage.Pane(SimpleNamespace(WebView=Asking), lambda **style: style, lambda *said: None)
        for url in ("https://example.invalid/", "https://device.invalid/", "about:blank", "file:///etc/passwd", None):
            self.assertIs(pane.view.on_navigation_starting(pane.view, url=url), False, url)
        pane.wanted = {"key": "a"}
        self.run_pump(pane, 0.3)
        self.assertIsNone(pane.view._impl._allowed_url)  # once it's up, the leave its loading had is gone

    def test_navigation_is_left_alone_where_the_web_view_cannot_ask(self):
        class Linux(self.View):
            def __init__(self, **kwargs):
                super().__init__(**kwargs)
                self._impl = SimpleNamespace(SUPPORTS_ON_NAVIGATION_STARTING=False)

        pane = devicepage.Pane(SimpleNamespace(WebView=Linux), lambda **style: style, lambda *said: None)
        self.assertFalse(hasattr(pane.view, "on_navigation_starting"))  # (setting it there only prints a notice)

    # -- Linux: WebKitGTK is asked itself (Toga's GTK web view doesn't ask) ---------------------
    class Decision:
        """What WebKitGTK hands its decide-policy signal: where the view wants to go, and a way to say no."""

        def __init__(self, uri):
            self.uri, self.ignored = uri, False

        def get_navigation_action(self):
            return SimpleNamespace(get_request=lambda: SimpleNamespace(get_uri=lambda: self.uri))

        def ignore(self):
            self.ignored = True

    def decide(self, pane, uri, kind="navigation-action"):
        decision = self.Decision(uri)
        return pane._decide(None, decision, SimpleNamespace(value_nick=kind)), decision.ignored

    def gtk_pane(self, linux=True, connect=None):
        connected = []

        class Gtk(self.View):
            def __init__(view, **kwargs):
                super().__init__(**kwargs)
                view._impl = SimpleNamespace(
                    SUPPORTS_ON_NAVIGATION_STARTING=False,
                    native=SimpleNamespace(connect=connect or (lambda signal, handler: connected.append((signal, handler)))))

        kept, devicepage.LINUX = devicepage.LINUX, linux
        self.addCleanup(setattr, devicepage, "LINUX", kept)
        self.said, self.logged, self.gave_up = [], [], []
        pane = devicepage.Pane(SimpleNamespace(WebView=Gtk), lambda **style: style, lambda *said: None,
                               log=self.logged.append)
        return pane, connected

    def test_on_linux_webkit_is_asked_and_only_the_page_s_own_loading_is_let_through(self):
        pane, connected = self.gtk_pane()
        self.assertEqual([signal for signal, _handler in connected], ["decide-policy"])
        self.assertEqual(connected[0][1], pane._decide)
        self.assertEqual(self.decide(pane, devicepage.ROOT), (False, False))  # its loading: WebKit goes on
        for uri in (devicepage.ROOT, "https://example.invalid/", "file:///etc/passwd", "about:blank", None):
            self.assertEqual(self.decide(pane, uri), (True, True), uri)  # refused, and decided here
        self.assertEqual(self.decide(pane, "https://example.invalid/", "new-window-action"), (True, True))
        self.assertEqual(self.decide(pane, devicepage.ROOT, "new-window-action"), (True, True))

    def test_the_leave_is_for_the_page_s_own_address_and_each_loading_has_one(self):
        pane, _connected = self.gtk_pane()
        self.assertEqual(self.decide(pane, "https://example.invalid/"), (True, True))  # not what was loaded
        self.assertEqual(self.decide(pane, devicepage.ROOT), (False, False))
        self.assertEqual(self.decide(pane, devicepage.ROOT), (True, True))
        pane._load()  # loaded again (the page went away): one more
        self.assertEqual(self.decide(pane, devicepage.ROOT), (False, False))
        self.assertEqual(self.decide(pane, devicepage.ROOT), (True, True))

    def test_a_leave_webkit_never_asked_about_is_gone_once_the_page_is_up(self):
        pane, _connected = self.gtk_pane()
        pane.wanted = {"key": "a"}
        self.run_pump(pane, 0.3)
        self.assertTrue(pane.ready)
        self.assertEqual(self.decide(pane, devicepage.ROOT), (True, True))

    def test_what_webkit_does_with_a_response_is_its_own_business(self):
        pane, _connected = self.gtk_pane()
        self.assertEqual(self.decide(pane, "https://example.invalid/", "response"), (False, False))

    def test_a_decision_that_cannot_be_read_is_left_to_webkit(self):
        pane, _connected = self.gtk_pane()
        self.assertIs(pane._decide(None, object(), SimpleNamespace(value_nick="navigation-action")), False)
        self.assertIs(pane._decide(None, None, None), False)

    def test_webkit_is_not_asked_off_linux_and_a_view_that_cannot_be_asked_changes_nothing(self):
        _pane, connected = self.gtk_pane(linux=False)
        self.assertEqual(connected, [])

        def refuses(signal, handler):
            raise TypeError("no such signal")

        pane, _connected = self.gtk_pane(connect=refuses)
        pane.wanted = {"key": "a", "head": "one"}
        self.run_pump(pane, 0.3)
        self.assertTrue(pane.ready)  # the page comes up as before

    # -- Windows: Toga's leave to navigate, when it can't be found -------------------------------
    def windows_pane(self, impl, windows=True):
        class Windows(self.View):
            def __init__(view, **kwargs):
                super().__init__(**kwargs)
                view._impl = impl
                view.on_navigation_starting = None

        kept, devicepage.WINDOWS = devicepage.WINDOWS, windows
        self.addCleanup(setattr, devicepage, "WINDOWS", kept)
        self.said, self.logged, self.gave_up = [], [], []
        return devicepage.Pane(SimpleNamespace(WebView=Windows), lambda **style: style, lambda *said: None,
                               log=self.logged.append)

    def test_on_windows_a_toga_without_the_leave_to_take_back_is_logged_once(self):
        pane = self.windows_pane(SimpleNamespace())
        pane.wanted = {"key": "a"}
        self.run_pump(pane, 0.3)
        self.assertEqual(len(self.logged), 1)
        self.assertIn("_allowed_url", self.logged[0])
        self.assertEqual(pane.lasting, self.logged)  # kept, for the app to write again after the Log is emptied
        pane._load()  # loaded again: not said twice
        self.run_pump(pane, 0.3)
        self.assertEqual(len(self.logged), 1)
        self.assertEqual(len(pane.lasting), 1)

    def test_on_windows_both_lines_last_when_the_pane_later_gives_up(self):
        pane = self.windows_pane(SimpleNamespace())
        pane.wanted = {"key": "a"}
        self.run_pump(pane, 0.3)
        for _n in range(devicepage.RELOADS + 1):
            pane._lost("its page is gone")
        self.assertTrue(pane.dead)
        self.assertEqual(len(pane.lasting), 2)
        self.assertIn("_allowed_url", pane.lasting[0])
        self.assertEqual(pane.lasting[1], pane.gave_up)
        self.assertEqual(len(self.logged), 3)  # with "loading it again", which isn't kept

    def test_nothing_is_logged_where_the_leave_is_there_or_off_windows(self):
        for impl, windows in ((SimpleNamespace(_allowed_url="about:blank"), True),
                              (SimpleNamespace(_allowed_url=None), True), (SimpleNamespace(), False)):
            pane = self.windows_pane(impl, windows)
            pane.wanted = {"key": "a"}
            self.run_pump(pane, 0.3)
            self.assertTrue(pane.ready)
            self.assertEqual(self.logged, [])
            self.assertEqual(pane.lasting, [])
            self.assertIsNone(getattr(impl, "_allowed_url", None))

    # -- why the pane gave way to text stays known ------------------------------------------------
    def test_the_pane_keeps_the_line_that_says_why_it_gave_up(self):
        devicepage.LOAD_WITHIN = 0.2
        pane = self.pane()
        self.assertEqual(pane.gave_up, "")
        pane.view.up = False
        pane.show({"key": "a", "head": "one"})
        self.run_pump(pane, 1.5)
        self.assertTrue(pane.dead)
        self.assertEqual(pane.gave_up, self.logged[-1])
        self.assertIn("as text", pane.gave_up)
        self.assertEqual(pane.lasting, [pane.gave_up])  # (not the "loading it again" lines: those pass)

    def test_the_app_writes_that_line_again_whenever_it_empties_the_log(self):
        """app.py can't be loaded without Toga, so it's read as text: the Log is emptied in one
        place, which writes the line again, and _page_failed keeps the line for it."""
        import ast
        app = Path(__file__).resolve().parents[1] / "src" / "opendisco" / "app.py"
        tree = ast.parse(app.read_text(encoding="utf-8"))
        functions = {node.name: node for node in ast.walk(tree)
                     if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        emptied = [name for name, node in functions.items() for inner in ast.walk(node)
                   if isinstance(inner, ast.Assign) and ast.unparse(inner.targets[0]) == "self.log.value"]
        self.assertEqual(emptied, ["_start_log"])
        again = ast.unparse(functions["_start_log"])  # the pane's lines while there is one, else the ones kept
        self.assertIn("self.device_page.lasting if self.device_page is not None else self.page_lasting", again)
        self.assertIn("self.page_lasting = list(self.device_page.lasting)", ast.unparse(functions["_page_failed"]))
        callers = [name for name, node in functions.items() if "self._start_log(" in ast.unparse(node)]
        self.assertEqual(sorted(callers), ["_show_demo", "on_start"])


class Terminal(unittest.TestCase):
    """The Terminal's part in a device being selected again: it leaves what shows alone."""

    def test_shown_again_for_the_same_device_it_stays_as_it_is(self):
        from opendisco import terminal

        asked = []
        pane = object.__new__(terminal.TerminalPane)  # (its own making needs Toga: only what show_device uses)
        pane.sessions, pane.order, pane.ready, pane.pending, pane.device = {}, [], True, [], None
        pane.view = SimpleNamespace(evaluate_javascript=asked.append)
        pane.show_device("a", "10.60.12.11")
        self.assertEqual(len(asked), 1)
        self.assertIn("10.60.12.11", asked[0])
        pane.show_device("a", "10.60.12.11")  # its row was replaced under the selection
        pane.show_device("a", "10.60.12.11")
        self.assertEqual(len(asked), 1)
        pane.show_device("b", "10.60.12.12")
        self.assertEqual(len(asked), 2)
        pane.show_device("a", "10.60.12.11")  # another device and back: shown for it again
        self.assertEqual(len(asked), 3)


if __name__ == "__main__":
    unittest.main()
