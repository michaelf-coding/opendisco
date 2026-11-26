"""The desktops' device page (devicepage.py): the header's lines, the sentence that sums up a
device's issues, which cards the Overview shows and what they hold, the Tools tab's groups, and
the page's HTML (escaped, with nothing of Details left out).

    python3 -m unittest discover -s tests -v
"""
import asyncio
import html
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
        head = devicepage.head_html(d, state(d))
        self.assertIn('class="dot error"', head)
        self.assertIn("<span>10.60.12.11</span><span>f4:92:bf:3c:41:22</span>", head)
        self.assertEqual(re.findall(r'data-act="(\w+)"', head), ["web", "ssh", "ping", "rescan", "note"])

    def test_quick_buttons_are_off_when_the_menu_has_them_off(self):
        d = self.devices["Tower1-Sector-South"]
        head = devicepage.head_html(d, state(d, enabled=False))
        self.assertEqual(head.count(" disabled>"), 5)
        self.assertNotIn(" disabled>", devicepage.head_html(d, state(d)))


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

    def test_most_serious_first_and_the_scanners_order_within_a_level(self):
        d = device(issues=[NOTE, WARN, ("warn", "ETH-CRC", "CRC errors."), CVE, ERROR])
        self.assertEqual([issue[1] for issue in devicepage.ordered_issues(d)],
                         ["CVE", "IP-CONFLICT", "LOW-SNR", "ETH-CRC", "WEAK-SIGNAL"])

    def test_tab_title_has_the_count_or_none(self):
        self.assertEqual(devicepage.issues_title(device(issues=[WARN, NOTE])), "Issues (2)")
        self.assertEqual(devicepage.issues_title(device()), "Issues")

    def test_issue_blocks_keep_the_scanners_tag_title_and_words(self):
        d = device(issues=[NOTE, CVE], cves=[object()])
        page = devicepage.issues_html(d)
        self.assertLess(page.index(">CVE<"), page.index(">WEAK-SIGNAL<"))  # the most serious first
        self.assertIn('<span class="tag error">CVE</span> CVE risk</h3>', page)
        self.assertIn('<span class="tag note">WEAK-SIGNAL</span> Weak signal</h3>', page)
        self.assertIn("Weak signal on its station.", page)
        self.assertIn("Upgrade to 8.7.21 or later.", page)

    def test_cve_names_are_buttons_to_their_nvd_pages(self):
        page = devicepage.issues_html(device(issues=[CVE], cves=[object()]))
        self.assertIn(f'<button class="link" data-cve="CVE-2026-21639" title="{vulns.nvd_url("CVE-2026-21639")}">'
                      "CVE-2026-21639</button>", page)
        self.assertNotIn("href", page)  # nothing on the page is a link to follow
        self.assertTrue(devicepage.CVE_ID.fullmatch("CVE-2026-21639"))
        for other in ("CVE-2026-21639/../x", "cve-2026-21639", "CVE-26-1", "https://example.invalid/"):
            self.assertIsNone(devicepage.CVE_ID.fullmatch(other), other)

    def test_no_issues_says_so(self):
        self.assertIn("No issues found", devicepage.issues_html(device()))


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
        self.assertEqual(card["top"][1], "CVE")
        self.assertTrue(card["more"])
        page = devicepage.overview_html(self.devices["Tower1-Sector-South"], {})
        self.assertIn('<button class="link all" data-tab="issues">Show all</button>', page)

    def test_one_issue_has_nothing_more_to_show(self):
        card = devicepage.cards(device(issues=[WARN]))[0]
        self.assertFalse(card["more"])
        self.assertNotIn("Show all", devicepage.overview_html(device(issues=[WARN]), {}))

    def test_no_issues_is_a_quiet_line(self):
        d = self.devices["BH-Tower1-to-Tower2"]
        self.assertIsNone(devicepage.cards(d)[0]["top"])
        self.assertIn('<p class="quiet">No issues found</p>', devicepage.overview_html(d, {}))

    def test_firmware_card_has_the_version_the_newer_one_and_the_update_button(self):
        d = self.devices["Tower1-Sector-South"]
        card = next(card for card in devicepage.cards(d) if card["kind"] == "firmware")
        self.assertEqual((card["current"], card["latest"]), ("8.7.11", "8.7.25"))
        self.assertIn("released 2026-08-06", " ".join(line for _label, lines in card["rows"] for line in lines))
        page = devicepage.overview_html(d, state(d))
        self.assertIn('<span class="new">↑ 8.7.25</span>', page)
        self.assertIn('<button data-act="fw_update" title="Update firmware…  (10.60.12.11)">Update…</button>', page)
        self.assertIn(' disabled>Update…</button>', devicepage.overview_html(d, state(d, enabled=False)))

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
        """Every row of Details, its CVE lines and its Diagnostics are on the page: in a card of
        the Overview, or for the Diagnostics on the Issues tab."""
        core.Style.on = False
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
            overview, issues = devicepage.overview_html(d, {}), devicepage.issues_html(d)
            for line in vulns.detail_lines(d.cves or ()):
                self.assertIn(html.escape(line[17:]), overview, d.name)
            for _level, tag, message in d.issues:
                self.assertIn(f">{tag}</span>", issues, d.name)
                self.assertIn(html.escape(_CVE.sub("", message)[:40]), _CVE.sub("", _TAGS.sub("", issues)), d.name)

    def test_each_details_row_is_in_one_card_only(self):
        for d in self.devices.values():
            cards = devicepage.cards(d)
            shown = sum(len(lines) for card in cards for _label, lines in card.get("rows", ()))
            shown += sum(len(card.get("lines", ())) for card in cards)
            shown += sum(1 + len(peer["lines"]) for card in cards for peer in card.get("peers", ()))
            cves = 1 + len(d.cves) if d.cves else 0  # (the Known CVEs row: its count, then a line each)
            self.assertEqual(shown - cves, len(core.detail_fields(d)), d.name)


_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_TAGS = re.compile(r"<[^>]+>")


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
        page = devicepage.tools_html(menu)
        self.assertEqual(sorted(re.findall(r'data-act="(\w+)"', page)), sorted(devicepage.action_names()))
        self.assertIn("disabled>Rescan device  (discovery can&#x27;t travel over SSH)</button>", page)
        self.assertEqual(page.count(" disabled>"), 1)
        self.assertIn(">Open Web UI  (10.60.12.11)</button>", page)
        for heading in ("Connect", "Diagnose", "Firmware and config", "Record"):
            self.assertIn(f"<h2>{heading}</h2>", page)


class Page(Demo):
    def test_what_a_device_sends_is_escaped(self):
        nasty = '<img src=x onerror=alert(1)>"\'&'
        d = device(hostname=nasty, essid=nasty, model=nasty, firmware=nasty,
                   issues=[("warn", nasty, f"{nasty} CVE-2026-21639")])
        d.note = nasty
        found = devicepage.model(d, state(d), packets=nasty)
        for part in ("head", "overview", "issues", "tools", "packets"):
            self.assertNotIn("<img", found[part], part)
            self.assertNotIn('"\'&', found[part], part)
        self.assertIn(html.escape(nasty), found["head"])
        self.assertIn(html.escape(nasty), found["packets"])

    def test_model_for_a_device(self):
        d = self.devices["Tower1-Sector-South"]
        found = devicepage.model(d, state(d), "the packets")
        self.assertEqual(found["key"], d.key)
        self.assertEqual(found["titles"], {"overview": "Overview", "issues": "Issues (5)", "tools": "Tools",
                                           "packets": "Packets"})
        self.assertEqual(found["packets"], "<pre>the packets</pre>")

    def test_model_with_no_device_is_the_hint(self):
        self.assertEqual(devicepage.model(None), {"key": "", "empty": "Select a device to see its details"})

    def test_the_page_runs_only_its_own_script_and_loads_nothing(self):
        page = devicepage.page_html()
        nonce = re.search(r"script-src 'nonce-([\w-]+)'", page).group(1)
        self.assertIn("default-src 'none'", page)
        self.assertEqual(re.findall(r"<script[^>]*>", page), [f'<script nonce="{nonce}">'])
        self.assertNotEqual(nonce, re.search(r"script-src 'nonce-([\w-]+)'", devicepage.page_html()).group(1))
        for loads in ("http://", "src=", "href=", "@import", "url("):
            self.assertNotIn(loads, page.replace("https://", ""), loads)
        self.assertNotIn("https://", page)

    def test_the_page_opens_light_or_dark(self):
        self.assertIn("<html class=dark>", devicepage.page_html(dark=True))
        self.assertIn("<html>", devicepage.page_html(dark=False))


class Pane(unittest.TestCase):
    """The web view's side of it, with a made-up web view: what's sent, and what its clicks do."""

    class Answer:
        """What a web view gives back for some JavaScript: awaited for its value, or let go."""

        def __init__(self, value):
            self.value = value

        def __await__(self):
            return self.value
            yield

    class View:
        def __init__(self, **kwargs):
            self.ran, self.outbox = [], []

        def set_content(self, url, content):
            self.url, self.content = url, content

        def evaluate_javascript(self, code):
            self.ran.append(code)
            if code == "typeof take":
                return Pane.Answer("function")
            if code == "take()":
                said, self.outbox = json.dumps(self.outbox), []
                return Pane.Answer(said)
            return Pane.Answer(None)

    def setUp(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)

    def tearDown(self):
        self.loop.close()
        asyncio.set_event_loop(None)

    def pane(self, **kwargs):
        self.said = []
        toga = SimpleNamespace(WebView=self.View)
        return devicepage.Pane(toga, lambda **style: style, lambda kind, name: self.said.append((kind, name)), **kwargs)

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

    def test_clicks_reach_the_app_and_anything_else_is_dropped(self):
        pane = self.pane()
        pane.wanted = {"key": "a"}
        pane.view.outbox = [["act", "ping"], ["cve", "CVE-2026-21639"], "act", ["act"], ["act", 5], {"act": "ping"}]
        self.run_pump(pane, 0.3)
        self.assertEqual(self.said, [("act", "ping"), ("cve", "CVE-2026-21639")])

    def test_the_page_is_not_asked_for_clicks_while_no_device_shows(self):
        pane = self.pane()
        pane.wanted = {"key": "", "empty": "Select a device to see its details"}
        self.run_pump(pane, 0.5)
        self.assertNotIn("take()", pane.view.ran)
        self.assertFalse(pane.pumping)

    def test_the_page_is_not_asked_for_clicks_while_the_pane_is_hidden(self):
        pane = self.pane(showing=lambda: False)
        pane.wanted = {"key": "a", "head": "one"}
        self.run_pump(pane, 0.5)
        self.assertNotIn("take()", pane.view.ran)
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


if __name__ == "__main__":
    unittest.main()
