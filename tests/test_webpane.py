"""What the Terminal's pane and the device page's share (webpane.Bridge): JavaScript runs in the
page at once when it's up, and waits for it otherwise; the pane's own pump is started for it,
once. With a made-up web view; the Terminal's pane is made without Toga, as the app never does.

    python3 -m unittest discover -s tests -v
"""
import asyncio
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import devicepage, terminal, webpane  # noqa: E402


class Answer:
    """What a web view gives back for some JavaScript: awaited for its value, or let go."""

    def __init__(self, value):
        self.value = value

    def __await__(self):
        return self.value
        yield


class View:
    """A web view whose page comes up after `after` askings."""

    def __init__(self, after=0, breaks=False):
        self.ran, self.after, self.breaks = [], after, breaks

    def evaluate_javascript(self, code):
        self.ran.append(code)
        if self.breaks:
            raise RuntimeError("the web view is gone")
        if code == "typeof take":
            self.after -= 1
            return Answer("function" if self.after < 0 else "undefined")
        return Answer("[]" if code == "take()" else None)


class Counted(webpane.Bridge):
    """A pane whose pump only counts its starts."""

    def __init__(self, may=True):
        self._bridge()
        self.view, self.started, self.may = View(), 0, may

    def _may_pump(self):
        return self.may

    async def _pump(self):
        self.started += 1


class Bridge(unittest.TestCase):
    def setUp(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)

    def tearDown(self):
        for task in asyncio.all_tasks(self.loop):  # (a pump a test started and didn't wait for)
            task.cancel()
        self.loop.run_until_complete(asyncio.sleep(0))
        self.loop.close()
        asyncio.set_event_loop(None)

    def settle(self, seconds=0.05):
        self.loop.run_until_complete(asyncio.sleep(seconds))

    def test_before_the_page_is_up_a_call_waits_and_the_pump_is_started_once(self):
        pane = Counted()
        pane._js("one()")
        pane._js("two()")
        self.assertEqual(pane.calls, ["one()", "two()"])
        self.assertEqual(pane.view.ran, [])
        self.assertTrue(pane.pumping)
        self.settle()
        self.assertEqual(pane.started, 1)  # (the flag is the pump's to clear: this one doesn't)

    def test_once_it_is_up_a_call_runs_at_once(self):
        pane = Counted()
        pane.ready = True
        pane._js("one()")
        self.assertEqual(pane.view.ran, ["one()"])
        self.assertEqual(pane.calls, [])
        self.assertFalse(pane.pumping)

    def test_what_waited_runs_in_order_and_only_once(self):
        pane = Counted()
        pane._js("one()")
        pane._js("two()")
        pane._flush()
        pane._flush()
        self.assertEqual(pane.view.ran, ["one()", "two()"])
        self.assertEqual(pane.calls, [])

    def test_a_pane_that_may_not_pump_keeps_the_call_and_starts_nothing(self):
        pane = Counted(may=False)
        pane._js("one()")
        self.settle()
        self.assertEqual((pane.calls, pane.started, pane.pumping), (["one()"], 0, False))

    def test_both_panes_are_bridges(self):
        self.assertTrue(issubclass(terminal.TerminalPane, webpane.Bridge))
        self.assertTrue(issubclass(devicepage.Pane, webpane.Bridge))
        for kind in (terminal.TerminalPane, devicepage.Pane):  # (each has its own pump; neither its own _js)
            self.assertIn("_pump", vars(kind))
            self.assertNotIn("_js", vars(kind))
            self.assertNotIn("_start_pump", vars(kind))


class TerminalsPump(Bridge):
    """The Terminal's own pump, as it was: it waits for the page, runs what waited, and ends when
    there are no sessions and nothing waits; a web view that fails ends it, to be started again."""

    def pane(self, view):
        pane = object.__new__(terminal.TerminalPane)  # (its own making needs Toga)
        pane._bridge()
        pane.sessions, pane.order, pane.device, pane.view = {}, [], None, view
        return pane

    def test_a_call_made_before_the_page_is_up_runs_when_it_is(self):
        pane = self.pane(View(after=2))
        pane._js("show(null, 'Nothing yet')")
        self.assertEqual(pane.view.ran, [])
        self.settle(0.9)  # (twice a tenth of a second for the page, then its half second's rest)
        self.assertEqual(pane.view.ran, ["typeof take", "typeof take", "typeof take", "show(null, 'Nothing yet')",
                                         "take()"])
        self.assertTrue(pane.ready)
        self.assertEqual(pane.calls, [])
        self.assertFalse(pane.pumping)  # no sessions, nothing waiting: it ended
        pane._js("theme(true)")  # the page is up: at once, and no pump for it
        self.assertEqual(pane.view.ran[-1], "theme(true)")
        self.assertFalse(pane.pumping)

    def test_a_web_view_that_fails_ends_the_pump_and_the_next_call_starts_it_again(self):
        pane = self.pane(View(breaks=True))
        pane._js("one()")
        self.loop.set_exception_handler(lambda loop, context: None)  # (the task's own error: as before)
        self.settle(0.2)
        self.assertFalse(pane.pumping)
        self.assertEqual(pane.calls, ["one()"])  # still waiting
        pane.view = View()
        pane._js("two()")
        self.settle(0.7)
        self.assertEqual(pane.view.ran, ["typeof take", "one()", "two()", "take()"])
        self.assertFalse(pane.pumping)


if __name__ == "__main__":
    unittest.main()
