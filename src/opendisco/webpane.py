"""What the app's two web-view panes have in common: the Terminal's (terminal.py) and the device
page's (devicepage.py). Each is a page in a web view that the app talks to by running JavaScript
in it, and that talks back through an outbox the app empties (the page's own take()).

Shared here: whether the page is up yet, the JavaScript that waits until it is, and the starting
of the pane's own _pump, the task that empties the outbox. The pumps themselves are each pane's
own: the Terminal's carries keystrokes and output every 30 ms and runs only while there are
sessions; the device page's asks for clicks, and loads its page again when it stops answering.

Nothing here needs Toga, so the tests cover it with a made-up web view:

    python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import asyncio


class Bridge:
    """A pane with a web view (self.view) and a pump (async def _pump). ready: the page has loaded
    and its script runs. calls: JavaScript to run once it does. pumping: _pump is running (it
    clears the flag when it ends, and the next _js or _start_pump starts it again)."""

    def _bridge(self) -> None:
        self.ready = False
        self.calls: list = []
        self.pumping = False

    def _js(self, code: str) -> None:
        """Run JavaScript in the page: now when it's up, else once it is (the pump sees to that)."""
        if self.ready:
            self.view.evaluate_javascript(code)
        else:
            self.calls.append(code)
            self._start_pump()

    def _start_pump(self) -> None:
        if not self.pumping and self._may_pump():
            self.pumping = True
            asyncio.get_event_loop().create_task(self._pump())

    def _may_pump(self) -> bool:
        """Whether the pump may be started (a pane that has given up says no)."""
        return True

    def _flush(self) -> None:
        """The page is up: run what waited for it, in the order it was asked for."""
        for code in self.calls:
            self.view.evaluate_javascript(code)
        self.calls.clear()
