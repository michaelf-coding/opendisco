"""The Terminal tab's sessions on Windows: Ctrl+C typed in a session mustn't close the app, and a
program that ends while it's being written to or resized mustn't stop the tab.

    python3 -m unittest discover -s tests -v

pywinpty only runs on Windows, so these use a stand-in for its PtyProcess.
"""
import signal
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import terminal  # noqa: E402


class FakeWinptyError(Exception):
    """Stands in for winpty.WinptyError, which isn't an OSError."""


class FakePty:
    """A pywinpty PtyProcess whose program has just ended: every call fails."""
    pid = 1

    def __init__(self):
        self.spawned_with = None

    def write(self, text):
        raise FakeWinptyError("The pipe is being closed.")

    def setwinsize(self, rows, cols):
        raise FakeWinptyError("The handle is invalid.")

    def terminate(self, force=False):
        raise FakeWinptyError("The handle is invalid.")

    def read(self, size):
        raise EOFError("Pty is closed")

    def wait(self):
        return 0xC000013A  # STATUS_CONTROL_C_EXIT, what ping ends with on Ctrl+C


class WindowsSessionTest(unittest.TestCase):
    def setUp(self):
        self.saved = {name: signal.getsignal(getattr(signal, name))
                      for name in ("SIGINT", "SIGBREAK") if hasattr(signal, name)}
        self.addCleanup(self._restore)
        pty = FakePty()
        winpty = mock.Mock()
        winpty.spawn.side_effect = lambda argv, **kw: pty
        for name, value in (("IS_WINDOWS", True), ("WinPty", winpty), ("WinptyError", FakeWinptyError)):
            patcher = mock.patch.object(terminal, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _restore(self):
        for name, handler in self.saved.items():
            signal.signal(getattr(signal, name), handler)

    def test_ctrl_c_is_ignored_by_the_app_once_a_session_starts(self):
        signal.signal(signal.SIGINT, signal.default_int_handler)
        terminal.Session("s1", "dev", "ping", "Ping", ["ping", "-t", "192.0.2.1"])
        self.assertIs(signal.getsignal(signal.SIGINT), signal.SIG_IGN)

    def test_ignoring_ctrl_c_off_the_main_thread_does_nothing(self):
        signal.signal(signal.SIGINT, signal.default_int_handler)
        worker = threading.Thread(target=terminal.ignore_console_ctrl_c)
        worker.start()
        worker.join()
        self.assertIs(signal.getsignal(signal.SIGINT), signal.default_int_handler)

    def test_a_program_that_just_ended_does_not_raise(self):
        session = terminal.Session("s1", "dev", "ping", "Ping", ["ping", "-t", "192.0.2.1"])
        session.alive = True  # (the reader thread hasn't noticed yet)
        session.write(b"\x03")
        session.type(b"\x03")
        session.resize(100, 30)
        session.close()


if __name__ == "__main__":
    unittest.main()
