"""Open SSH: a login that stops working ends the Terminal session (for the login window to ask
again) instead of leaving ssh's password prompt in the terminal; and password boxes keep macOS's
Passwords AutoFill list away."""
from __future__ import annotations

from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import terminal, util  # noqa: E402


def _session(password, kind="ssh"):
    s = terminal.Session.__new__(terminal.Session)
    s.kind, s.password, s.login_failed = kind, password, False
    s.typed, s.tail, s.hands_on, s.key_changed = {}, b"", False, False
    s.written, s.closed = [], 0
    s.write = s.written.append
    s.close = lambda: setattr(s, "closed", s.closed + 1)
    return s


class LoginFailsInTheWindowNotTheTerminal(unittest.TestCase):
    def test_first_prompt_gets_the_password(self):
        s = _session("Str0ng!pass")
        s._watch(b"admin@10.0.0.2's password: ")
        self.assertEqual(s.written, [b"Str0ng!pass\r"])
        self.assertFalse(s.login_failed)
        self.assertEqual(s.closed, 0)

    def test_asked_again_ends_the_session(self):
        s = _session("wrong")
        s._watch(b"admin@10.0.0.2's password: ")
        s._watch(b"\r\nPermission denied, please try again.\r\nadmin@10.0.0.2's password: ")
        self.assertEqual(len(s.written), 1)  # never typed twice
        self.assertTrue(s.login_failed)
        self.assertEqual(s.closed, 1)

    def test_asked_with_no_password_ends_the_session(self):
        s = _session(None)
        s._watch(b"admin@10.0.0.2's password: ")
        self.assertEqual(s.written, [])
        self.assertTrue(s.login_failed)

    def test_a_prompt_after_typing_is_someone_elses(self):
        s = _session("Str0ng!pass")
        s._watch(b"admin@10.0.0.2's password: ")
        s.hands_on = True
        s._watch(b"[sudo] password for admin: ")
        self.assertFalse(s.login_failed)
        self.assertEqual(s.closed, 0)

    def test_ping_is_left_alone(self):
        s = _session(None, kind="ping")
        s._watch(b"password: ")
        self.assertFalse(s.login_failed)


class NoPasswordsAutoFill(unittest.TestCase):
    def test_macos_box_gets_one_time_code_type_and_no_completion(self):
        calls = []
        native = SimpleNamespace(setAutomaticTextCompletionEnabled_=lambda v: calls.append(("complete", v)),
                                 setContentType_=lambda v: calls.append(("type", v)))
        box = SimpleNamespace(_impl=SimpleNamespace(native=native))
        self.assertIs(util.no_password_autofill(box), box)
        self.assertEqual(calls, [("complete", False), ("type", "one-time-code")])

    def test_elsewhere_nothing_changes(self):
        box = SimpleNamespace(_impl=SimpleNamespace(native=object()))
        self.assertIs(util.no_password_autofill(box), box)


if __name__ == "__main__":
    unittest.main()
