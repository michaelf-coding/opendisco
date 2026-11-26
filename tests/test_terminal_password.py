"""The Terminal tab's sessions: when the saved password is typed for an ssh prompt, and when it isn't.

    python3 -m unittest discover -s tests -v

A small script stands in for ssh in the session's pseudo-terminal, so nothing connects anywhere.
"""
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import terminal  # noqa: E402

# Asks for a password as ssh does, and says what it was given.
ASKS_FIRST = r"""
import sys
sys.stdout.write("demo@198.51.100.7's password: ")
sys.stdout.flush()
print("GOT:" + sys.stdin.readline().strip())
"""

# In with a key: a shell that runs one command, which then asks for a password of its own (as sudo,
# su or an ssh from the device would) and waits two seconds for an answer.
ASKS_AFTER_A_COMMAND = r"""
import select, sys
sys.stdout.write("$ ")
sys.stdout.flush()
sys.stdin.readline()
sys.stdout.write("[sudo] password for demo: ")
sys.stdout.flush()
ready = select.select([sys.stdin], [], [], 2)[0]
print("GOT:" + sys.stdin.readline().strip() if ready else "NOTHING")
"""

# Asks a moment after starting, so the terminal's own answer below arrives before the prompt.
ASKS_LATE = r"""
import sys, time
time.sleep(0.5)
sys.stdout.write("Password: ")
sys.stdout.flush()
print("GOT:" + sys.stdin.readline().strip())
"""


@unittest.skipIf(terminal.IS_WINDOWS, "the stand-in for ssh needs a Unix pseudo-terminal")
class SavedPassword(unittest.TestCase):
    def session(self, script: str, password="demo-password") -> terminal.Session:
        session = terminal.Session("s1", "device", "ssh", "test", [sys.executable, "-c", script], password)
        self.addCleanup(session.close)
        self.seen = b""
        return session

    def wait_for(self, session: terminal.Session, *texts: bytes, timeout: float = 10) -> bytes:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.seen += session.drain()
            if any(text in self.seen for text in texts):
                return self.seen
            time.sleep(0.02)
        self.fail(f"none of {texts} in {self.seen!r}")

    def test_typed_for_the_login_prompt(self):
        session = self.session(ASKS_FIRST)
        self.assertIn(b"GOT:demo-password", self.wait_for(session, b"GOT:"))

    def test_not_typed_once_someone_has_typed(self):
        session = self.session(ASKS_AFTER_A_COMMAND)
        self.wait_for(session, b"$ ")
        session.type(b"sudo -s\r")
        seen = self.wait_for(session, b"GOT:", b"NOTHING")
        self.assertIn(b"NOTHING", seen)
        self.assertNotIn(b"demo-password", seen)

    def test_the_terminals_own_answers_are_not_typing(self):
        session = self.session(ASKS_LATE)
        session.type(b"\x1b[1;1R\x1b[?1;2c\x1b[>0;276;0c\x1b[I")  # cursor position, device attributes, focus
        self.assertIn(b"demo-password", self.wait_for(session, b"GOT:"))

    def test_typed_again_after_connecting_again(self):
        session = self.session(ASKS_AFTER_A_COMMAND)
        self.wait_for(session, b"$ ")
        session.type(b"exit\r")
        self.wait_for(session, b"NOTHING")
        end = time.monotonic() + 10
        while session.alive and time.monotonic() < end:  # (ended: its closing line is in whatever language)
            time.sleep(0.02)
        self.assertFalse(session.alive)
        session.argv = [sys.executable, "-c", ASKS_FIRST]
        self.seen = b""
        session.type(b"\r")  # Enter on an ended session starts it again
        self.assertIn(b"GOT:demo-password", self.wait_for(session, b"GOT:"))

    def test_what_counts_as_typing(self):
        for data in (b"a", b"\r", b"\x03", b"\x1b[200~pasted\x1b[201~", b"\x1bx"):
            self.assertTrue(terminal.typed_by_hand(data), data)
        for data in (b"", b"\x1b", b"\x1b[A", b"\x1bOA", b"\x1b[1;1R", b"\x1b[?1;2c", b"\x1b[>0;276;0c",
                     b"\x1b[I", b"\x1b[O", b"\x1bP>|xterm.js(5.5.0)\x1b\\", b"\x1b]11;rgb:1e1e/1e1e/1e1e\x1b\\"):
            self.assertFalse(terminal.typed_by_hand(data), data)


if __name__ == "__main__":
    unittest.main()
