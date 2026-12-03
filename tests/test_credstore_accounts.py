"""The credential store's account names (credstore.py; its Keychain work is in test_credstore.py):
a login is filed only under a MAC address or a saved login's "login:<id>". Anything else is refused
before it reaches the Keychain, the security tool's command line, secret-tool's arguments or a
Credential Manager target.

    python3 -m unittest discover -s tests -v

No credential store is touched: the program it would run is replaced.
"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import credstore  # noqa: E402

GOOD = {
    "aa:bb:cc:00:00:01": "aa:bb:cc:00:00:01",
    "AA:BB:CC:00:00:0F": "aa:bb:cc:00:00:0f",  # a MAC is filed in lower case
    "login:0123456789abcdef": "login:0123456789abcdef",
    "login:" + "a" * 32: "login:" + "a" * 32,
}

BAD = [
    "",
    "aa:bb:cc:00:00",  # five parts
    "aa:bb:cc:00:00:01:02",  # seven
    "aa-bb-cc-00-00-01",
    "aabbcc000001",
    "aa:bb:cc:00:00:0g",
    "aa:bb:cc:00:00:01\n",
    "aa:bb:cc:00:00:01 ",
    " aa:bb:cc:00:00:01",
    'aa:bb:cc:00:00:01" -s x',
    "login:",
    "login:" + "a" * 33,
    "login:a b",
    "login:a-b",
    "login:a_b",
    'login:a"',
    "login:a\\",
    "login:a\nfind-generic-password",
    "login:a;rm",
    "login:../x",
    "login:é",
    "login:٣",  # a digit, but not 0-9
    "login",
    "logins:abc",
    "device:aa:bb:cc:00:00:01",
    "192.0.2.1",
]


class AccountNames(unittest.TestCase):
    def test_a_mac_or_a_saved_login(self):
        for name, filed in GOOD.items():
            with self.subTest(name=name):
                self.assertEqual(credstore._account(name), filed)

    def test_anything_else_is_refused(self):
        for name in BAD:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    credstore._account(name)

    def test_what_gets_through_is_plain(self):
        # whatever lower() makes of an odd letter, the name that's used is plain ASCII with no
        # quote, space or line break in it
        for name in list(GOOD) + BAD + ["login:K", "LOGIN:ABC"]:
            try:
                filed = credstore._account(name)
            except ValueError:
                continue
            with self.subTest(name=name):
                self.assertTrue(filed.isascii())
                self.assertRegex(filed, r"\A[0-9a-z:]+\Z")

    def test_windows_target(self):
        self.assertEqual(credstore._win_target("AA:BB:CC:00:00:01"), "OpenDisco/device/aa:bb:cc:00:00:01")
        for name in BAD:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    credstore._win_target(name)


class NothingRunsForABadName(unittest.TestCase):
    """save, load and forget answer "no" to a bad name, without running anything."""

    def run_on(self, platform):
        ran = []

        def run(argv, stdin=None, timeout=60):
            ran.append((argv, stdin))
            return SimpleNamespace(returncode=0, stdout="pw", stderr='password: "pw"\n')

        def keychain():
            ran.append("Keychain")
            return None

        patches = (mock.patch.object(credstore.sys, "platform", platform),
                   mock.patch.object(credstore, "_run", run),
                   mock.patch.object(credstore, "_mac_api", keychain))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return ran

    def test_macos(self):
        ran = self.run_on("darwin")
        for name in BAD:
            with self.subTest(name=name):
                self.assertFalse(credstore.save(name, "admin", "pw"))
                self.assertIsNone(credstore.load(name))
                self.assertFalse(credstore.forget(name))
        self.assertEqual(ran, [])

    def test_linux(self):
        ran = self.run_on("linux")
        for name in BAD:
            with self.subTest(name=name):
                self.assertFalse(credstore.save(name, "admin", "pw"))
                self.assertIsNone(credstore.load(name))
                self.assertFalse(credstore.forget(name))
        self.assertEqual(ran, [])

    def test_macos_tool_command_is_one_line(self):
        # putting back an item the security tool filed: the name goes into security -i's command
        # as one quoted word, the password as hex
        ran = self.run_on("darwin")
        self.assertTrue(credstore._tool_write(credstore._account("AA:BB:CC:00:00:01"), 'p"w\nx'))
        (argv, command), = ran
        self.assertEqual(argv, ["security", "-i"])
        self.assertEqual(command.count("\n"), 1)
        self.assertTrue(command.endswith("\n"))
        self.assertIn('-a "aa:bb:cc:00:00:01"', command)
        self.assertNotIn('p"w', command)
        self.assertIn('p"w\nx'.encode().hex(), command)


if __name__ == "__main__":
    unittest.main()
