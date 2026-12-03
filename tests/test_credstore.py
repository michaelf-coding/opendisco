"""The macOS Keychain side of credstore: a login the security tool filed (before 2.0.1) is moved
over to one the app files itself, and nothing is lost on the way.

    python3 -m unittest discover -s tests -v

Stand-ins replace the Keychain and the security tool, so this runs on any system.
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import credstore  # noqa: E402

ACCOUNT = "login:abc123"


class Keychain:
    """Items by account, each with who filed it ("app" or "tool") and its password."""

    def __init__(self, **items):
        self.items = dict(items)
        self.app_refuses = False

    def owner(self, account):
        return self.items[account][0] if account in self.items else None

    def add(self, account, password):
        if self.app_refuses or account in self.items:
            return False
        self.items[account] = ("app", password)
        return True

    def tool_read(self, account):
        return self.items[account][1] if self.owner(account) == "tool" else None

    def tool_forget(self, account):
        return self.items.pop(account, None) is not None

    def tool_write(self, account, password):
        self.items[account] = ("tool", password)
        return True


class TakeOver(unittest.TestCase):
    def setUp(self):
        self.keychain = Keychain()
        k = self.keychain
        for name, stand_in in (("_mac_owner", k.owner), ("_mac_add", k.add), ("_tool_read", k.tool_read),
                               ("_tool_forget", k.tool_forget), ("_tool_write", k.tool_write)):
            patcher = mock.patch.object(credstore, name, side_effect=stand_in)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_tool_item_moves_to_app(self):
        self.keychain.items[ACCOUNT] = ("tool", "pässword")
        self.assertEqual(credstore._mac_load(ACCOUNT), "pässword")
        self.assertEqual(self.keychain.items[ACCOUNT], ("app", "pässword"))

    def test_tool_item_put_back_when_app_cannot_file_it(self):
        self.keychain.items[ACCOUNT] = ("tool", "secret")
        self.keychain.app_refuses = True
        self.assertEqual(credstore._mac_load(ACCOUNT), "secret")
        self.assertEqual(self.keychain.items[ACCOUNT], ("tool", "secret"))

    def test_nothing_filed(self):
        self.assertIsNone(credstore._mac_load(ACCOUNT))
        self.assertFalse(credstore._mac_forget(ACCOUNT))

    def test_save_replaces_tool_item(self):
        self.keychain.items[ACCOUNT] = ("tool", "old")
        self.assertTrue(credstore._mac_save(ACCOUNT, "new"))
        self.assertEqual(self.keychain.items[ACCOUNT], ("app", "new"))

    def test_save_keeps_tool_item_if_it_cannot_be_removed(self):
        self.keychain.items[ACCOUNT] = ("tool", "old")
        with mock.patch.object(credstore, "_tool_forget", return_value=False):
            self.assertFalse(credstore._mac_save(ACCOUNT, "new"))
        self.assertEqual(self.keychain.items[ACCOUNT], ("tool", "old"))

    def test_forget_tool_item(self):
        self.keychain.items[ACCOUNT] = ("tool", "old")
        self.assertTrue(credstore._mac_forget(ACCOUNT))
        self.assertNotIn(ACCOUNT, self.keychain.items)


class ToolOutput(unittest.TestCase):
    """How the security tool prints a password: plain, or hex when it isn't plain ASCII."""

    def read(self, stderr, returncode=0):
        done = mock.Mock(returncode=returncode, stderr=stderr)
        with mock.patch.object(credstore, "_run", return_value=done):
            return credstore._tool_read(ACCOUNT)

    def test_plain(self):
        self.assertEqual(self.read('keychain: "x"\npassword: "ubnt-pass"\n'), "ubnt-pass")

    def test_hex(self):
        self.assertEqual(self.read('password: 0x70C3A4  "p\\303\\244"\n'), "pä")

    def test_not_found(self):
        self.assertIsNone(self.read("", returncode=44))


@unittest.skipUnless(sys.platform == "darwin", "the Keychain API is only on a Mac")
class MacAPI(unittest.TestCase):
    def test_loads(self):
        api = credstore._mac_api()
        self.assertIsNotNone(api)
        self.assertTrue(api.k["ClassGenericPassword"])


if __name__ == "__main__":
    unittest.main()
