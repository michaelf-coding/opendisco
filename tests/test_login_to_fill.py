"""What a login window opens with (devicegui.login_to_fill): a device's own remembered login, else
the default saved login, else the last username typed. A device with a login of its own never gets
the default's password, and the credential store is asked only under a name it would take.

    python3 -m unittest discover -s tests -v

Needs Toga's core (devicegui imports it; no backend is started): skipped without it. A dictionary
stands in for the operating system's credential store.
"""
import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    from opendisco import credstore, devicegui, savedlogins  # noqa: E402
except ImportError:  # no Toga
    devicegui = None

MAC = "aa:bb:cc:00:00:01"
DEFAULT_ID = "0123456789abcdef"


def device(mac=MAC, ip="192.0.2.1"):
    return SimpleNamespace(mac=mac, ip=ip)


@unittest.skipIf(devicegui is None, "Toga isn't installed")
class LoginToFill(unittest.TestCase):
    def setUp(self):
        self.settings = {}
        self.passwords = {}  # account -> password: the credential store
        self.asked = []  # the accounts the store was asked for
        self.can_store = True

        def load(name):
            account = credstore._account(name)  # what the real store would refuse fails the test
            self.asked.append(account)
            return self.passwords.get(account)

        for name, fn in (("available", lambda: self.can_store), ("load", load)):
            p = mock.patch.object(credstore, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def fill(self, d=None, its_password=True):
        app = SimpleNamespace(settings=self.settings)
        return asyncio.run(devicegui.login_to_fill(app, d, its_password))

    def remember(self, user="ubnt", password="device-pw", mac=MAC):
        self.settings.setdefault("device_logins", {})[mac] = {"user": user, "port": 22}
        if password is not None:
            self.passwords[mac] = password

    def saved_default(self, user="admin", password="default-pw", entry_id=DEFAULT_ID):
        entry = {"id": entry_id, "label": "Office radios", "user": user}
        self.settings.setdefault(savedlogins.KEY, []).append(entry)
        self.settings[savedlogins.DEFAULT_KEY] = entry_id
        if password is not None:
            self.passwords[savedlogins.account(entry_id)] = password
        return entry

    # -- a device's own login ------------------------------------------------

    def test_the_devices_own_login(self):
        self.remember()
        self.saved_default()
        self.assertEqual(self.fill(device()), ("ubnt", "device-pw", None))
        self.assertEqual(self.asked, [MAC])

    def test_without_its_password(self):
        self.remember()
        self.assertEqual(self.fill(device(), its_password=False), ("ubnt", "", None))
        self.assertEqual(self.asked, [])

    def test_its_password_gone_never_the_defaults(self):
        self.remember(password=None)
        self.saved_default()
        self.assertEqual(self.fill(device()), ("ubnt", "", None))
        self.assertEqual(self.asked, [MAC])

    def test_no_store_keeps_the_username(self):
        self.remember()
        self.saved_default()
        self.can_store = False
        self.assertEqual(self.fill(device()), ("ubnt", "", None))
        self.assertEqual(self.asked, [])

    def test_a_remembered_login_with_no_username_is_none(self):
        self.remember(user="", password=None)
        entry = self.saved_default()
        self.assertEqual(self.fill(device()), ("admin", "default-pw", entry))

    # -- the default saved login --------------------------------------------

    def test_a_device_with_none_gets_the_default(self):
        self.remember(mac="aa:bb:cc:00:00:02")
        entry = self.saved_default()
        self.assertEqual(self.fill(device()), ("admin", "default-pw", entry))
        self.assertEqual(self.asked, [f"login:{DEFAULT_ID}"])

    def test_no_device_gets_the_default(self):
        entry = self.saved_default()
        self.assertEqual(self.fill(), ("admin", "default-pw", entry))

    def test_a_device_with_no_mac_gets_the_default(self):
        entry = self.saved_default()
        self.assertEqual(self.fill(device(mac="")), ("admin", "default-pw", entry))
        self.assertEqual(self.fill(device(mac=None)), ("admin", "default-pw", entry))

    def test_the_default_without_its_password_is_skipped(self):
        self.saved_default(password=None)
        self.settings["ssh_user"] = "ubnt"
        self.assertEqual(self.fill(device()), ("ubnt", "", None))

    def test_no_store_no_default(self):
        self.saved_default()
        self.can_store = False
        self.assertEqual(self.fill(device()), ("", "", None))
        self.assertEqual(self.asked, [])

    def test_a_hand_edited_default_is_never_asked_for(self):
        # an id credstore wouldn't take: the list leaves the entry out, so the store isn't asked
        for bad in ("../x", "ABC", "a b", 'x" -s y', "a" * 33, ""):
            with self.subTest(id=bad):
                self.settings, self.asked = {}, []
                self.saved_default(entry_id=bad, password=None)
                self.assertEqual(self.fill(device()), ("", "", None))
                self.assertEqual(self.asked, [])

    # -- neither -------------------------------------------------------------

    def test_the_last_username_typed(self):
        self.settings["ssh_user"] = "ubnt"
        self.assertEqual(self.fill(device()), ("ubnt", "", None))

    def test_nothing_at_all(self):
        self.assertEqual(self.fill(device()), ("", "", None))
        self.assertEqual(self.fill(), ("", "", None))


if __name__ == "__main__":
    unittest.main()
