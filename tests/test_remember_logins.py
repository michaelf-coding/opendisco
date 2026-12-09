"""Settings' "Remember working logins": every login that works is kept for its device (by MAC,
the password in the credential store), unless it's turned off; factory logins never are."""
from __future__ import annotations

import asyncio
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    from opendisco import devicegui  # noqa: E402  (needs Toga)
except Exception:  # pragma: no cover
    devicegui = None


class _Store:
    def __init__(self):
        self.saved = {}

    def available(self):
        return True

    def save(self, mac, user, password):
        self.saved[mac] = (user, password)
        return True

    def store_name(self):
        return "the test store"


@unittest.skipIf(devicegui is None, "needs Toga")
class RememberWorkingLogins(unittest.TestCase):
    MAC = "24:a4:3c:a4:00:01"

    def _remember(self, settings, user, password):
        app = SimpleNamespace(settings=settings, status=SimpleNamespace(text=""))
        store = _Store()
        with mock.patch.object(devicegui, "credstore", store):
            kept = asyncio.run(devicegui.remember_login(app, self.MAC, user, password, 22))
        return kept, store.saved, settings.get("device_logins", {})

    def test_on_by_default_keeps_a_working_login(self):
        kept, saved, logins = self._remember({}, "admin", "Str0ng!pass")
        self.assertTrue(kept)
        self.assertEqual(saved, {self.MAC: ("admin", "Str0ng!pass")})
        self.assertEqual(logins, {self.MAC: {"user": "admin", "port": 22}})  # no password in settings

    def test_turned_off_keeps_nothing(self):
        kept, saved, logins = self._remember({"save_device_credentials": False}, "admin", "Str0ng!pass")
        self.assertFalse(kept)
        self.assertEqual((saved, logins), ({}, {}))

    def test_factory_logins_are_never_kept(self):
        kept, saved, logins = self._remember({}, "ubnt", "ubnt")
        self.assertFalse(kept)
        self.assertEqual((saved, logins), ({}, {}))


if __name__ == "__main__":
    unittest.main()
