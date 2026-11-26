"""Saved logins (Settings): the labelled username and password sets the login windows offer. Their
labels and usernames are in the settings, their passwords only in the credential store.

    python3 -m unittest discover -s tests -v

A dictionary stands in for the operating system's credential store.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import savedlogins  # noqa: E402


class Store:
    """credstore's stand-in: passwords by account, in memory; refuse makes save fail."""

    def __init__(self, refuse=False):
        self.passwords, self.refuse = {}, refuse

    def save(self, account, user, password):
        if self.refuse:
            return False
        self.passwords[account] = password
        return True

    def load(self, account):
        return self.passwords.get(account)

    def forget(self, account):
        return self.passwords.pop(account, None) is not None


class SavedLogins(unittest.TestCase):
    def setUp(self):
        self.settings, self.store = {}, Store()

    def add(self, label, user="admin", password="secret", make_default=False):
        """As the Add window does it: the password first, then the settings."""
        entry_id = savedlogins.new_id()
        if not savedlogins.store_password(entry_id, user, password, self.store):
            return None
        return savedlogins.save(self.settings, entry_id, label, user, make_default, new=True)

    def test_password_only_in_the_store(self):
        entry = self.add("Office radios", "ubnt", "pa55word")
        self.assertNotIn("pa55word", json.dumps(self.settings))
        self.assertEqual(savedlogins.password(entry, self.store), "pa55word")
        self.assertEqual(self.store.passwords, {f"login:{entry['id']}": "pa55word"})
        self.assertEqual(savedlogins.entries(self.settings), [{"id": entry["id"], "label": "Office radios",
                                                               "user": "ubnt"}])

    def test_accounts_never_look_like_a_device(self):
        entry = self.add("Office radios")
        self.assertTrue(savedlogins.account(entry["id"]).startswith("login:"))
        self.assertNotEqual(self.add("Towers")["id"], entry["id"])

    def test_default(self):
        first = self.add("Office radios", make_default=True)
        second = self.add("Towers")
        self.assertEqual(savedlogins.default(self.settings), first)
        savedlogins.save(self.settings, second["id"], "Towers", "admin", True)
        self.assertEqual(savedlogins.default(self.settings)["id"], second["id"])
        savedlogins.save(self.settings, second["id"], "Towers", "admin", False)
        self.assertIsNone(savedlogins.default(self.settings))

    def test_edit_changes_only_the_settings(self):
        entry = self.add("Office radios", "ubnt", "old")
        savedlogins.save(self.settings, entry["id"], "Office", "admin", False)
        self.assertEqual(savedlogins.password(entry, self.store), "old")
        self.assertEqual(savedlogins.find(self.settings, entry["id"])["user"], "admin")
        self.assertEqual(len(savedlogins.entries(self.settings)), 1)

    def test_saving_one_removed_meanwhile_adds_nothing(self):
        entry = self.add("Office radios")
        savedlogins.remove(self.settings, entry["id"])
        self.assertIsNone(savedlogins.save(self.settings, entry["id"], "Office radios", "admin", True))
        self.assertEqual(savedlogins.entries(self.settings), [])
        self.assertNotIn(savedlogins.DEFAULT_KEY, self.settings)

    def test_remove_and_forget(self):
        entry = self.add("Office radios", make_default=True)
        self.assertTrue(savedlogins.forget_password(entry["id"], self.store))
        self.assertEqual(savedlogins.remove(self.settings, entry["id"]), entry)
        self.assertEqual(self.store.passwords, {})
        self.assertEqual(savedlogins.entries(self.settings), [])
        self.assertIsNone(savedlogins.default(self.settings))
        self.assertNotIn(savedlogins.DEFAULT_KEY, self.settings)
        self.assertIsNone(savedlogins.remove(self.settings, entry["id"]))
        self.assertFalse(savedlogins.forget_password(entry["id"], self.store))  # the GUI says so

    def test_store_refusing_changes_nothing(self):
        self.store.refuse = True
        self.assertIsNone(self.add("Office radios", make_default=True))
        self.assertEqual(self.settings, {})

    def test_problems(self):
        self.add("Office radios")
        self.assertTrue(savedlogins.problem(self.settings, " ", "admin"))
        self.assertTrue(savedlogins.problem(self.settings, "office RADIOS", "admin"))
        self.assertTrue(savedlogins.problem(self.settings, "Towers", " "))
        self.assertTrue(savedlogins.problem(self.settings, "x" * (savedlogins.LABEL_LIMIT + 1), "admin"))
        self.assertEqual(savedlogins.problem(self.settings, "Towers", "admin"), "")
        same = savedlogins.entries(self.settings)[0]["id"]
        self.assertEqual(savedlogins.problem(self.settings, "Office radios", "root", same), "")  # its own label

    def test_damaged_settings(self):
        self.settings = {savedlogins.KEY: [{"label": "no id", "user": "a"}, "text", {"id": "x", "label": 3}],
                         savedlogins.DEFAULT_KEY: "gone"}
        self.assertEqual(savedlogins.entries(self.settings), [])
        self.assertIsNone(savedlogins.default(self.settings))
        self.assertEqual(savedlogins.entries({savedlogins.KEY: "nonsense"}), [])
        self.add("Office radios")  # a new one leaves the damaged ones as they were
        self.assertEqual(len(self.settings[savedlogins.KEY]), 4)

    def test_ids_edited_by_hand_are_left_out(self):
        self.settings = {savedlogins.KEY: [{"id": 'x" ; delete-keychain', "label": "Bad", "user": "a"},
                                           {"id": "ABC", "label": "Upper", "user": "a"},
                                           {"id": "0123abcd", "label": "Good", "user": "a"}]}
        self.assertEqual([e["label"] for e in savedlogins.entries(self.settings)], ["Good"])
        self.assertIsNone(savedlogins.save(self.settings, "-x", "New", "a", False, new=True))

    def test_credstore_takes_only_macs_and_saved_login_ids(self):
        from opendisco import credstore
        for bad in ('login:x" ; delete-keychain', "login:a\nb", "", "-x", "login:", "x" * 65, "aa:bb:cc:dd:ee"):
            self.assertFalse(credstore.save(bad, "user", "secret"))
            self.assertIsNone(credstore.load(bad))
            self.assertFalse(credstore.forget(bad))
        self.assertEqual(credstore._account("AA:BB:CC:DD:EE:FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(credstore._account("login:0123abcd"), "login:0123abcd")

    def test_no_credstore_needed_to_import(self):
        """The iOS app has no credstore.py: importing savedlogins (app.py and demo.py do) mustn't need it."""
        import subprocess
        code = ("import sys; sys.modules['opendisco.credstore'] = None; "
                "from opendisco import savedlogins; print(savedlogins.KEY)")
        env_path = str(Path(__file__).resolve().parents[1] / "src")
        r = subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {env_path!r}); {code}"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "saved_logins")

    def test_title(self):
        self.assertEqual(savedlogins.title({"label": "Office radios", "user": "ubnt"}), "Office radios (ubnt)")
        self.assertEqual(savedlogins.title({"label": "UBNT default", "user": "ubnt"}), "UBNT default")


if __name__ == "__main__":
    unittest.main()
