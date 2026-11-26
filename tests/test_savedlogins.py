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
        return savedlogins.save(self.settings, label, user, password, make_default, store=self.store)

    def test_password_only_in_the_store(self):
        entry = self.add("Office radios", "ubnt", "pa55word")
        self.assertNotIn("pa55word", json.dumps(self.settings))
        self.assertEqual(savedlogins.password(entry, self.store), "pa55word")
        self.assertEqual(self.store.passwords, {f"login:{entry['id']}": "pa55word"})
        self.assertEqual(savedlogins.entries(self.settings), [{"id": entry["id"], "label": "Office radios",
                                                               "user": "ubnt"}])

    def test_accounts_never_look_like_a_device(self):
        entry = self.add("Office radios")
        self.assertTrue(savedlogins.account(entry).startswith("login:"))
        self.assertNotEqual(self.add("Towers")["id"], entry["id"])

    def test_default(self):
        first = self.add("Office radios", make_default=True)
        second = self.add("Towers")
        self.assertEqual(savedlogins.default(self.settings), first)
        savedlogins.save(self.settings, "Towers", "admin", None, True, second["id"], store=self.store)
        self.assertEqual(savedlogins.default(self.settings)["id"], second["id"])
        savedlogins.save(self.settings, "Towers", "admin", None, False, second["id"], store=self.store)
        self.assertIsNone(savedlogins.default(self.settings))

    def test_edit_keeps_the_password_unless_given(self):
        entry = self.add("Office radios", "ubnt", "old")
        savedlogins.save(self.settings, "Office", "admin", None, False, entry["id"], store=self.store)
        self.assertEqual(savedlogins.password(entry, self.store), "old")
        self.assertEqual(savedlogins.find(self.settings, entry["id"])["user"], "admin")
        savedlogins.save(self.settings, "Office", "admin", "new", False, entry["id"], store=self.store)
        self.assertEqual(savedlogins.password(entry, self.store), "new")
        self.assertEqual(len(savedlogins.entries(self.settings)), 1)

    def test_remove_forgets_the_password_and_the_default(self):
        entry = self.add("Office radios", make_default=True)
        self.assertTrue(savedlogins.remove(self.settings, entry["id"], store=self.store))
        self.assertEqual(self.store.passwords, {})
        self.assertEqual(savedlogins.entries(self.settings), [])
        self.assertIsNone(savedlogins.default(self.settings))
        self.assertNotIn(savedlogins.DEFAULT_KEY, self.settings)
        self.assertFalse(savedlogins.remove(self.settings, entry["id"], store=self.store))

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

    def test_ids_edited_by_hand_are_left_out(self):
        self.settings = {savedlogins.KEY: [{"id": 'x" ; delete-keychain', "label": "Bad", "user": "a"},
                                           {"id": "ABC", "label": "Upper", "user": "a"},
                                           {"id": "0123abcd", "label": "Good", "user": "a"}]}
        self.assertEqual([e["label"] for e in savedlogins.entries(self.settings)], ["Good"])

    def test_credstore_refuses_odd_account_names(self):
        from opendisco import credstore
        for bad in ('login:x" ; delete-keychain', "login:a\nb", "", "x" * 65):
            self.assertFalse(credstore.save(bad, "user", "secret"))
            self.assertIsNone(credstore.load(bad))
            self.assertFalse(credstore.forget(bad))

    def test_title(self):
        self.assertEqual(savedlogins.title({"label": "Office radios", "user": "ubnt"}), "Office radios (ubnt)")
        self.assertEqual(savedlogins.title({"label": "UBNT default", "user": "ubnt"}), "UBNT default")


if __name__ == "__main__":
    unittest.main()
