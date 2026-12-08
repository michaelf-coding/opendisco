"""Saved logins: labelled username and password sets the login windows offer in their Saved login
list, set up in Settings. One of them can be the default, which fills the login fields of a device
with no login of its own remembered.

settings.json keeps each set's label and username ("saved_logins") and which is the default
("default_login"); the password goes only to the operating system's credential store, through
credstore, filed under "login:<id>". No widgets here: the GUI calls these, and tests can too.

The settings functions (save, remove) only change the settings dict, on the UI thread; the
credential-store ones (store_password, forget_password, password) can wait up to a minute for the
store to be unlocked, so the GUI runs them in a worker thread. credstore is imported only when
one of those runs: the iOS app has none (packaging leaves credstore.py out), and app.py and demo.py
import this module on every platform.
"""
from __future__ import annotations

import re
import secrets

from opendisco import sshcommon
from opendisco.i18n import _

KEY = "saved_logins"  # settings.json: [{"id": ..., "label": ..., "user": ...}, ...]
DEFAULT_KEY = "default_login"  # settings.json: the default set's id, or absent
LABEL_LIMIT = 60
ID = re.compile(r"[0-9a-z]{1,32}")  # what an id may be (token_hex makes them): it goes into the store's account name


def _store(store):
    if store is None:
        from opendisco import credstore as store  # (not on iOS: see the module's docstring)
    return store


def new_id() -> str:
    return secrets.token_hex(8)


def account(entry_id: str) -> str:
    """Where credstore files a set's password: never a MAC address, so never a device's login."""
    return f"login:{entry_id}"


def entries(settings: dict) -> list:
    """The saved sets, in the order they were added; damaged ones (edited by hand) left out."""
    found = settings.get(KEY)
    if not isinstance(found, list):
        return []
    return [e for e in found if isinstance(e, dict) and isinstance(e.get("id"), str) and ID.fullmatch(e["id"])
            and isinstance(e.get("label"), str) and isinstance(e.get("user"), str)
            and sshcommon.valid_user(e["user"])]


def find(settings: dict, entry_id: str | None) -> dict | None:
    return next((e for e in entries(settings) if e["id"] == entry_id), None) if entry_id else None


def default(settings: dict) -> dict | None:
    """The default set, if there is one and it's still saved."""
    return find(settings, settings.get(DEFAULT_KEY))


def is_default(settings: dict, entry: dict) -> bool:
    return settings.get(DEFAULT_KEY) == entry["id"]


def title(entry: dict) -> str:
    """How the set shows in a Saved login list: its label, and the username unless the label says it."""
    label, user = entry["label"], entry["user"]
    return label if user.casefold() in label.casefold() else f"{label} ({user})"


def problem(settings: dict, label: str, user: str, entry_id: str | None = None) -> str:
    """What's wrong with a set about to be saved ("" when nothing is): it needs a label no other set
    has, and a username."""
    label = label.strip()
    if not label:
        return _("A saved login needs a label, such as Office radios.")
    if len(label) > LABEL_LIMIT:
        return _("The label is too long: keep it to a few words.")
    if any(e["label"].strip().casefold() == label.casefold() and e["id"] != entry_id for e in entries(settings)):
        return _("Another saved login has that label already.")
    if not user.strip():
        return _("A saved login needs a username.")
    if not sshcommon.valid_user(user.strip()):
        return _("A username can't have spaces, quotes or line breaks.")
    return ""


def save(settings: dict, entry_id: str, label: str, user: str, make_default: bool, new: bool = False) -> dict | None:
    """Add the set entry_id (new, once its password is stored) or change it. None when it's not
    new and no longer saved (removed meanwhile): nothing is added then. The caller checks
    problem() first and saves settings.json afterwards."""
    entry = None if new else find(settings, entry_id)
    if entry is None:
        if not new or not ID.fullmatch(entry_id):
            return None
        entry = {"id": entry_id}
        found = settings.get(KEY)
        settings[KEY] = (found if isinstance(found, list) else []) + [entry]  # (hand-damaged ones kept as they are)
    entry.update(label=label.strip(), user=user.strip())
    if make_default:
        settings[DEFAULT_KEY] = entry["id"]
    elif is_default(settings, entry):
        settings.pop(DEFAULT_KEY, None)
    return entry


def remove(settings: dict, entry_id: str) -> dict | None:
    """Take a set off the list (its password: forget_password). The set, or None when there was none."""
    entry = find(settings, entry_id)
    if entry is None:
        return None
    found = settings.get(KEY)
    settings[KEY] = [e for e in found if not (isinstance(e, dict) and e.get("id") == entry_id)]
    if is_default(settings, entry):
        settings.pop(DEFAULT_KEY, None)
    return entry


def store_password(entry_id: str, user: str, password: str, store=None) -> bool:
    """Put a set's password in the credential store; False when it didn't take it. (Worker thread.)"""
    return _store(store).save(account(entry_id), user.strip(), password)


def forget_password(entry_id: str, store=None) -> bool:
    """Delete a set's password from the credential store; False when it didn't. (Worker thread.)"""
    return _store(store).forget(account(entry_id))


def password(entry: dict, store=None) -> str | None:
    """The set's password from the credential store; None when it has none (removed there by hand,
    say). (Worker thread.)"""
    return _store(store).load(account(entry["id"]))
