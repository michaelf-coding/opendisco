"""Saved logins: labelled username and password sets the login windows offer in their Saved login
list, set up in Settings. One of them can be the default, which fills the login fields of a device
with no login of its own remembered.

settings.json keeps each set's label and username ("saved_logins") and which is the default
("default_login"); the password goes only to the operating system's credential store, through
credstore, filed under "login:<id>". No widgets here: the GUI calls these, and tests can too.
"""
from __future__ import annotations

import re
import secrets

from opendisco import credstore
from opendisco.i18n import _

KEY = "saved_logins"  # settings.json: [{"id": ..., "label": ..., "user": ...}, ...]
DEFAULT_KEY = "default_login"  # settings.json: the default set's id, or absent
LABEL_LIMIT = 60
ID = re.compile(r"[0-9a-z]{1,32}")  # what an id may be (token_hex makes them): it goes into the store's account name


def account(entry: dict) -> str:
    """Where credstore files the set's password: never a MAC address, so never a device's login."""
    return f"login:{entry['id']}"


def entries(settings: dict) -> list:
    """The saved sets, in the order they were added; damaged ones (edited by hand) left out."""
    found = settings.get(KEY)
    if not isinstance(found, list):
        return []
    return [e for e in found if isinstance(e, dict) and isinstance(e.get("id"), str) and ID.fullmatch(e["id"])
            and isinstance(e.get("label"), str) and isinstance(e.get("user"), str)]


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
    return ""


def save(settings: dict, label: str, user: str, password: str | None, make_default: bool,
         entry_id: str | None = None, store=None) -> dict | None:
    """Add a set (entry_id None) or change one. password None keeps the one stored. Returns the
    set, or None when the credential store didn't take the password (and nothing was changed). The
    caller checks problem() first and saves settings.json afterwards. It can wait on the credential
    store (up to a minute, to be unlocked): call it from a worker thread."""
    store = store or credstore
    entry = find(settings, entry_id)
    new = entry is None
    if new:
        entry = {"id": secrets.token_hex(8)}
    if password is not None and not store.save(account(entry), user.strip(), password):
        return None
    entry.update(label=label.strip(), user=user.strip())
    if new:
        settings[KEY] = entries(settings) + [entry]
    if make_default:
        settings[DEFAULT_KEY] = entry["id"]
    elif is_default(settings, entry):
        settings.pop(DEFAULT_KEY, None)
    return entry


def remove(settings: dict, entry_id: str, store=None) -> bool:
    """Forget a set, its password too. False when there was no such set. (Worker thread, as save.)"""
    store = store or credstore
    entry = find(settings, entry_id)
    if entry is None:
        return False
    store.forget(account(entry))
    settings[KEY] = [e for e in entries(settings) if e["id"] != entry_id]
    if settings.get(DEFAULT_KEY) == entry_id:
        settings.pop(DEFAULT_KEY, None)
    return True


def password(entry: dict, store=None) -> str | None:
    """The set's password from the credential store; None when it has none (removed there by hand,
    say). (Worker thread, as save.)"""
    return (store or credstore).load(account(entry))
