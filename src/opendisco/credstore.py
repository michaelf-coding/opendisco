"""Device logins kept in the operating system's own credential store, never in a file of the app's:
the macOS Keychain (through Apple's Keychain API), Windows Credential Manager (CredWrite/CredRead),
or a Secret Service keyring on Linux (through secret-tool, when it's installed). Where there's
none, available() is False and nothing is remembered.

Each device's login is filed under its MAC address, a saved login's under "login:<id>". The
password never goes on a command line, where other programs could read it from the process list:
secret-tool gets it on its standard input.

On a Mac the app files the item itself, so the Keychain lets only OpenDisco read it without asking.
Before 2.0.1 the security tool filed it, which left the tool, and so any program run as the user,
able to read the password without a prompt; such an item is moved over the first time it's used.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import time

from opendisco.i18n import _

SERVICE = "com.michaelfroehlke.opendisco.device-login"
LABEL = "OpenDisco device login"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_available = None
_available_retry_at = 0.0
_LINUX_RETRY_TTL = 15.0


def store_name() -> str:
    """What the store is called, for the Remember checkbox (in the app's language)."""
    if sys.platform == "darwin":
        return _("the macOS Keychain")
    if sys.platform == "win32":
        return _("Windows Credential Manager")
    return _("the desktop keyring")  # GNOME Keyring or KWallet, through the Secret Service


def available() -> bool:
    global _available, _available_retry_at
    if sys.platform.startswith("linux"):
        if _available is True:
            return True
        if _available is False and time.monotonic() < _available_retry_at:
            return False
        try:
            ok = _secret_service_answers()
        except Exception:
            ok = False
        _available = ok
        _available_retry_at = 0.0 if ok else time.monotonic() + _LINUX_RETRY_TTL
        return ok
    if _available is None:
        try:
            if sys.platform == "darwin":
                _available = _mac_api() is not None
            elif sys.platform == "win32":
                import ctypes
                _available = hasattr(ctypes, "windll") and hasattr(ctypes.windll.advapi32, "CredWriteW")
            else:
                _available = False
        except Exception:
            _available = False
    return _available


def save(mac: str, user: str, password: str) -> bool:
    try:
        if sys.platform == "darwin":
            return _mac_save(_account(mac), password)
        if sys.platform == "win32":
            return _win_write(mac, user, password)
        return _run(["secret-tool", "store", f"--label={LABEL} {_account(mac)}", "service", SERVICE,
                     "account", _account(mac)], password).returncode == 0
    except (OSError, subprocess.SubprocessError, ValueError):
        return False


def load(mac: str) -> str | None:
    try:
        if sys.platform == "darwin":
            return _mac_load(_account(mac))
        if sys.platform == "win32":
            return _win_read(mac)
        r = _run(["secret-tool", "lookup", "service", SERVICE, "account", _account(mac)])
        return r.stdout if r.returncode == 0 and r.stdout else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def forget(mac: str) -> bool:
    try:
        if sys.platform == "darwin":
            return _mac_forget(_account(mac))
        if sys.platform == "win32":
            return _win_delete(mac)
        return _run(["secret-tool", "clear", "service", SERVICE, "account", _account(mac)]).returncode == 0
    except (OSError, subprocess.SubprocessError, ValueError):
        return False


def _account(mac: str) -> str:
    """The name the login is filed under: a MAC address, or a saved login's "login:<id>". Nothing
    else gets through, since it goes into the store's own names and, for an item filed before
    2.0.1, onto the security tool's command line."""
    account = mac.lower()
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|login:[0-9a-z]{1,32}", account):
        raise ValueError("not a credential account name")
    return account


def _run(argv, stdin: str | None = None, timeout: float = 60):
    """Up to a minute: the store may ask to be unlocked first."""
    return subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout,
                          creationflags=_NO_WINDOW)


def _secret_service_answers() -> bool:
    """secret-tool is installed and a Secret Service runs in this session: looking up an item that
    doesn't exist fails quietly, while no D-Bus session or no keyring daemon fails with an error."""
    if not shutil.which("secret-tool"):
        return False
    try:
        r = _run(["secret-tool", "lookup", "service", SERVICE, "account", "-"], timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode in (0, 1) and not r.stderr.strip()


# ---------------------------------------------------------------------------
# Windows Credential Manager
# ---------------------------------------------------------------------------

CRED_TYPE_GENERIC = 1
CRED_PERSIST_LOCAL_MACHINE = 2


def _win_target(mac: str) -> str:
    return f"OpenDisco/device/{_account(mac)}"


def _win_api():
    import ctypes
    from ctypes import wintypes

    class FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class CREDENTIALW(ctypes.Structure):
        _fields_ = [("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR),
                    ("Comment", wintypes.LPWSTR), ("LastWritten", FILETIME),
                    ("CredentialBlobSize", wintypes.DWORD), ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                    ("Persist", wintypes.DWORD), ("AttributeCount", wintypes.DWORD),
                    ("Attributes", ctypes.c_void_p), ("TargetAlias", wintypes.LPWSTR),
                    ("UserName", wintypes.LPWSTR)]

    api = ctypes.WinDLL("advapi32", use_last_error=True)
    api.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIALW), wintypes.DWORD]
    api.CredWriteW.restype = wintypes.BOOL
    api.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                              ctypes.POINTER(ctypes.POINTER(CREDENTIALW))]
    api.CredReadW.restype = wintypes.BOOL
    api.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    api.CredDeleteW.restype = wintypes.BOOL
    api.CredFree.argtypes = [ctypes.c_void_p]
    api.CredFree.restype = None
    return ctypes, api, CREDENTIALW


def _win_write(mac: str, user: str, password: str) -> bool:
    ctypes, api, CREDENTIALW = _win_api()
    blob = password.encode("utf-16-le")
    buffer = (ctypes.c_ubyte * len(blob)).from_buffer_copy(blob) if blob else None
    cred = CREDENTIALW()
    cred.Type, cred.Persist = CRED_TYPE_GENERIC, CRED_PERSIST_LOCAL_MACHINE
    cred.TargetName, cred.UserName, cred.Comment = _win_target(mac), user, LABEL
    cred.CredentialBlobSize = len(blob)
    cred.CredentialBlob = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)) if buffer else None
    return bool(api.CredWriteW(ctypes.byref(cred), 0))


def _win_read(mac: str) -> str | None:
    ctypes, api, CREDENTIALW = _win_api()
    found = ctypes.POINTER(CREDENTIALW)()
    if not api.CredReadW(_win_target(mac), CRED_TYPE_GENERIC, 0, ctypes.byref(found)):
        return None
    try:
        cred = found.contents
        if not cred.CredentialBlobSize:
            return ""
        return ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize).decode("utf-16-le")
    finally:
        api.CredFree(found)


def _win_delete(mac: str) -> bool:
    ctypes, api, _ = _win_api()
    return bool(api.CredDeleteW(_win_target(mac), CRED_TYPE_GENERIC, 0))


# ---------------------------------------------------------------------------
# macOS Keychain, through Security.framework
# ---------------------------------------------------------------------------
# An item SecItemAdd files trusts the program that filed it: OpenDisco (by its code signature), or
# the Python running it from source. Any other program that asks for the password makes the
# Keychain ask the user first. An item the security tool filed (OpenDisco before 2.0.1) trusts the
# tool instead, so it's read and removed with the tool, then filed again here; the app's own items
# carry _MAC_MARK in their generic attribute, which tells the two apart without reading a password.

_MAC_MARK = b"opendisco"
_ERR_NOT_FOUND = -25300
_mac = None


class _MacAPI:
    UTF8 = 0x08000100

    def __init__(self):
        import ctypes
        c = self.ctypes = ctypes
        cf = self.cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        sec = self.sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
        vp = c.c_void_p
        for name, args, result in (
                ("CFStringCreateWithCString", [vp, c.c_char_p, c.c_uint32], vp),
                ("CFDataCreate", [vp, c.c_char_p, c.c_long], vp),
                ("CFDataGetLength", [vp], c.c_long),
                ("CFDataGetBytePtr", [vp], vp),
                ("CFDictionaryCreate", [vp, c.POINTER(vp), c.POINTER(vp), c.c_long, vp, vp], vp),
                ("CFDictionaryGetValue", [vp, vp], vp),
                ("CFRelease", [vp], None)):
            fn = getattr(cf, name)
            fn.argtypes, fn.restype = args, result
        for name, args in (("SecItemAdd", [vp, vp]), ("SecItemCopyMatching", [vp, c.POINTER(vp)]),
                           ("SecItemUpdate", [vp, vp]), ("SecItemDelete", [vp])):
            fn = getattr(sec, name)
            fn.argtypes, fn.restype = args, c.c_int32
        self.key_callbacks = c.addressof(c.c_byte.in_dll(cf, "kCFTypeDictionaryKeyCallBacks"))
        self.value_callbacks = c.addressof(c.c_byte.in_dll(cf, "kCFTypeDictionaryValueCallBacks"))
        self.true = vp.in_dll(cf, "kCFBooleanTrue").value
        self.k = {name: vp.in_dll(sec, "kSec" + name).value for name in (
            "Class", "ClassGenericPassword", "AttrService", "AttrAccount", "AttrLabel", "AttrGeneric",
            "ValueData", "ReturnData", "ReturnAttributes", "MatchLimit", "MatchLimitOne")}

    def _cf(self, value, made: list):
        """A CoreFoundation value for a str or bytes (kept in made, to be released), or as it is."""
        if isinstance(value, str):
            value = self.cf.CFStringCreateWithCString(None, value.encode("utf-8"), self.UTF8)
        elif isinstance(value, bytes):
            value = self.cf.CFDataCreate(None, value, len(value))
        else:
            return value
        if not value:
            raise ValueError("CoreFoundation refused a value")
        made.append(value)
        return value

    def call(self, fn, *pairs_lists, out=False):
        """Calls fn with a dictionary for each list of (kSec name, value) pairs (None stays None);
        with out, also a place for the result, returned (owned by the caller) after the status."""
        c, made = self.ctypes, []
        try:
            dicts = []
            for pairs in pairs_lists:
                if pairs is None:
                    dicts.append(None)
                    continue
                keys = (c.c_void_p * len(pairs))(*(self.k[key] for key, value in pairs))
                values = (c.c_void_p * len(pairs))(*(self._cf(value, made) for key, value in pairs))
                d = self.cf.CFDictionaryCreate(None, keys, values, len(pairs),
                                               self.key_callbacks, self.value_callbacks)
                if not d:
                    raise ValueError("CoreFoundation refused a dictionary")
                made.append(d)
                dicts.append(d)
            if not out:
                return getattr(self.sec, fn)(*dicts)
            result = c.c_void_p()
            status = getattr(self.sec, fn)(*dicts, c.byref(result))
            return status, result.value
        finally:
            for value in made:
                self.cf.CFRelease(value)

    def data(self, ref) -> bytes | None:
        if not ref:
            return None
        return self.ctypes.string_at(self.cf.CFDataGetBytePtr(ref), self.cf.CFDataGetLength(ref))


def _mac_api() -> _MacAPI | None:
    global _mac
    if _mac is None:
        try:
            _mac = _MacAPI()
        except (OSError, AttributeError, ValueError):
            _mac = False
    return _mac or None


def _mac_item(account: str) -> list:
    return [("Class", _mac_api().k["ClassGenericPassword"]), ("AttrService", SERVICE), ("AttrAccount", account)]


def _mac_owner(account: str) -> str | None:
    """"app" for an item OpenDisco filed itself, "tool" for one the security tool filed, None for
    none. Only the item's attributes are read, which never needs the Keychain's permission."""
    api = _mac_api()
    status, found = api.call("SecItemCopyMatching", _mac_item(account) + [
        ("ReturnAttributes", api.true), ("MatchLimit", api.k["MatchLimitOne"])], out=True)
    if status == _ERR_NOT_FOUND:
        return None
    if status:
        raise OSError(f"Keychain error {status}")
    try:
        mark = api.data(api.cf.CFDictionaryGetValue(found, api.k["AttrGeneric"]))
    finally:
        api.cf.CFRelease(found)
    return "app" if mark == _MAC_MARK else "tool"


def _mac_add(account: str, password: str) -> bool:
    api = _mac_api()
    return api.call("SecItemAdd", _mac_item(account) + [
        ("AttrLabel", LABEL), ("AttrGeneric", _MAC_MARK), ("ValueData", password.encode("utf-8"))], None) == 0


def _mac_save(account: str, password: str) -> bool:
    owner = _mac_owner(account)
    if owner == "app":
        api = _mac_api()
        return api.call("SecItemUpdate", _mac_item(account), [("ValueData", password.encode("utf-8"))]) == 0
    if owner == "tool" and not _tool_forget(account):
        return False
    return _mac_add(account, password)


def _mac_load(account: str) -> str | None:
    owner = _mac_owner(account)
    if owner is None:
        return None
    if owner == "tool":
        return _mac_take_over(account)
    api = _mac_api()
    status, found = api.call("SecItemCopyMatching", _mac_item(account) + [
        ("ReturnData", api.true), ("MatchLimit", api.k["MatchLimitOne"])], out=True)
    if status:
        return None  # not found, or the user said no when the Keychain asked
    try:
        return api.data(found).decode("utf-8", "replace")
    finally:
        api.cf.CFRelease(found)


def _mac_forget(account: str) -> bool:
    owner = _mac_owner(account)
    if owner == "tool":
        return _tool_forget(account)
    return owner == "app" and _mac_api().call("SecItemDelete", _mac_item(account)) == 0


def _mac_take_over(account: str) -> str | None:
    """Moves an item the security tool filed over to one the app files, and gives its password.
    Should filing it again fail, the tool files it back as it was, so nothing is lost."""
    password = _tool_read(account)
    if password is None or not _tool_forget(account):
        return password
    if not _mac_add(account, password):
        _tool_write(account, password)
    return password


def _tool_read(account: str) -> str | None:
    r = _run(["security", "find-generic-password", "-a", account, "-s", SERVICE, "-g"])
    if r.returncode:
        return None
    # "password: "text"" or, when it has quotes, backslashes or non-ASCII letters,
    # "password: 0x<hex>  "<escaped>"".
    line = next((l for l in r.stderr.splitlines() if l.startswith("password: ")), "")
    m = re.match(r'password: 0x([0-9A-Fa-f]*)', line)
    if m:
        return bytes.fromhex(m.group(1)).decode("utf-8", "replace")
    m = re.match(r'password: "(.*)"$', line)
    return m.group(1) if m else None


def _tool_forget(account: str) -> bool:
    return _run(["security", "delete-generic-password", "-a", account, "-s", SERVICE]).returncode == 0


def _tool_write(account: str, password: str) -> bool:
    command = (f'add-generic-password -U -a "{account}" -s "{SERVICE}" -l "{LABEL}" '
               f'-X {password.encode("utf-8").hex()}\n')
    return _run(["security", "-i"], command).returncode == 0
