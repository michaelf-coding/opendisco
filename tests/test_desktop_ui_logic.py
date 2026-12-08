"""Headless stubbed-Toga tests for desktop UI logic: app.py, devicegui.py, devicepage.py, mainview.py
(#54-#59, #62, #64, #66, #68, #78, #83-#85, #87, #88, #90).

Installs minimal Toga/Travertino stubs ONLY for the lifetime of this test module's classes
and removes them cleanly on teardown so Toga-skipping tests in other modules stay unaffected.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import importlib
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from opendisco import core, devicepage, mainview  # noqa: E402


def _build_toga_stubs() -> dict[str, types.ModuleType]:
    toga = types.ModuleType("toga")
    toga.__path__ = []

    class _Widget:
        def __init__(self, *args, **kwargs):
            self.args = args
            for k, v in kwargs.items():
                setattr(self, k, v)
            self.text = args[0] if args and isinstance(args[0], str) else kwargs.get("text", "")
            self.value = kwargs.get("value", "")
            self.enabled = kwargs.get("enabled", True)
            self.children = list(kwargs.get("children", []))
            self.style = kwargs.get("style", types.SimpleNamespace())
            self.title = kwargs.get("title", "")
            self.closed = False
            self.on_close = kwargs.get("on_close", None)
            self.dialog_result = True
            self.dialogs = []

        def add(self, *children):
            self.children.extend(children)

        def remove(self, child):
            if child in self.children:
                self.children.remove(child)

        def show(self):
            pass

        def close(self):
            self.closed = True
            if callable(self.on_close):
                self.on_close(self)

        async def dialog(self, dlg):
            self.dialogs.append(dlg)
            return self.dialog_result

        def scroll_to_bottom(self):
            pass

        def focus(self):
            pass

    for name in (
        "App", "Box", "Button", "Label", "Switch", "Selection", "TextInput",
        "PasswordInput", "MultilineTextInput", "ScrollContainer", "Table", "WebView",
        "Divider", "OptionContainer", "MainWindow", "Window", "ImageView", "Icon",
        "Image", "Command", "Group", "InfoDialog", "ErrorDialog", "ConfirmDialog",
        "QuestionDialog", "SaveFileDialog", "OpenFileDialog", "ProgressBar",
    ):
        setattr(toga, name, type(name, (_Widget,), {}))

    toga.platform = types.SimpleNamespace(current_platform="linux")
    style = types.ModuleType("toga.style")
    style.__path__ = []
    style.Pack = lambda **kw: types.SimpleNamespace(**kw)
    pack = types.ModuleType("toga.style.pack")
    for c in ("COLUMN", "ROW", "CENTER", "LEFT", "RIGHT", "BOLD", "NORMAL", "NONE", "ITALIC"):
        setattr(pack, c, c)
    sources = types.ModuleType("toga.sources")
    sources.AccessorColumn = lambda *a, **kw: (a, kw)
    colors = types.ModuleType("toga.colors")
    colors.rgb = lambda *a: a
    colors.rgba = lambda *a: a
    trav = types.ModuleType("travertino")
    trav.__path__ = []
    trav_size = types.ModuleType("travertino.size")
    trav_size.at_least = lambda x: x
    toga.style = style
    return {
        "toga": toga,
        "toga.style": style,
        "toga.style.pack": pack,
        "toga.sources": sources,
        "toga.colors": colors,
        "travertino": trav,
        "travertino.size": trav_size,
    }


_ISOLATED_OPENDISCO_MODS = (
    "opendisco.app",
    "opendisco.devicegui",
    "opendisco.phone",
    "opendisco.phone_ios",
    "opendisco.phone_android",
    "opendisco.phonetools",
)


def _is_isolated_module(name: str) -> bool:
    return (
        name == "toga"
        or name.startswith("toga.")
        or name == "travertino"
        or name.startswith("travertino.")
        or name in _ISOLATED_OPENDISCO_MODS
    )


class TestMainViewAndDevicePagePureLogic(unittest.TestCase):
    def test_mainview_issue_level_and_dot_level_for_factory_login(self):
        self.assertEqual(mainview.issue_level(("warn", "FACTORY-LOGIN", "desc")), "error")
        self.assertEqual(mainview.issue_level(("error", "FACTORY-LOGIN", "desc")), "error")
        self.assertEqual(mainview.issue_level(("warn", "CVE", "desc")), "error")
        self.assertEqual(mainview.issue_level(("warn", "DEFAULT", "desc")), "warn")

        d = core.Device(key="24:a4:3c:11:22:33", mac="24:a4:3c:11:22:33", ips=["192.168.1.20"])
        d.issues = [("warn", "FACTORY-LOGIN", "Takes factory login")]
        self.assertEqual(mainview.dot_level(d), "error")

    def test_devicepage_pane_pump_exception_isolation_and_idle_backoff(self):
        pane = devicepage.Pane.__new__(devicepage.Pane)
        pane.dead = False
        pane.ready = True
        pane.since = 0.0
        pane.wanted = {"key": "dev-1"}
        pane.showing = lambda: True
        pane._lost_called = 0
        pane._ticks = 0
        pane._said_calls = 0
        pane._idle_polls = 0
        logs = []
        pane.log = logs.append
        pane.web = types.SimpleNamespace()

        def bad_said(action, arg, extra):
            pane._said_calls += 1
            raise RuntimeError("said callback boom")

        def bad_tick():
            pane._ticks += 1
            raise RuntimeError("tick callback boom")

        def fake_lost(reason=""):
            pane._lost_called += 1

        pane.said = bad_said
        pane.on_tick = bad_tick
        pane._lost = fake_lost
        pane._pending = []

        poll_responses = [json.dumps([["click", "id1", "extra"]])] + ["[]"] * 25
        idx = [0]

        async def fake_ask(js):
            i = idx[0]
            idx[0] += 1
            if i < len(poll_responses):
                return poll_responses[i]
            return "[]"

        pane._ask = fake_ask
        sleeps = []

        async def fake_sleep(delay):
            sleeps.append(delay)
            if len(sleeps) >= 24:
                pane.dead = True

        with mock.patch.object(devicepage.asyncio, "sleep", side_effect=fake_sleep):
            asyncio.run(pane._pump())

        # Callback errors MUST be logged without calling _lost() or killing the loop
        self.assertEqual(pane._lost_called, 0)
        self.assertEqual(pane._said_calls, 1)
        self.assertGreaterEqual(pane._ticks, 1)
        self.assertTrue(any("said callback boom" in m for m in logs))
        self.assertTrue(any("tick callback boom" in m for m in logs))
        # Idle backoff ramps from POLL to POLL_IDLE (0.30s) after >=20 empty polls
        self.assertIn(devicepage.POLL_IDLE, sleeps)


class TestStubbedDesktopAppAndDeviceGui(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._before_keys = set(sys.modules)
        cls._saved_modules = {
            name: mod for name, mod in list(sys.modules.items()) if _is_isolated_module(name)
        }
        pkg = sys.modules.get("opendisco")
        cls._saved_pkg_attrs = {}
        for mod_name in _ISOLATED_OPENDISCO_MODS:
            attr = mod_name.rsplit(".", 1)[1]
            if pkg is not None and hasattr(pkg, attr):
                cls._saved_pkg_attrs[attr] = getattr(pkg, attr)
                delattr(pkg, attr)
        for name in list(cls._saved_modules):
            sys.modules.pop(name, None)

        stubs = _build_toga_stubs()
        sys.modules.update(stubs)
        cls.toga = sys.modules["toga"]
        cls.app_mod = importlib.import_module("opendisco.app")
        cls.dg_mod = importlib.import_module("opendisco.devicegui")

    @classmethod
    def tearDownClass(cls):
        for name in list(sys.modules):
            if name not in cls._before_keys or _is_isolated_module(name):
                sys.modules.pop(name, None)
        pkg = sys.modules.get("opendisco")
        if pkg is not None:
            for mod_name in _ISOLATED_OPENDISCO_MODS:
                attr = mod_name.rsplit(".", 1)[1]
                if attr in cls._saved_pkg_attrs:
                    setattr(pkg, attr, cls._saved_pkg_attrs[attr])
                elif hasattr(pkg, attr):
                    delattr(pkg, attr)
        for name, mod in cls._saved_modules.items():
            sys.modules[name] = mod

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_safe_export_path_rejects_traversal_and_symlinks(self):
        fn = self.app_mod._safe_export_path
        ok = fn(self.tmp, "report.html")
        self.assertEqual(ok, (self.tmp / "report.html").resolve())

        for bad in ("", ".", "..", "../escape.txt", "sub/file.txt", r"sub\file.txt", "a\x00b"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                fn(self.tmp, bad)

        # Symlink pointing outside folder MUST be rejected
        outside = self.tmp.parent / "outside_target.txt"
        link = self.tmp / "sneaky.txt"
        link.symlink_to(outside)
        with self.assertRaises(ValueError):
            fn(self.tmp, "sneaky.txt")

    def test_save_to_downloads_chunked_streaming_and_mediastore_rollback(self):
        app_inst = self.app_mod.OpenDiscoApp.__new__(self.app_mod.OpenDiscoApp)
        src_file = self.tmp / "big_export.zip"
        payload = b"ABCD1234" * 40000  # 320 KB (> 256 KiB chunk size)
        src_file.write_bytes(payload)

        written_chunks = []
        deleted_uris = []

        class _FakeOutStream:
            def __init__(self, fail_on_chunk=None):
                self.fail_on_chunk = fail_on_chunk
                self.calls = 0
                self.closed = False

            def write(self, data):
                self.calls += 1
                if self.fail_on_chunk and self.calls == self.fail_on_chunk:
                    raise OSError("disk full")
                written_chunks.append(bytes(data))

            def flush(self):
                pass

            def close(self):
                self.closed = True

        class _FakeResolver:
            def __init__(self, uri="content://media/1", stream=None):
                self._uri = uri
                self._stream = stream

            def insert(self, collection, values):
                return self._uri

            def openOutputStream(self, uri):
                return self._stream

            def delete(self, uri, where, args):
                deleted_uris.append(uri)

        class _FakeContentValues:
            def __init__(self):
                self.vals = {}

            def put(self, k, v):
                self.vals[k] = v

        def make_android_mocks(resolver):
            java = types.ModuleType("java")
            java.jclass = lambda name: {
                "android.os.Build$VERSION": types.SimpleNamespace(SDK_INT=33),
                "android.content.ContentValues": _FakeContentValues,
                "android.provider.MediaStore$Downloads": types.SimpleNamespace(EXTERNAL_CONTENT_URI="content://downloads"),
                "android.provider.MediaStore$MediaColumns": types.SimpleNamespace(
                    DISPLAY_NAME="_display_name", MIME_TYPE="mime_type", RELATIVE_PATH="relative_path"
                ),
                "android.os.Environment": types.SimpleNamespace(DIRECTORY_DOWNLOADS="Download"),
            }[name]
            app_ctx = types.SimpleNamespace(getContentResolver=lambda: resolver)
            app_inst._impl = types.SimpleNamespace(
                native=types.SimpleNamespace(
                    getApplicationContext=lambda: app_ctx,
                    getContentResolver=lambda: resolver,
                )
            )
            return {"java": java}

        # 1. Happy path: 320 KB streamed in multiple chunks (256 KiB + 64 KiB)
        stream_ok = _FakeOutStream()
        with mock.patch.dict(sys.modules, make_android_mocks(_FakeResolver(stream=stream_ok))):
            res = app_inst._save_to_downloads("export.zip", src_file)
        self.assertIn("export.zip", res)
        self.assertGreaterEqual(len(written_chunks), 2)
        self.assertEqual(b"".join(written_chunks), payload)
        self.assertTrue(stream_ok.closed)
        self.assertEqual(deleted_uris, [])

        # 2. Failure mid-stream deletes incomplete MediaStore row
        stream_fail = _FakeOutStream(fail_on_chunk=2)
        with mock.patch.dict(sys.modules, make_android_mocks(_FakeResolver(uri="content://media/99", stream=stream_fail))):
            with self.assertRaises(OSError):
                app_inst._save_to_downloads("export.zip", src_file)
        self.assertEqual(deleted_uris, ["content://media/99"])

        # 3. uri is None raises OSError
        with mock.patch.dict(sys.modules, make_android_mocks(_FakeResolver(uri=None, stream=None))):
            with self.assertRaises(OSError):
                app_inst._save_to_downloads("export.zip", src_file)

    def test_load_settings_corrupt_utf8_and_atomic_save_settings(self):
        app_inst = self.app_mod.OpenDiscoApp.__new__(self.app_mod.OpenDiscoApp)
        app_inst.settings_path = self.tmp / "settings.json"
        app_inst.settings_path.write_bytes(b"\xff\xfe\x00\x80corrupt")
        app_inst.demo = None

        loaded = app_inst._load_settings()
        self.assertEqual(loaded, {})
        self.assertTrue((self.tmp / "settings.json.unreadable").is_file())

        # Atomic _save_settings writes valid JSON with zero leftover temp files
        app_inst.settings = {"check_default_login": True}
        app_inst._save_settings()
        self.assertEqual(json.loads(app_inst.settings_path.read_text()), {"check_default_login": True})
        self.assertEqual(list(self.tmp.glob("*.tmp")), [])

    def test_save_settings_thread_safe_under_concurrent_factory_logins_mutation(self):
        import threading

        app_inst = self.app_mod.OpenDiscoApp.__new__(self.app_mod.OpenDiscoApp)
        app_inst.settings_path = self.tmp / "settings.json"
        app_inst.demo = None

        with core.FACTORY_LOGINS_LOCK:
            saved_fact = dict(core.FACTORY_LOGINS_FOUND)
            core.FACTORY_LOGINS_FOUND.clear()
        try:
            # Alias settings["factory_logins"] to core.FACTORY_LOGINS_FOUND just like OpenDiscoApp.startup()
            app_inst.settings = {"factory_logins": core.FACTORY_LOGINS_FOUND, "check_default_login": True}
            stop = threading.Event()
            errors = []

            def mutator():
                i = 0
                while not stop.is_set():
                    mac = f"24:a4:3c:00:{(i >> 8) & 0xff:02x}:{i & 0xff:02x}"
                    with core.FACTORY_LOGINS_LOCK:
                        core.FACTORY_LOGINS_FOUND[mac] = ["ubnt", "ubnt"]
                        if len(core.FACTORY_LOGINS_FOUND) > 32:
                            oldest = next(iter(core.FACTORY_LOGINS_FOUND))
                            core.FACTORY_LOGINS_FOUND.pop(oldest, None)
                    i += 1

            t = threading.Thread(target=mutator, daemon=True)
            t.start()
            try:
                for _ in range(150):
                    try:
                        app_inst._save_settings()
                    except Exception as exc:
                        errors.append(exc)
            finally:
                stop.set()
                t.join(timeout=2.0)

            self.assertEqual(errors, [], f"Concurrent _save_settings() raised errors: {errors}")
            parsed = json.loads(app_inst.settings_path.read_text(encoding="utf-8"))
            self.assertIn("factory_logins", parsed)
            self.assertIsInstance(parsed["factory_logins"], dict)
        finally:
            with core.FACTORY_LOGINS_LOCK:
                core.FACTORY_LOGINS_FOUND.clear()
                core.FACTORY_LOGINS_FOUND.update(saved_fact)

    def test_selected_saved_login_entries_for_recheck_when_check_default_login_off(self):
        app_inst = self.app_mod.OpenDiscoApp.__new__(self.app_mod.OpenDiscoApp)
        entry = {"id": "ent1", "label": "Tower", "user": "netops", "port": 22}
        app_inst.settings = {"saved_logins": [entry]}
        app_inst.check_default_login = types.SimpleNamespace(value=False)
        app_inst.use_credentials = types.SimpleNamespace(value=True, enabled=False)
        app_inst.saved_login_selection = types.SimpleNamespace(value=types.SimpleNamespace(id="ent1"))

        # Scan-time check_default_login OFF -> scan ignores saved login, but manual Recheck still uses it
        self.assertEqual(app_inst._selected_saved_login_entries(for_recheck=False), [])
        self.assertEqual(app_inst._selected_saved_login_entries(for_recheck=True), [entry])

        # With use_credentials unchecked -> neither scan nor recheck uses it
        app_inst.use_credentials.value = False
        self.assertEqual(app_inst._selected_saved_login_entries(for_recheck=False), [])
        self.assertEqual(app_inst._selected_saved_login_entries(for_recheck=True), [])

        # With check_default_login ON and use_credentials enabled & checked -> both return [entry]
        app_inst.check_default_login.value = True
        app_inst.use_credentials.value = True
        app_inst.use_credentials.enabled = True
        self.assertEqual(app_inst._selected_saved_login_entries(for_recheck=False), [entry])
        self.assertEqual(app_inst._selected_saved_login_entries(for_recheck=True), [entry])

    def test_append_log_200kb_cap_full_log_and_cancel_dialogs_set(self):
        class _FakeHandle:
            def __init__(self, delay, cb):
                self.delay = delay
                self.cb = cb
                self.cancelled = False

            def cancel(self):
                self.cancelled = True

        class _FakeLoop:
            def __init__(self):
                self.scheduled = []

            def is_running(self):
                return True

            def call_later(self, delay, cb):
                h = _FakeHandle(delay, cb)
                self.scheduled.append(h)
                return h

        fake_loop = _FakeLoop()
        scroll_calls = []
        app_inst = self.app_mod.OpenDiscoApp.__new__(self.app_mod.OpenDiscoApp)
        app_inst.log = types.SimpleNamespace(value="", scroll_to_bottom=lambda: scroll_calls.append(1))
        app_inst.status = types.SimpleNamespace(text="")
        app_inst.loop = fake_loop
        app_inst._log_full = []
        app_inst._log_pending = []
        app_inst._log_flush_handle = None
        app_inst._cancel_dialogs = set()

        # First line writes immediately and schedules _flush_log via call_later
        line = "X" * 1000
        app_inst._append_log(f"0000 {line}")
        self.assertIsNotNone(app_inst._log_flush_handle)
        self.assertEqual(len(fake_loop.scheduled), 1)
        self.assertEqual(app_inst._log_pending, [])
        self.assertIn("0000 ", app_inst.log.value)

        # Subsequent lines buffer in _log_pending until _flush_log() fires
        for i in range(1, 260):
            app_inst._append_log(f"{i:04d} {line}")
        self.assertEqual(len(fake_loop.scheduled), 1)
        self.assertEqual(len(app_inst._log_pending), 259)
        self.assertNotIn("0259 ", app_inst.log.value)

        # Fire scheduled _flush_log callback: pending batch flushes, display capped at <= LOG_KEEP
        fake_loop.scheduled[0].cb()
        self.assertIsNone(app_inst._log_flush_handle)
        self.assertEqual(app_inst._log_pending, [])
        self.assertLessEqual(len(app_inst.log.value), self.app_mod.LOG_KEEP + 2000)
        self.assertIn("0259 ", app_inst.log.value)

        # Append one more buffered line and confirm _full_log() flushes and retains all 261 lines
        app_inst._append_log("0260 tail")
        app_inst._append_log("0261 buffered-tail")
        self.assertEqual(len(app_inst._log_pending), 1)
        full = app_inst._full_log()
        self.assertEqual(app_inst._log_pending, [])
        self.assertGreater(len(full), 250_000)
        self.assertIn("0000 ", full)
        self.assertIn("0259 ", full)
        self.assertIn("0261 buffered-tail", full)

        # _cancel_dialogs supports multiple concurrent dialogs
        cancelled = []
        cb1 = lambda: cancelled.append(1)  # noqa: E731
        cb2 = lambda: cancelled.append(2)  # noqa: E731
        app_inst.register_dialog_cancel(cb1)
        app_inst.register_dialog_cancel(cb2)
        self.assertEqual(len(app_inst._cancel_dialogs), 2)
        for cb in list(app_inst._cancel_dialogs):
            cb()
        app_inst.unregister_dialog_cancel(cb1)
        app_inst.unregister_dialog_cancel(cb2)
        self.assertEqual(sorted(cancelled), [1, 2])
        self.assertEqual(len(app_inst._cancel_dialogs), 0)

    def test_updatekey_stage_after_install_and_discard_on_error(self):
        """Behaviorally exercise _start_update and _update_ready for stage ordering and discard on error/cancel (#62)."""
        import threading

        def _make_app(events):
            app_inst = self.app_mod.OpenDiscoApp.__new__(self.app_mod.OpenDiscoApp)
            app_inst.running = False
            app_inst.rescanning = False
            app_inst.finding = False
            app_inst.term = None
            app_inst.kept = []
            app_inst.updating = True
            app_inst.update_cancel = None
            app_inst.caps = {"mobile": False, "platform": "linux"}
            app_inst.phone_ui = False
            app_inst.paths = types.SimpleNamespace(data=self.tmp / "data")
            app_inst.paths.data.mkdir(exist_ok=True)
            app_inst.settings = {}
            app_inst.settings_path = self.tmp / "settings.json"
            app_inst.demo = None
            app_inst.status = types.SimpleNamespace(text="")
            app_inst.main_window = self.toga.MainWindow()
            app_inst._wrap = lambda s: s
            app_inst._show_panel = lambda title, content, size, on_close=None, resizable=False: (lambda: None)
            app_inst._from_worker = lambda fn, *a: fn(*a)
            app_inst._append_log = lambda msg, status=True: None
            app_inst._update_key = lambda: b"old-key"
            app_inst.request_exit = lambda: events.append("request_exit")
            return app_inst

        release = types.SimpleNamespace(version="2.0.1", origin="forgejo", page="https://example.invalid")
        asset = types.SimpleNamespace(name="opendisco-2.0.1.tar.gz")

        # 1. Happy path: install_tarball MUST run strictly BEFORE updatekey.stage(); discard NOT called
        events_ok = []
        done_ok = threading.Event()
        app_ok = _make_app(events_ok)
        dl_dir_ok = self.tmp / "dl_ok"
        dl_dir_ok.mkdir()
        orig_ready_ok = app_ok._update_ready

        def _capture_ready_ok(*args):
            orig_ready_ok(*args)
            done_ok.set()

        app_ok._update_ready = _capture_ready_ok
        with (
            mock.patch.object(self.app_mod.update, "download_folder", return_value=dl_dir_ok),
            mock.patch.object(self.app_mod.update, "prepare", return_value=b"rotated-key"),
            mock.patch.object(self.app_mod.update, "download", return_value=dl_dir_ok / asset.name),
            mock.patch.object(
                self.app_mod.update,
                "install_tarball",
                side_effect=lambda *a: events_ok.append("install_tarball"),
            ),
            mock.patch.object(self.app_mod.update, "relaunch_command", return_value=["opendisco"]),
            mock.patch.object(self.app_mod.update, "relaunch_after_exit", side_effect=lambda *a: events_ok.append("relaunch")),
            mock.patch.object(
                self.app_mod.updatekey,
                "stage",
                side_effect=lambda data_dir, key, ver: events_ok.append(("stage", ver)),
            ),
            mock.patch.object(
                self.app_mod.updatekey,
                "discard",
                side_effect=lambda data_dir: events_ok.append("discard"),
            ),
        ):
            asyncio.run(app_ok._start_update(release, "tarball", self.tmp / "app", asset))
            self.assertTrue(done_ok.wait(timeout=3.0), "Worker thread did not finish happy-path update")

        self.assertIn("install_tarball", events_ok)
        self.assertIn(("stage", "2.0.1"), events_ok)
        self.assertLess(events_ok.index("install_tarball"), events_ok.index(("stage", "2.0.1")))
        self.assertNotIn("discard", events_ok)

        # 2. Install failure: updatekey.stage() MUST NOT run; updatekey.discard() MUST run
        events_err = []
        done_err = threading.Event()
        app_err = _make_app(events_err)
        dl_dir_err = self.tmp / "dl_err"
        dl_dir_err.mkdir()
        app_err._update_failed = lambda rel, err: events_err.append(("failed", err))
        orig_ready_err = app_err._update_ready

        def _capture_ready_err(*args):
            orig_ready_err(*args)
            done_err.set()

        app_err._update_ready = _capture_ready_err
        with (
            mock.patch.object(self.app_mod.update, "download_folder", return_value=dl_dir_err),
            mock.patch.object(self.app_mod.update, "prepare", return_value=b"rotated-key"),
            mock.patch.object(self.app_mod.update, "download", return_value=dl_dir_err / asset.name),
            mock.patch.object(
                self.app_mod.update,
                "install_tarball",
                side_effect=self.app_mod.update.UpdateError("checksum mismatch"),
            ),
            mock.patch.object(
                self.app_mod.updatekey,
                "stage",
                side_effect=lambda *a: events_err.append("stage"),
            ),
            mock.patch.object(
                self.app_mod.updatekey,
                "discard",
                side_effect=lambda *a: events_err.append("discard"),
            ),
        ):
            asyncio.run(app_err._start_update(release, "tarball", self.tmp / "app", asset))
            self.assertTrue(done_err.wait(timeout=3.0), "Worker thread did not finish error-path update")

        self.assertNotIn("stage", events_err)
        self.assertIn("discard", events_err)

        # 3. Cancelled update & Windows launch failure in _update_ready both call updatekey.discard()
        events_cancel = []
        app_cancel = _make_app(events_cancel)
        app_cancel._update_failed = lambda rel, err: events_cancel.append(("failed", err))
        with (
            mock.patch.object(self.app_mod.updatekey, "discard", side_effect=lambda *a: events_cancel.append("discard")),
            mock.patch.object(self.app_mod.update, "start_windows_update", side_effect=OSError("spawn failed")),
        ):
            app_cancel._update_ready(release, "tarball", self.tmp, None, self.tmp / "c", "cancelled", lambda: None)
            self.assertEqual(events_cancel.count("discard"), 1)
            win_dir = self.tmp / "win_fail"
            win_dir.mkdir()
            app_cancel._update_ready(release, "windows", self.tmp, win_dir / "setup.exe", win_dir, None, lambda: None)
            self.assertEqual(events_cancel.count("discard"), 2)

    def test_devicegui_busy_lock_toctou_config_editor_and_routed_ip_quoting(self):
        dg = self.dg_mod
        # 1. Atomic try_acquire_busy prevents TOCTOU race across concurrent threads
        key = "24:a4:3c:ff:00:01"
        dg.release_busy(key)
        with ThreadPoolExecutor(max_workers=8) as pool:
            wins = list(pool.map(lambda _: dg.try_acquire_busy(key, "backing up"), range(8)))
        self.assertEqual(wins.count(True), 1)
        self.assertEqual(dg.busy_snapshot().get(key), "backing up")
        dg.release_busy(key)
        self.assertIsNone(dg.get_busy(key))

        # 2. ConfigEditor close guard prevents WinForms infinite discard loop
        ed = dg.ConfigEditor.__new__(dg.ConfigEditor)
        ed.saved = "a=1\n"
        ed.box = types.SimpleNamespace(value="a=2\n")
        ed.window = types.SimpleNamespace(_demo_force_close=False, close=mock.MagicMock())
        ed._force_close = False
        ed._asking_close = False

        # Dirty window asks once (not twice on re-entry)
        scheduled = []

        def fake_create_task(coro):
            scheduled.append(coro)
            coro.close()
            return mock.MagicMock()

        with mock.patch.object(dg.asyncio, "create_task", side_effect=fake_create_task):
            self.assertFalse(ed.closing(None))
            self.assertTrue(ed._asking_close)
            self.assertFalse(ed.closing(None))
            self.assertEqual(len(scheduled), 1)

        # Force close / demo force close returns True immediately
        ed._force_close = True
        self.assertTrue(ed.closing(None))
        ed._force_close = False
        ed.window._demo_force_close = True
        self.assertTrue(ed.closing(None))

        # 3. _empty_result().diag_args is valid for core.diagnose()
        empty = dg._empty_result()
        self.assertTrue(empty.diag_args)
        core.diagnose(empty.inv, *empty.diag_args[:6])

        # 4. routed_ping rejects unusable / shell-injection IP via core._usable_ip
        app_stub = types.SimpleNamespace(status=types.SimpleNamespace(text=""))
        bad_dev = core.Device(key="bad", mac="24:a4:3c:ff:00:02", ips=["192.168.1.1; rm -rf /"])
        with mock.patch.object(dg, "ask_route", side_effect=AssertionError("Must reject invalid IP before ask_route")):
            asyncio.run(dg.routed_ping(app_stub, bad_dev))


if __name__ == "__main__":
    unittest.main()
