"""Headless stubbed tests for mobile UI logic: phone.py, phone_ios.py, phone_android.py, phonetools.py
(#56, #58, #64, #68, #85, #87, #88, #89, #90).

Installs minimal Toga/Travertino stubs ONLY for the lifetime of this test module's classes
and removes them cleanly on teardown so Toga-skipping tests in other modules stay unaffected.
"""

from __future__ import annotations

import asyncio
import gc
import importlib
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from opendisco import core, credprobe, devicetools, i18n, util  # noqa: E402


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
            self.content = kwargs.get("content", None)
            self.style = kwargs.get("style", types.SimpleNamespace())
            self._impl = types.SimpleNamespace(native=types.SimpleNamespace())
            self.scrolled = 0

        def add(self, *children):
            self.children.extend(children)

        def insert(self, index, child):
            self.children.insert(index, child)

        def remove(self, child):
            if child in self.children:
                self.children.remove(child)

        def scroll_to_bottom(self):
            self.scrolled += 1

        def focus(self):
            pass

    for name in (
        "App", "Box", "Button", "Label", "Switch", "Selection", "TextInput",
        "PasswordInput", "MultilineTextInput", "ScrollContainer", "Table", "WebView",
        "Divider", "OptionContainer", "MainWindow", "Window", "ImageView", "Icon",
        "Image", "Command", "Group", "InfoDialog", "ErrorDialog", "ConfirmDialog",
        "QuestionDialog", "SaveFileDialog", "OpenFileDialog",
    ):
        setattr(toga, name, type(name, (_Widget,), {}))

    toga.platform = types.SimpleNamespace(current_platform="ios")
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


class TestMobileLogicHeadless(unittest.TestCase):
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
        cls.phone = importlib.import_module("opendisco.phone")
        cls.phone_ios = importlib.import_module("opendisco.phone_ios")
        cls.phone_android = importlib.import_module("opendisco.phone_android")
        cls.phonetools = importlib.import_module("opendisco.phonetools")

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
        self._orig_lang = i18n.language

    def tearDown(self):
        i18n.set_language(self._orig_lang)
        self._tmp.cleanup()

    def test_empty_scan_result_has_valid_diag_args(self):
        res = core.empty_scan_result()
        self.assertTrue(res.diag_args)
        core.diagnose(res.inv, *res.diag_args[:6])

    def test_phone_append_handles_over_200kb_single_line_without_value_error(self):
        app = types.SimpleNamespace(
            console=self.toga.MultilineTextInput(value=""),
        )
        big_line = "A" * (self.phone.CONSOLE_KEEP + 50_000)
        self.phone._append(app, big_line)
        self.assertEqual(len(app.console.value), self.phone.CONSOLE_KEEP)
        self.assertEqual(app.console.scrolled, 1)

    def test_fit_panel_phone_role_and_4_locale_button_matching(self):
        styles = []

        def fake_style_button(widget, kind="filled", tint=None):
            styles.append((widget.text, getattr(widget, "_phone_role", None), kind, tint))

        fake_ui = types.SimpleNamespace(
            style_button=fake_style_button,
            monospaced=lambda *a, **kw: None,
        )
        app = types.SimpleNamespace(caps={"platform": "ios", "mobile": True})

        with (
            mock.patch.object(self.phone, "native", return_value=fake_ui),
            mock.patch.object(self.phone, "hook", return_value=lambda *a, **kw: (lambda: None)),
        ):
            for lang in ("en", "es", "pt-BR", "ja"):
                i18n.set_language(lang)
                styles.clear()
                b_role_primary = self.toga.Button("Custom Save")
                b_role_primary._phone_role = "primary"
                b_role_danger = self.toga.Button("Custom Nuke")
                b_role_danger._phone_role = "danger"
                b_trans_danger = self.toga.Button(i18n._("Delete note"))
                b_trans_primary = self.toga.Button(i18n._("Save"))
                b_neutral = self.toga.Button(i18n._("Cancel"))
                box = self.toga.Box(children=[b_role_primary, b_role_danger, b_trans_danger, b_trans_primary, b_neutral])
                cleanups = []
                self.phone.fit_panel(app, box, cleanups=cleanups)

                by_text = {txt: (kind, tint) for txt, _r, kind, tint in styles}
                self.assertEqual(by_text["Custom Save"][0], "filled", lang)
                self.assertEqual(by_text["Custom Nuke"], ("tinted", "systemRedColor"), lang)
                self.assertEqual(by_text[i18n._("Delete note")], ("tinted", "systemRedColor"), lang)
                self.assertEqual(by_text[i18n._("Save")][0], "filled", lang)
                self.assertEqual(by_text[i18n._("Cancel")][0], "gray", lang)

    def test_ios_watch_keyboard_weakref_cleanup_and_done_bar_no_app_leak(self):
        removed_observers = []
        registered_blocks = []

        class _FakeCenter:
            def addObserverForName(self, name, object=None, queue=None, usingBlock=None):
                obs = object_tok = types.SimpleNamespace(name=name)
                registered_blocks.append((usingBlock, obs))
                return object_tok

            def removeObserver(self, obs):
                removed_observers.append(obs)

        center = _FakeCenter()
        fake_objc = types.ModuleType("rubicon.objc")
        fake_objc.Block = lambda fn, *a: fn
        fake_objc.ObjCInstance = lambda x: x
        fake_objc.objc_id = object
        fake_types = types.ModuleType("rubicon.objc.types")
        fake_types.UIEdgeInsetsMake = lambda *a: a
        rubicon_pkg = types.ModuleType("rubicon")
        rubicon_pkg.__path__ = []

        app = types.SimpleNamespace(_keyboard_watchers=[], caps={"platform": "ios"})
        widget = self.toga.TextInput()

        with (
            mock.patch.dict(
                sys.modules,
                {"rubicon": rubicon_pkg, "rubicon.objc": fake_objc, "rubicon.objc.types": fake_types},
            ),
            mock.patch.object(self.phone_ios, "_objc", return_value=types.SimpleNamespace(defaultCenter=center, mainQueue=None)),
            mock.patch.object(self.phone_ios, "_class_value", side_effect=lambda cls, attr: getattr(cls, attr)),
        ):
            unwatch = self.phone_ios.watch_keyboard(app, widget)
            self.assertTrue(callable(unwatch))
            self.assertEqual(len(app._keyboard_watchers), 1)
            # Calling unwatch twice is idempotent and removes observer once
            unwatch()
            unwatch()
            self.assertEqual(len(app._keyboard_watchers), 0)
            self.assertEqual(len(removed_observers), 1)

            # Weakref auto-unwatches if widget is garbage collected before notification fires
            w2 = self.toga.TextInput()
            self.phone_ios.watch_keyboard(app, w2)
            self.assertEqual(len(app._keyboard_watchers), 1)
            block_fn = registered_blocks[-1][0]
            del w2
            gc.collect()
            block_fn(None)
            self.assertEqual(len(app._keyboard_watchers), 0)
            self.assertEqual(len(removed_observers), 2)

    def test_android_export_menu_scrollable_and_open_file_sanitization_and_cleanup(self):
        # 1. Android export_menu wraps choices in ScrollContainer
        pushed = []
        app = types.SimpleNamespace(
            paths=types.SimpleNamespace(cache=self.tmp),
            _wrap=lambda s: s,
            caps={"platform": "android", "mobile": True},
        )
        with (
            mock.patch.object(self.phone_android, "style_button", lambda *a, **kw: None),
            mock.patch.object(
                self.phone,
                "push_panel",
                side_effect=lambda a, title, body, **kw: pushed.append((title, body)) or (lambda: None),
            ),
        ):
            self.phone_android.export_menu(
                app, lambda: [("log", "Log", "Full log", True)], lambda k: None
            )
            app._export_menu()
        self.assertEqual(len(pushed), 1)
        self.assertIsInstance(pushed[0][1], self.toga.ScrollContainer)

        # 2. BackupsPage._cleanup_opened deletes temp files strictly under cache/opened
        opened_dir = self.tmp / "opened" / "abc123"
        opened_dir.mkdir(parents=True)
        picked = opened_dir / "cfg.txt"
        picked.write_text("config")
        outside = self.tmp / "keep.txt"
        outside.write_text("precious")

        bp = self.phonetools.BackupsPage.__new__(self.phonetools.BackupsPage)
        bp.app = app
        bp._cleanup_opened(picked)
        self.assertFalse(picked.exists())
        self.assertFalse(opened_dir.exists())
        # Must NEVER delete files outside cache/opened
        bp._cleanup_opened(outside)
        self.assertTrue(outside.is_file())

    def test_backups_page_share_sanitizes_traversal_names(self):
        captured = {}
        d = core.Device(key="24:a4:3c:aa:bb:cc", mac="24:a4:3c:aa:bb:cc", ips=["192.168.1.20"])
        d.info["hostname"] = "../../etc/passwd"
        backup_file = self.tmp / "2026-12-08_system.cfg"
        backup_file.write_text("cfg-body")

        async def fake_save_export(name, *a, **kw):
            captured["name"] = name

        bp = self.phonetools.BackupsPage.__new__(self.phonetools.BackupsPage)
        bp.d = d
        bp._picked = lambda: devicetools.Backup(backup_file, 0.0, {})
        bp.app = types.SimpleNamespace(_save_export=fake_save_export)
        asyncio.run(bp.share(None))
        name = captured["name"]
        self.assertNotIn("/", name)
        self.assertNotIn("..", name)
        self.assertTrue(name.endswith("2026-12-08_system.cfg"))

    def test_mobile_recheck_credentials_hit_clear_and_stop(self):
        mac = "24:a4:3c:dd:ee:01"
        d = core.Device(key=mac, mac=mac, ips=["192.168.1.20"])
        d.ports = [22]
        d.services = {22: "ssh"}
        inv = core.Inventory()
        inv.devices[d.key] = d

        logs = []
        rediag = []
        persisted = []
        dialogs = []

        class _MainWin:
            async def dialog(self, dlg):
                dialogs.append(dlg)

        app = types.SimpleNamespace(
            result=core.ScanResult(core.parse_args([]), [d], [], [], [], [], [], inv, None, 1.0,
                                   diag_args=([], [], core.parse_args([]), (), [], set(), [])),
            device=d,
            _selected_device=lambda: d,
            running=False,
            rescanning=False,
            finding=False,
            device_job=None,
            known_hosts=self.tmp / "kh",
            settings={"cred_checked": [], "factory_logins": {}},
            _cred_checked=set(),
            recheck_device_button=self.toga.Button("Recheck credentials"),
            spinner=types.SimpleNamespace(start=lambda: None, stop=lambda: None),
            status=types.SimpleNamespace(text=""),
            _wrap=lambda s: s,
            _tool_said=lambda msg, begins=False: logs.append(msg),
            main_window=_MainWin(),
            caps={"platform": "ios", "mobile": True},
            _from_worker=lambda fn, *a: fn(*a),
            _persist_cred_checked=lambda: persisted.append(True),
            _save_settings=lambda: None,
            _rediagnose=lambda: rediag.append(True),
            _show_device_details=lambda *a: None,
            _selected_saved_login_entries=lambda **kw: [],
        )
        with core.FACTORY_LOGINS_LOCK:
            saved_fact = dict(core.FACTORY_LOGINS_FOUND)
            core.FACTORY_LOGINS_FOUND.clear()
        try:
            def fake_probe_inv(inv_arg, opts, **kw):
                self.assertFalse(opts.save_device_credentials)
                with core.FACTORY_LOGINS_LOCK:
                    core.FACTORY_LOGINS_FOUND[mac] = ["ubnt", "ubnt"]
                if kw.get("stats") is not None:
                    kw["stats"]["probed"] = 1
                    kw["stats"]["hits"] = 1
                return 1

            async def _run():
                app.loop = asyncio.get_running_loop()
                await self.phonetools.recheck_credentials(app)

            with (
                mock.patch.object(credprobe, "probe_inventory", side_effect=fake_probe_inv),
                mock.patch.object(self.phone, "say", lambda a, m: logs.append(m)),
                mock.patch.object(self.phone, "update_tools", lambda a: None),
                mock.patch.object(self.phone, "show_device", lambda a, dev: None),
            ):
                asyncio.run(_run())

            self.assertTrue(rediag)
            self.assertTrue(persisted)
            self.assertTrue(dialogs)
        finally:
            with core.FACTORY_LOGINS_LOCK:
                core.FACTORY_LOGINS_FOUND.clear()
                core.FACTORY_LOGINS_FOUND.update(saved_fact)

    def test_mobile_recheck_device_button_not_clobbered_by_desktop_recheck_button(self):
        """Simulates OpenDiscoApp.startup() ordering: phone.tools(app) then desktop app.recheck_button."""
        styled = []
        retitled = []

        class _FakePicker:
            def __init__(self, app, items):
                self.widget = self_toga.Selection()

        self_toga = self.toga
        fake_ui = types.SimpleNamespace(
            monospaced=lambda *a, **kw: None,
            Page=lambda app, content, on_back=None: types.SimpleNamespace(content=content, on_back=on_back),
            fit=lambda *a, **kw: None,
            style_button=lambda btn, kind="filled", tint=None: styled.append((btn, kind)),
            retitle=lambda btn, txt: (setattr(btn, "text", txt), retitled.append((btn, txt))),
            Picker=_FakePicker,
            menu_button=lambda *a, **kw: None,
            export_menu=lambda *a, **kw: None,
            bar_button=lambda *a, **kw: None,
            watch_keyboard=lambda *a, **kw: None,
            plain_entry=lambda *a, **kw: None,
        )

        ubnt = core.Device(key="24:a4:3c:aa:11:22", mac="24:a4:3c:aa:11:22", ips=["192.168.1.20"])
        ubnt.info["firmware"] = "WA.v8.7.11"
        other = core.Device(key="00:11:22:33:44:55", mac="00:11:22:33:44:55", ips=["192.168.1.50"])
        inv = core.Inventory()
        inv.devices[ubnt.key] = ubnt
        inv.devices[other.key] = other

        def _make_text():
            w = self.toga.MultilineTextInput(value="")
            w.style = types.SimpleNamespace(update=lambda **kw: None)
            return w

        app = types.SimpleNamespace(
            caps={"platform": "ios", "mobile": True},
            wide=False,
            details=_make_text(),
            packets=_make_text(),
            notes=_make_text(),
            log=_make_text(),
            tabs=self.toga.OptionContainer(),
            preferences=lambda *a, **kw: None,
            on_export=lambda *a, **kw: None,
            _export=lambda *a, **kw: None,
            _selected_device=lambda: ubnt,
            result=core.ScanResult(core.parse_args([]), [ubnt, other], [], [], [], [], [], inv, None, 1.0),
            running=False,
            rescanning=False,
            finding=False,
            device_job=None,
            phone_locating={},
        )

        with (
            mock.patch.object(self.phone, "native", return_value=fake_ui),
            mock.patch.object(self.phone, "hook", side_effect=lambda a, name: getattr(fake_ui, name)),
            mock.patch.object(self.phone, "update_tools", lambda a: None),
        ):
            tools_box = self.phone.tools(app)
            # Simulate app.py:469 running unconditionally AFTER phone.tools(self)
            desktop_btn = self.toga.Button("Recheck credentials", enabled=False)
            app.recheck_button = desktop_btn
            self.phone.fit(app)

        # Mobile Tools button must remain distinct from desktop toolbar button and live inside tools_box
        self.assertIsNot(app.recheck_device_button, desktop_btn)
        box_buttons = [
            child
            for row in tools_box.children
            for child in getattr(row, "children", ())
        ]
        self.assertIn(app.recheck_device_button, box_buttons)
        self.assertNotIn(desktop_btn, box_buttons)
        self.assertIn((app.recheck_device_button, "tinted"), styled)
        self.assertNotIn((desktop_btn, "tinted"), styled)

        # phonetools.update_buttons() must update app.recheck_device_button, NOT desktop app.recheck_button
        with (
            mock.patch.object(self.phone, "native", return_value=fake_ui),
            mock.patch.object(self.phonetools.phonessh, "available", return_value=True),
        ):
            self.phonetools.update_buttons(app, ubnt)
            self.assertTrue(app.recheck_device_button.enabled)
            self.assertEqual(app.recheck_device_button.text, "Recheck credentials")
            self.assertFalse(desktop_btn.enabled)

            self.phonetools.update_buttons(app, other)
            self.assertFalse(app.recheck_device_button.enabled)

            app.device_job = {"key": ubnt.key, "name": "recheck", "stop": object()}
            self.phonetools.update_buttons(app, ubnt)
            self.assertTrue(app.recheck_device_button.enabled)
            self.assertEqual(app.recheck_device_button.text, "Stop")
            self.assertFalse(desktop_btn.enabled)

    def test_config_page_leaving_suppressed_by_demo_force_close(self):
        scheduled = []

        class _FakeLoop:
            def create_task(self, coro):
                scheduled.append(coro)
                coro.close()
                return None

        cp = self.phonetools.ConfigPage.__new__(self.phonetools.ConfigPage)
        cp.app = types.SimpleNamespace(loop=_FakeLoop())
        cp.saved = "a=1\n"
        cp.box = types.SimpleNamespace(value="a=2\n")
        cp.writing = False
        content = types.SimpleNamespace(_demo_force_close=False)
        cp.page = types.SimpleNamespace(content=content, _demo_force_close=False)

        # Normal leaving with unsaved edits asks user
        cp.leaving()
        self.assertEqual(len(scheduled), 1)

        # Android Demo._close_mobile_pages sets _demo_force_close on page.content
        content._demo_force_close = True
        cp.leaving()
        self.assertEqual(len(scheduled), 1)

        # iOS Demo._close_mobile_pages sets _demo_force_close on page itself
        content._demo_force_close = False
        cp.page._demo_force_close = True
        cp.leaving()
        self.assertEqual(len(scheduled), 1)

    def test_reporter_preserves_ips_and_trailing_s(self):
        self.assertEqual(util.strip_elapsed("Checking 10.0.0.1 12s"), "Checking 10.0.0.1")
        self.assertEqual(util.strip_elapsed("Reading settings"), "Reading settings")
        self.assertEqual(util.strip_elapsed("Connecting to 192.168.1.20"), "Connecting to 192.168.1.20")

    def test_address_page_has_forget_key_and_validates_username(self):
        """Behaviorally execute _address_page(): reject invalid username and show/use Forget SSH key."""
        captured = {}
        forgotten = []
        check_calls = []

        fake_ui = types.SimpleNamespace(
            style_button=lambda *a, **kw: None,
            plain_entry=lambda *a, **kw: None,
            end_editing=lambda *a, **kw: None,
        )

        def fake_push_panel(app, title, content, on_back=None, fit=False):
            captured["title"] = title
            captured["content"] = content
            captured["on_back"] = on_back
            return lambda: captured.setdefault("closed", True)

        async def _exercise():
            app = types.SimpleNamespace(
                loop=asyncio.get_running_loop(),
                settings={"ssh_user": "ubnt"},
                result=None,
                known_hosts=self.tmp / "known_hosts",
                _wrap=lambda s: s,
                caps={"platform": "ios", "mobile": True},
            )

            def fake_check_login(login):
                check_calls.append(login)
                raise self.phonetools.phonessh.SSHError("Host key changed", kind="key")

            with (
                mock.patch.object(self.phone, "native", return_value=fake_ui),
                mock.patch.object(self.phone, "hook", side_effect=lambda a, name: getattr(fake_ui, name)),
                mock.patch.object(self.phone, "push_panel", side_effect=fake_push_panel),
                mock.patch.object(self.phonetools.phonessh, "check_login", side_effect=fake_check_login),
                mock.patch.object(
                    self.phonetools.phonessh,
                    "forget_host_key",
                    side_effect=lambda alias, kh: forgotten.append((alias, kh)),
                ),
            ):
                task = asyncio.create_task(self.phonetools._address_page(app))
                await asyncio.sleep(0)
                content = captured["content"]
                # Rows: intro label, Address row, Port row, Username row, Password row, trouble label, buttons box
                address_w = content.children[1].children[1]
                port_w = content.children[2].children[1]
                user_w = content.children[3].children[1]
                pass_w = content.children[4].children[1]
                trouble_w = content.children[5]
                buttons_w = content.children[6]
                cancel_btn = buttons_w.children[1]
                go_btn = buttons_w.children[2]

                # 1. Invalid username (with space) is rejected before check_login
                address_w.value = "10.20.0.1"
                port_w.value = "22"
                user_w.value = "bad user"
                pass_w.value = "secret"
                go_btn.on_press(go_btn)
                await asyncio.sleep(0.02)
                self.assertIn("username", trouble_w.text.lower())
                self.assertEqual(check_calls, [])
                self.assertFalse(any(getattr(c, "text", "") == "Forget SSH key" for c in buttons_w.children))

                # 2. Valid username hitting SSHError(kind="key") inserts "Forget SSH key" button
                user_w.value = "ubnt"
                go_btn.on_press(go_btn)
                for _ in range(20):
                    if any(getattr(c, "text", "") == "Forget SSH key" for c in buttons_w.children):
                        break
                    await asyncio.sleep(0.01)
                forget_btns = [c for c in buttons_w.children if getattr(c, "text", "") == "Forget SSH key"]
                self.assertEqual(len(forget_btns), 1, f"Expected Forget SSH key button, got {buttons_w.children}")
                self.assertEqual(len(check_calls), 1)

                # 3. Pressing Forget SSH key calls forget_host_key and removes button
                forget_btns[0].on_press(forget_btns[0])
                self.assertEqual(len(forgotten), 1)
                self.assertEqual(forgotten[0][1], app.known_hosts)
                self.assertFalse(any(getattr(c, "text", "") == "Forget SSH key" for c in buttons_w.children))

                # 4. Cancelling resolves _address_page cleanly to None
                cancel_btn.on_press(cancel_btn)
                result = await task
                self.assertIsNone(result)

        asyncio.run(_exercise())


if __name__ == "__main__":
    unittest.main()
