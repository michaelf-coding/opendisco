"""Headless lifecycle & isolation tests for Demo Mode and demossh (#55, #60, #83, #86)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import core, credprobe, demo, demossh, devicetools  # noqa: E402


def _make_fake_devicegui_module():
    """Minimal headless substitute for opendisco.devicegui when Toga is absent."""
    mod = ModuleType("opendisco.devicegui")
    mod.sshrun = demossh.real
    mod.credstore = credprobe.credstore
    mod._busy = {}
    mod._busy_lock = threading.RLock()
    mod._locating = {}
    mod._backup_windows = {}
    mod._backup_all = None

    def try_acquire_busy(key, doing):
        with mod._busy_lock:
            if key in mod._busy:
                return False
            mod._busy[key] = doing
            return True

    def release_busy(key):
        with mod._busy_lock:
            mod._busy.pop(key, None)

    def busy_snapshot():
        with mod._busy_lock:
            return dict(mod._busy)

    mod.try_acquire_busy = try_acquire_busy
    mod.release_busy = release_busy
    mod.busy_snapshot = busy_snapshot
    return mod


class _FakeWindow:
    def __init__(self, title: str):
        self.title = title
        self.on_close_calls = 0
        self.close_calls = 0
        self._demo_force_close = False

    def on_close(self, widget=None):
        self.on_close_calls += 1
        return True

    def close(self):
        self.close_calls += 1


class _FakeApp:
    def __init__(self, mobile=False, platform="linux"):
        self.caps = {"mobile": mobile, "platform": platform}
        self.settings = {
            "cred_checked": ["aa:bb:cc:dd:ee:ff"],
            "factory_logins": {"aa:bb:cc:dd:ee:ff": ["ubnt", "ubnt"]},
            "device_logins": {"aa:bb:cc:dd:ee:ff": {"user": "real", "port": 22}},
            "saved_logins": [{"id": "real1234", "label": "Real", "user": "real", "port": 22}],
            "notes": {"aa:bb:cc:dd:ee:ff": "Real note"},
        }
        self._cred_checked = {"aa:bb:cc:dd:ee:ff"}
        self.device_logins = dict(self.settings["device_logins"])
        self.known_hosts = Path("/tmp/real-known-hosts")
        self.main_window = _FakeWindow("OpenDisco")
        self.settings_window = _FakeWindow("Settings")
        self.tool_window = _FakeWindow("Config Editor")
        self.windows = [self.main_window, self.settings_window, self.tool_window]
        self.refresh_dropdown_calls = 0
        self.phone_passwords = {}
        self.phone_locating = {"real-mac": True}
        self._panels = []
        self.running = False
        self.rescanning = False
        self.finding = False
        self.device_job = None
        self.ssh = None
        self.term = SimpleNamespace(sessions={})
        self.formal_name = "OpenDisco"
        self.hidden = []
        self.firmware = None

    def _refresh_saved_login_dropdown(self):
        self.refresh_dropdown_calls += 1

    def _update_hidden_button(self):
        pass

    def _top_changed(self):
        pass

    def _from_worker(self, fn, *args):
        fn(*args)

    def _health_changed(self):
        pass

    def _append_log(self, msg, status=True):
        pass


class TestDemoIsolationAndLifecycle(unittest.TestCase):
    def setUp(self):
        with core.FACTORY_LOGINS_LOCK:
            self._saved_factory = dict(core.FACTORY_LOGINS_FOUND)
            core.FACTORY_LOGINS_FOUND.clear()
        self._saved_network = demossh.NETWORK
        self._fake_dg = _make_fake_devicegui_module()
        self._fake_phone = ModuleType("opendisco.phone")
        self._fake_phone.phonessh = demossh.real
        self._fake_phone.beside = lambda app: False
        self._fake_phone.show_scan = lambda app: None
        self._fake_phonetools = ModuleType("opendisco.phonetools")
        self._fake_phonetools.phonessh = demossh.real
        self._mod_patch = mock.patch.dict(
            sys.modules,
            {
                "opendisco.devicegui": self._fake_dg,
                "opendisco.phone": self._fake_phone,
                "opendisco.phonetools": self._fake_phonetools,
            },
        )
        self._mod_patch.start()

    def tearDown(self):
        self._mod_patch.stop()
        demossh.NETWORK = self._saved_network
        with core.FACTORY_LOGINS_LOCK:
            core.FACTORY_LOGINS_FOUND.clear()
            core.FACTORY_LOGINS_FOUND.update(self._saved_factory)

    def test_desktop_demo_full_isolation_with_live_sockets_and_keyring_blocked(self):
        app = _FakeApp(mobile=False)
        orig_sshrun = credprobe.sshrun
        orig_credstore = credprobe.credstore
        orig_kh = credprobe.PROBE_KNOWN_HOSTS
        orig_tcp = credprobe._tcp_probe_port
        orig_http = credprobe._probe_http_login
        devicegui = self._fake_dg

        class _ExplodingKeyring:
            @staticmethod
            def available():
                raise AssertionError("Real keyring must NEVER be touched in Demo mode")

            @staticmethod
            def load(*a, **kw):
                raise AssertionError("Real keyring must NEVER be touched in Demo mode")

            @staticmethod
            def save(*a, **kw):
                raise AssertionError("Real keyring must NEVER be touched in Demo mode")

        def block_socket(*a, **kw):
            raise AssertionError("Live network socket must NEVER be opened in Demo mode")

        with (
            mock.patch.object(socket.socket, "connect", side_effect=block_socket),
            mock.patch.object(socket, "create_connection", side_effect=block_socket),
            mock.patch.object(credprobe, "credstore", _ExplodingKeyring),
            mock.patch.object(devicegui, "credstore", _ExplodingKeyring),
        ):
            d = demo.Demo(app)
            folder = d.folder
            try:
                self.assertTrue(folder.is_dir())
                self.assertIs(credprobe.sshrun, demossh)
                self.assertIsNot(credprobe.credstore, _ExplodingKeyring)
                self.assertEqual(credprobe.PROBE_KNOWN_HOSTS, folder / "known_hosts")
                self.assertEqual(app._cred_checked, set())
                self.assertEqual(app.settings["cred_checked"], [])
                self.assertEqual(app.refresh_dropdown_calls, 1)

                # saved_settings preserves real cred_checked & factory_logins
                saved = d.saved_settings(app.settings)
                self.assertEqual(saved["cred_checked"], ["aa:bb:cc:dd:ee:ff"])
                self.assertEqual(saved["factory_logins"], {"aa:bb:cc:dd:ee:ff": ["ubnt", "ubnt"]})

                # Run real credprobe.probe_inventory inside Demo with live sockets & real keyring blocked
                scan_res = d.scan()
                opts = core.parse_args(["--check-default-login"])
                opts.known_hosts = folder / "known_hosts"
                with mock.patch.object(credprobe, "INTER_ATTEMPT_DELAY", 0.0):
                    hits = credprobe.probe_inventory(scan_res.inv, opts)
                self.assertGreaterEqual(hits, 1)

                # Demo.busy() is thread-safe under concurrent _busy mutations
                def mutator():
                    for i in range(50):
                        devicegui.try_acquire_busy(f"k{i}", "backing up")
                        devicegui.release_busy(f"k{i}")

                t_mut = threading.Thread(target=mutator, daemon=True)
                t_mut.start()
                with ThreadPoolExecutor(max_workers=4) as pool:
                    list(pool.map(lambda _: d.busy(), range(40)))
                t_mut.join(timeout=2.0)

                # Credentials thread safety under concurrent save/load/forget
                creds = credprobe.credstore
                with ThreadPoolExecutor(max_workers=6) as pool:
                    list(pool.map(lambda i: creds.save(f"m{i}", "u", f"p{i}"), range(20)))
                    loaded = list(pool.map(lambda i: creds.load(f"m{i}"), range(20)))
                self.assertEqual(loaded, [f"p{i}" for i in range(20)])
            finally:
                d.end()

        # Everything cleanly restored after Demo.end()
        self.assertTrue(d.ended)
        self.assertIsNone(demossh.NETWORK)
        self.assertFalse(folder.exists())
        self.assertIs(credprobe.sshrun, orig_sshrun)
        self.assertIs(credprobe.credstore, orig_credstore)
        self.assertEqual(credprobe.PROBE_KNOWN_HOSTS, orig_kh)
        self.assertIs(credprobe._tcp_probe_port, orig_tcp)
        self.assertIs(credprobe._probe_http_login, orig_http)
        self.assertEqual(app._cred_checked, {"aa:bb:cc:dd:ee:ff"})
        self.assertEqual(app.settings["cred_checked"], ["aa:bb:cc:dd:ee:ff"])
        self.assertTrue(app.tool_window._demo_force_close)
        self.assertEqual(app.tool_window.close_calls, 1)
        self.assertEqual(app.settings_window.close_calls, 0)
        self.assertEqual(app.main_window.close_calls, 0)
        self.assertEqual(app.refresh_dropdown_calls, 2)

    def test_demo_init_exception_rollback_restores_all_hooks(self):
        app = _FakeApp(mobile=False)
        orig_sshrun = credprobe.sshrun
        orig_factory = dict(core.FACTORY_LOGINS_FOUND)
        orig_checked = set(app._cred_checked)

        with mock.patch.object(app, "_refresh_saved_login_dropdown", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                demo.Demo(app)

        self.assertIs(credprobe.sshrun, orig_sshrun)
        self.assertIsNone(demossh.NETWORK)
        self.assertEqual(app._cred_checked, orig_checked)
        self.assertEqual(dict(core.FACTORY_LOGINS_FOUND), orig_factory)

    def test_mobile_demo_isolation_and_panel_cleanup(self):
        app = _FakeApp(mobile=True, platform="android")
        closed = []
        p_settings = SimpleNamespace(title="Settings", close=lambda: closed.append("Settings"))
        p_tool = SimpleNamespace(title="Device Tools", close=lambda: closed.append("Device Tools"))
        p_config = SimpleNamespace(title="Config")
        config_force_seen = []

        def config_back():
            config_force_seen.append(getattr(p_config, "_demo_force_close", False))
            closed.append("back-config")

        app._panels = [
            (p_settings, lambda: closed.append("back-settings"), "Settings"),
            (p_tool, lambda: closed.append("back-tool"), "Device Tools"),
            (p_config, config_back, "Config"),
        ]
        orig_sshrun = credprobe.sshrun

        d = demo.Demo(app)
        try:
            self.assertEqual(app.phone_locating, {})
            self.assertIs(credprobe.sshrun, demossh)
            # PHONE_JOBS includes "recheck" so Demo.busy() returns a human-readable translated string
            self.assertEqual(demo.PHONE_JOBS.get("recheck"), "credential recheck")
            app.device_job = {"key": "k", "name": "recheck", "stop": None}
            self.assertEqual(d.busy(), "credential recheck")
            app.device_job = None
        finally:
            d.end()

        self.assertIs(credprobe.sshrun, orig_sshrun)
        self.assertEqual(app.phone_locating, {"real-mac": True})
        self.assertIn("back-tool", closed)
        self.assertIn("back-config", closed)
        self.assertNotIn("back-settings", closed)
        self.assertEqual(config_force_seen, [True])
        self.assertTrue(getattr(p_tool, "_demo_force_close", False))
        self.assertFalse(getattr(p_settings, "_demo_force_close", False))

    def test_ios_demo_close_mobile_pages_sets_force_close_and_resolves_modal_future(self):
        import asyncio

        app = _FakeApp(mobile=True, platform="ios")
        fake_phone_ios = ModuleType("opendisco.phone_ios")

        async def _exercise():
            loop = asyncio.get_running_loop()
            fut = loop.create_future()
            events = []

            class _FakeIOSPage:
                def __init__(self, title, on_back=None):
                    self.app = app
                    self.controller = SimpleNamespace(navigationItem=SimpleNamespace(title=title))
                    self.on_back = on_back
                    self.closed = False

                def close(self):
                    self.closed = True
                    events.append(("close", self.controller.navigationItem.title, getattr(self, "_demo_force_close", False)))

            p_settings = _FakeIOSPage("Settings", on_back=lambda: events.append(("back", "Settings")))
            p_modal = _FakeIOSPage(
                "Log in",
                on_back=lambda: (events.append(("back", "Log in", getattr(p_modal, "_demo_force_close", False))),
                                 fut.set_result(None) if not fut.done() else None),
            )
            fake_phone_ios._open_pages = [p_settings, p_modal]

            with mock.patch.dict(sys.modules, {"opendisco.phone_ios": fake_phone_ios}):
                d = demo.Demo(app)
                try:
                    self.assertFalse(fut.done())
                finally:
                    d.end()

            self.assertTrue(fut.done())
            self.assertIsNone(fut.result())
            self.assertTrue(p_modal.closed)
            self.assertTrue(getattr(p_modal, "_demo_force_close", False))
            self.assertFalse(p_settings.closed)
            self.assertIn(("close", "Log in", True), events)
            self.assertIn(("back", "Log in", True), events)

        asyncio.run(_exercise())

    def test_cli_scan_flags_factory_login_and_restores_global(self):
        with core.FACTORY_LOGINS_LOCK:
            core.FACTORY_LOGINS_FOUND["00:11:22:33:44:55"] = ["ubnt", "ubnt"]

        opts = core.parse_args(["--demo"])
        res = demo.cli_scan(opts, log=lambda m: None)
        factory_devs = [d for d in res.devices if any(tag == "FACTORY-LOGIN" for _lv, tag, _msg in d.issues)]
        self.assertTrue(factory_devs, "Demo cli_scan must flag Bench-Spare-NS5AC with FACTORY-LOGIN")
        self.assertTrue(any(lv == "error" and tag == "FACTORY-LOGIN" for lv, tag, _ in factory_devs[0].issues))

        with core.FACTORY_LOGINS_LOCK:
            self.assertEqual(core.FACTORY_LOGINS_FOUND, {"00:11:22:33:44:55": ["ubnt", "ubnt"]})


class TestDemoSSHFeaturesAndCleanup(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._saved_net = demossh.NETWORK
        self.net = demo.network()
        demossh.NETWORK = self.net

    def tearDown(self):
        demossh.NETWORK = self._saved_net
        self._tmp.cleanup()

    def test_connect_timeout_sha256sum_rm_rf_parse_ssh_and_is_default_rotation(self):
        bench = next(g for g in self.net.gears.values() if g.is_default)
        kh = self.tmp / "known_hosts"
        login = demossh.Login(bench.ip, 22, "ubnt", "ubnt", f"ubnt-{bench.mac.replace(':', '')}", kh)

        # ssh_command emits "--" and parse_ssh handles "--"
        argv = demossh.ssh_command(login, "uname -a", connect_timeout=5)
        self.assertIn("--", argv)
        parsed = demossh.parse_ssh(argv)
        self.assertEqual(parsed["ip"], bench.ip)

        # run(..., connect_timeout=5) + sha256sum + mkdir -m 0700 + rm -rf
        res = demossh.run(
            login,
            "mkdir -m 0700 /tmp/td1 && printf 'hello' > /tmp/td1/f.txt && sha256sum /tmp/td1/f.txt && rm -rf /tmp/td1 && ls /tmp/td1/f.txt 2>&1 || true",
            connect_timeout=5.0,
        )
        self.assertEqual(res.code, 0)
        self.assertIn("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", res.out)

        # Rotating ubnt's password (while keeping username ubnt!) clears Gear.is_default
        self.assertTrue(bench.is_default)
        raw_cfg = bench.files[demossh.AIROS_RUNNING]
        cfg = raw_cfg.decode("utf-8") if isinstance(raw_cfg, bytes) else raw_cfg
        lines = []
        for ln in cfg.splitlines():
            if ln.startswith("users.1.password="):
                old_hash = ln.split("=", 1)[1]
                lines.append(f"users.1.password={devicetools.new_hash('N3wStr0ngPass!', old_hash)}")
            else:
                lines.append(ln)
        bench.files[demossh.AIROS_RUNNING] = ("\n".join(lines) + "\n").encode("utf-8")
        bench._take_config()
        self.assertFalse(bench.is_default, "Rotating ubnt password must clear Gear.is_default")

    def test_ping_thread_cleanup_on_console_close(self):
        bench = next(g for g in self.net.gears.values() if g.is_default)
        kh = self.tmp / "known_hosts"
        login = demossh.Login(bench.ip, 22, "ubnt", "ubnt", f"ubnt-{bench.mac.replace(':', '')}", kh)

        before_threads = set(threading.enumerate())
        outputs = []
        with mock.patch.dict(demossh.DELAYS, {"login": 0.01, "ping": 0.02}):
            con = demossh.Console(login, on_output=outputs.append, on_closed=lambda r: None)
            # Wait until interactive shell prompt is ready past login delay
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and con.program.stage != "shell":
                time.sleep(0.01)
            self.assertEqual(con.program.stage, "shell", f"Console did not reach shell stage: {outputs!r}")

            con.send("ping 1.1.1.1\r")
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not any("PING 1.1.1.1" in s for s in outputs):
                time.sleep(0.01)
            self.assertTrue(
                any("PING 1.1.1.1" in s for s in outputs),
                f"Expected ping to actually start before close(), got outputs={outputs!r}",
            )
            con.close()
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and any(
                t not in before_threads and t.is_alive() for t in threading.enumerate()
            ):
                time.sleep(0.01)

        after_threads = [t for t in threading.enumerate() if t not in before_threads and t.is_alive()]
        self.assertEqual(after_threads, [], f"Leaked demo ping threads after Console.close(): {after_threads}")

    def test_ping_thread_cleanup_on_demo_session_close(self):
        bench = next(g for g in self.net.gears.values() if g.is_default)
        emitted = []

        class _FakeRealSession:
            def __init__(self, sid, device_key, kind, title, argv, password=None):
                self.sid = sid
                self.device_key = device_key
                self.kind = kind
                self.title = title
                self.argv = argv
                self.password = password
                self.alive = False

            def _emit(self, data: bytes):
                emitted.append(data.decode("utf-8", "replace"))

            def _ended(self, code: int) -> bytes:
                return f"[exit {code}]".encode()

        DemoSession = demossh.session_factory(_FakeRealSession)
        before_threads = set(threading.enumerate())
        with mock.patch.dict(demossh.DELAYS, {"ping": 0.02}):
            sess = DemoSession("s1", bench.mac, "ping", f"ping {bench.ip}", ["ping", bench.ip])
            sess.start()
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not any("PING " in s for s in emitted):
                time.sleep(0.01)
            self.assertTrue(
                any("PING " in s for s in emitted),
                f"Expected DemoSession ping to actually start before close(), got emitted={emitted!r}",
            )
            sess.close()
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and any(
                t not in before_threads and t.is_alive() for t in threading.enumerate()
            ):
                time.sleep(0.01)

        self.assertTrue(sess.stop.is_set())
        self.assertFalse(sess.alive)
        after_threads = [t for t in threading.enumerate() if t not in before_threads and t.is_alive()]
        self.assertEqual(after_threads, [], f"Leaked demo ping threads after DemoSession.close(): {after_threads}")


if __name__ == "__main__":
    unittest.main()
