"""Headless security & concurrency tests for SSH, terminal, credstore, and savedlogins (#57, #60, #63-#65, #89, #90)."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from opendisco import credstore, phonessh, savedlogins, sshcommon, sshrun, terminal  # noqa: E402


class TestSSHCommonValidation(unittest.TestCase):
    def test_host_key_alias_canonical_and_reexports(self):
        self.assertIs(sshcommon.host_key_alias, terminal.host_key_alias)
        self.assertIs(sshcommon.host_key_alias, phonessh.host_key_alias)

        self.assertEqual(sshcommon.host_key_alias("24:A4:3C:11:22:33", "192.168.1.20"), "ubnt-24a43c112233")
        self.assertEqual(sshcommon.host_key_alias(None, "192.168.1.20"), "192.168.1.20")
        self.assertEqual(sshcommon.host_key_alias("", "fe80::1"), "fe80::1")

        # Reject flag injection, wildcards, commas, whitespace, newlines
        for bad in ("-oProxyCommand=id", "host,other", "1.2.3.4*", "1.2.3.4?x", "bad host", "a\nb"):
            with self.assertRaises(ValueError, msg=f"Should reject alias fallback {bad!r}"):
                sshcommon.host_key_alias(None, bad)

    def test_valid_user_and_validate_login_recursive_hops(self):
        for good in ("ubnt", "ui", "root", "net-admin_01", "ops.user"):
            self.assertTrue(sshcommon.valid_user(good), good)
        for bad in ("", " ", "-oProxyCommand=id", "bad user", "a\nb", "a\rb", 'a"b', "a'b"):
            self.assertFalse(sshcommon.valid_user(bad), f"Should reject user {bad!r}")

        kh = Path("/tmp/fake_kh")
        good_hop = sshcommon.Login("10.0.0.1", 22, "admin", "pw", "ubnt-001122334455", kh)
        good_target = sshcommon.Login("10.0.0.2", 2222, "ubnt", "pw", "ubnt-aabbccddeeff", kh, via=(good_hop,))
        sshcommon.validate_login(good_target, require_user=True)

        # Injection inside hop username MUST fail validation
        bad_hop = sshcommon.Login("10.0.0.1", 22, "admin\nProxyCommand id", "pw", "ubnt-001122334455", kh)
        bad_target = sshcommon.Login("10.0.0.2", 22, "ubnt", "pw", "ubnt-aabbccddeeff", kh, via=(bad_hop,))
        with self.assertRaises(ValueError):
            sshcommon.validate_login(bad_target, require_user=True)

        # Invalid IP / port MUST fail validation
        with self.assertRaises(ValueError):
            sshcommon.validate_login(sshcommon.Login("-oProxyCommand=id", 22, "ubnt", "pw", "a", kh))
        with self.assertRaises(ValueError):
            sshcommon.validate_login(sshcommon.Login("10.0.0.2", 70000, "ubnt", "pw", "a", kh))

        # nested_command quotes target IP cleanly
        nested = sshcommon.nested_command(good_target, "uname -a")
        self.assertIn("'10.0.0.2'", nested)
        self.assertIn("-p 2222", nested)


class TestSSHRunSecurityAndPTY(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.kh = Path(self._tmp.name) / "known_hosts"

    def tearDown(self):
        self._tmp.cleanup()

    def test_options_connect_timeout_preferred_auth_and_double_dash(self):
        login = sshcommon.Login("192.168.1.20", 22, "ubnt", "ubnt", "ubnt-24a43c112233", self.kh)
        with mock.patch.object(terminal, "ssh_program", return_value="/usr/bin/ssh"):
            argv = sshrun.ssh_command(login, "true", connect_timeout=5)
        self.assertIn("ConnectTimeout=5", argv)
        self.assertIn("PreferredAuthentications=password,keyboard-interactive", argv)
        self.assertIn("--", argv)
        dash_idx = argv.index("--")
        self.assertEqual(argv[dash_idx + 1], "192.168.1.20")

        # Empty username omits -l cleanly
        login_nouser = sshcommon.Login("192.168.1.20", 22, "", "", "ubnt-24a43c112233", self.kh)
        with mock.patch.object(terminal, "ssh_program", return_value="/usr/bin/ssh"):
            argv2 = sshrun.ssh_command(login_nouser, "true")
        self.assertNotIn("-l", argv2)

    def test_watcher_single_write_foreign_host_rejection_and_disarm(self):
        writes = []
        w = sshrun._Watcher("TopSecret!", writes.append, None, expected_hosts={"ubnt-24a43c112233", "192.168.1.20"})
        # Foreign host prompt MUST NOT receive password
        w.feed(b"ubnt@evil.host's password: ")
        self.assertEqual(writes, [])
        # Expected host prompt receives password ONCE only
        w.feed(b"ubnt@192.168.1.20's password: ")
        self.assertEqual(writes, [b"TopSecret!\r"])
        # Second prompt MUST NOT receive password (limit=1)
        w.feed(b"ubnt@192.168.1.20's password: ")
        self.assertEqual(writes, [b"TopSecret!\r"])

        # Disarmed watcher never writes password even on first prompt
        writes2 = []
        w2 = sshrun._Watcher("TopSecret!", writes2.append, None, expected_hosts={"192.168.1.20"})
        w2.disarm()
        w2.feed(b"Password: ")
        self.assertEqual(writes2, [])

    def test_real_pty_spawn_disarms_immediately_via_read1_on_stdout(self):
        # Subprocess emits a small stdout line, flushes, sleeps 50ms, then writes 'Password: '
        # to /dev/tty and checks if anything was typed on its controlling tty.
        script = (
            "import os, select, sys, time\n"
            "sys.stdout.write('HELLO\\n')\n"
            "sys.stdout.flush()\n"
            "time.sleep(0.05)\n"
            "tty_fd = os.open('/dev/tty', os.O_RDWR)\n"
            "os.write(tty_fd, b'Password: ')\n"
            "r, _, _ = select.select([tty_fd], [], [], 0.2)\n"
            "leaked = os.read(tty_fd, 128) if r else b''\n"
            "os.close(tty_fd)\n"
            "sys.exit(9 if leaked else 0)\n"
        )
        code, out, _tty = sshrun._spawn(
            [sys.executable, "-u", "-c", script],
            password="NEVER_LEAK_THIS_PASSWORD",
            timeout=5.0,
            idle=2.0,
            capture=True,
            expected_hosts={"192.168.1.20"},
        )
        self.assertEqual(code, 0, f"Password leaked into PTY after stdout! code={code}, out={out!r}")
        self.assertIn("HELLO", out)

    def test_concurrent_route_config_atomic_0600(self):
        # Warm legacy_ssh_options separately so this test isolates route_config atomicity
        terminal.legacy_ssh_options()
        hop = sshcommon.Login("10.0.0.1", 22, "admin", "pw", "ubnt-001122334455", self.kh)
        target = sshcommon.Login("10.0.0.2", 22, "ubnt", "pw", "ubnt-aabbccddeeff", self.kh, via=(hop,))
        with ThreadPoolExecutor(max_workers=8) as pool:
            paths = list(pool.map(lambda _: sshrun.route_config(target, connect_timeout=5), range(8)))
        self.assertEqual(len(set(paths)), 1)
        cfg = paths[0]
        self.assertTrue(cfg.is_file())
        self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)
        text = cfg.read_text()
        self.assertIn("ConnectTimeout 5", text)
        self.assertIn("PreferredAuthentications password,keyboard-interactive", text)

    def test_legacy_ssh_options_thread_safe(self):
        # Concurrent calls to terminal.legacy_ssh_options() when cache is cold must return
        # identical complete algorithm options across all threads (not empty/partial lists).
        saved_legacy = terminal._LEGACY
        try:
            terminal._LEGACY = None
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda _: tuple(terminal.legacy_ssh_options()), range(8)))
            self.assertEqual(
                len(set(results)),
                1,
                f"Race condition in terminal.legacy_ssh_options(): got inconsistent options {set(results)!r}",
            )
        finally:
            terminal._LEGACY = saved_legacy

    def test_spawn_windows_none_exitstatus_maps_to_255(self):
        class _FakeWinPty:
            exitstatus = None

            def __init__(self):
                self._alive_calls = 0

            @classmethod
            def spawn(cls, argv, dimensions=(50, 250), env=None):
                return cls()

            def isalive(self):
                self._alive_calls += 1
                return self._alive_calls == 1

            def read(self, *args, **kwargs):
                return ""

            def write(self, data):
                pass

            def wait(self):
                pass

            def terminate(self, force=False):
                pass

            def close(self):
                pass

        with mock.patch.object(terminal, "WinPty", _FakeWinPty, create=True):
            code, _out, _tty = sshrun._spawn_windows(
                ["ssh", "192.168.1.20"], "pw", 2.0, 1.0, None, None, {}
            )
        self.assertEqual(code, 255)


class TestPhoneSSHSecurityAndLifecycle(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.kh = Path(self._tmp.name) / "subdir" / "known_hosts"

    def tearDown(self):
        self._tmp.cleanup()

    def test_forget_host_key_atomic_0600_rewrite(self):
        self.kh.parent.mkdir(parents=True, exist_ok=True)
        self.kh.write_text("ubnt-112233445566 ssh-ed25519 AAAA1\nubnt-aabbccddeeff ssh-ed25519 AAAA2\n")
        self.kh.chmod(0o644)

        removed = phonessh.forget_host_key("ubnt-112233445566", self.kh)
        self.assertTrue(removed)
        self.assertEqual(stat.S_IMODE(self.kh.stat().st_mode), 0o600)
        content = self.kh.read_text()
        self.assertNotIn("ubnt-112233445566", content)
        self.assertIn("ubnt-aabbccddeeff", content)

    def test_password_typer_single_write_and_disarm(self):
        login = sshcommon.Login("10.0.0.2", 22, "ubnt", "secret", "ubnt-001122334455", self.kh)
        writes = []
        typer = phonessh._PasswordTyper(login, writes.append)
        typer.feed("ubnt@10.0.0.2's password: ")
        self.assertEqual(writes, ["secret\r"])
        typer.feed("ubnt@10.0.0.2's password: ")
        self.assertEqual(writes, ["secret\r"])

        writes2 = []
        typer2 = phonessh._PasswordTyper(login, writes2.append)
        typer2.disarm()
        typer2.feed("Password: ")
        self.assertEqual(writes2, [])

    def test_shell_hands_on_and_cancel_safe_close_during_connect(self):
        login = sshcommon.Login("10.0.0.2", 22, "ubnt", "secret", "ubnt-001122334455", self.kh)
        closed_events = []
        done_evt = threading.Event()
        connect_started = threading.Event()

        async def slow_open(*args, **kwargs):
            connect_started.set()
            await asyncio.sleep(30.0)

        def on_closed(reason):
            closed_events.append(reason)
            done_evt.set()

        with mock.patch.object(phonessh, "_open", side_effect=slow_open):
            shell = phonessh.Shell(login, on_output=lambda s: None, on_closed=on_closed)
            self.assertTrue(connect_started.wait(timeout=2.0))
            shell.send("ls\n")
            self.assertTrue(shell.hands_on)
            shell.resize(120, 40)

            t0 = time.monotonic()
            shell.close()
            self.assertTrue(done_evt.wait(timeout=2.0), "Shell.close() hung during pending _open()")
            self.assertLess(time.monotonic() - t0, 1.5)
        self.assertEqual(len(closed_events), 1)


class TestTerminalCredstoreAndSavedLogins(unittest.TestCase):
    def test_terminal_argv_double_dash_and_validation(self):
        kh = Path("/tmp/kh")
        argv = terminal.ssh_argv("192.168.1.20", 22, "ubnt", "ubnt-24a43c112233", kh)
        self.assertIn("--", argv)
        self.assertEqual(argv[argv.index("--") + 1], "192.168.1.20")

        pargv = terminal.ping_argv("192.168.1.20")
        self.assertIn("--", pargv)
        self.assertEqual(pargv[-1], "192.168.1.20")

        with self.assertRaises(ValueError):
            terminal.ssh_argv("-oProxyCommand=id", 22, "ubnt", "ubnt-24a43c112233", kh)
        with self.assertRaises(ValueError):
            terminal.ping_argv("-c 999 127.0.0.1")

    def test_terminal_pump_idle_backoff(self):
        pane = terminal.TerminalPane.__new__(terminal.TerminalPane)
        pane.ready = True
        pane.pumping = True
        pane.calls = []
        pane._pump_wake = False
        fake_session = SimpleNamespace(alive=True, drain=lambda: b"")
        pane.sessions = {"s1": fake_session}
        pane.view = SimpleNamespace(evaluate_javascript=mock.AsyncMock(return_value="[]"))

        sleeps = []

        async def fake_sleep(delay):
            sleeps.append(delay)
            if len(sleeps) >= 65:
                pane.sessions.clear()

        with mock.patch.object(terminal.asyncio, "sleep", side_effect=fake_sleep):
            asyncio.run(pane._pump())

        self.assertGreaterEqual(len(sleeps), 65)
        # While a session is alive the pump never slows down: typing after a pause isn't late.
        self.assertTrue(all(abs(x - 0.03) < 1e-9 for x in sleeps[:65]), sleeps[:65])

    def test_credstore_linux_empty_password_and_ttl_retry(self):
        # An empty answer is "nothing stored": some libsecret versions exit 0 for a missing item
        ok_empty = SimpleNamespace(returncode=0, stdout="", stderr="")
        with (
            mock.patch.object(credstore.sys, "platform", "linux"),
            mock.patch.object(credstore, "_run", return_value=ok_empty),
        ):
            val = credstore.load("24:a4:3c:11:22:33")
        self.assertIsNone(val)

        # TTL retry: False cached briefly, re-probed after TTL expires
        saved_avail = credstore._available
        saved_at = credstore._available_retry_at
        try:
            credstore._available = None
            credstore._available_retry_at = 0.0
            with (
                mock.patch.object(credstore.sys, "platform", "linux"),
                mock.patch.object(credstore, "_secret_service_answers", side_effect=[False, True]) as chk,
                mock.patch.object(credstore.time, "monotonic", side_effect=[100.0, 105.0, 120.0]),
            ):
                self.assertFalse(credstore.available())
                self.assertFalse(credstore.available())  # within TTL -> cached
                self.assertEqual(chk.call_count, 1)
                self.assertTrue(credstore.available())  # past TTL -> re-probed
                self.assertEqual(chk.call_count, 2)
        finally:
            credstore._available = saved_avail
            credstore._available_retry_at = saved_at

    def test_savedlogins_rejects_bad_usernames(self):
        self.assertTrue(savedlogins.problem({}, "Lab", "bad user"))
        self.assertTrue(savedlogins.problem({}, "Lab", "bad\nuser"))
        self.assertTrue(savedlogins.problem({}, "Lab", "-oFlag"))
        self.assertEqual(savedlogins.problem({}, "Lab", "ubnt"), "")

        settings = {
            "saved_logins": [
                {"id": "a1b2c3d4", "label": "Good", "user": "ubnt", "port": 22},
                {"id": "deadbeef", "label": "Bad", "user": "ubnt\nProxyCommand=id", "port": 22},
            ]
        }
        valid = savedlogins.entries(settings)
        self.assertEqual([e["id"] for e in valid], ["a1b2c3d4"])


class TestWave4SSHRegressions(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.kh = Path(self._tmp.name) / "known_hosts"

    def tearDown(self):
        self._tmp.cleanup()

    def test_w4b_1_multihop_and_nested_never_type_password_twice(self):
        hop = sshcommon.Login("10.0.0.1", 22, "admin", "HOP_PW", "ubnt-001122334455", self.kh)
        target = sshcommon.Login("10.0.0.2", 22, "ubnt", "TGT_SECRET", "ubnt-aabbccddeeff", self.kh, via=(hop,))
        self.assertNotIn("10.0.0.2", target.passwords)
        self.assertIn("ubnt-aabbccddeeff", target.passwords)

        # sshrun._Watcher with multi-hop target.passwords MUST ignore spoofed target.ip prompt
        writes = []
        w = sshrun._Watcher(target.passwords, writes.append, None)
        w.feed(b"admin@ubnt-001122334455's password: ")
        w.feed(b"ubnt@ubnt-aabbccddeeff's password: ")
        w.feed(b"ubnt@10.0.0.2's password: ")
        self.assertEqual(writes, [b"HOP_PW\r", b"TGT_SECRET\r"])

        # terminal.Session._watch with multi-hop target.passwords MUST ignore spoofed target.ip prompt
        sess = terminal.Session.__new__(terminal.Session)
        sess.password = target.passwords
        sess.typed, sess.tail = {}, b""
        sess.hands_on = False
        sess.key_changed = False
        sess_writes = []
        sess.write = sess_writes.append
        sess._watch(b"admin@ubnt-001122334455's password: ")
        sess._watch(b"ubnt@ubnt-aabbccddeeff's password: ")
        sess._watch(b"ubnt@10.0.0.2's password: ")
        self.assertEqual(sess_writes, [b"HOP_PW\r", b"TGT_SECRET\r"])

        # Nested hop dict MUST NOT contain hop.ip
        nested_pw = {**sshcommon._as_dict(hop), target.ip: target.password}
        self.assertNotIn("10.0.0.1", nested_pw)
        w_nested = sshrun._Watcher(nested_pw, (nw := []).append, None)
        w_nested.feed(b"admin@ubnt-001122334455's password: ")
        w_nested.feed(b"admin@10.0.0.1's password: ")
        w_nested.feed(b"ubnt@10.0.0.2's password: ")
        self.assertEqual(nw, [b"HOP_PW\r", b"TGT_SECRET\r"])

        # Nested Login.passwords maps target to IP only (not alias)
        target_nested = sshcommon.Login(
            "10.0.0.2", 22, "ubnt", "TGT_SECRET", "ubnt-aabbccddeeff", self.kh, via=(hop,), nested=True
        )
        self.assertEqual(target_nested.passwords, {"ubnt-001122334455": "HOP_PW", "10.0.0.2": "TGT_SECRET"})

    def test_w4b_2_windows_and_nested_disarm_and_post_auth_password_output(self):
        # 1. Mocked Windows ConPTY emitting 1 login prompt + config output ending in encrypted-password:
        class _FakeWinPtyPostAuth:
            exitstatus = 0

            def __init__(self):
                self._chunks = [
                    "ubnt@192.168.1.20's password: ",
                    "\r\nusers.1.name=ubnt\r\nencrypted-password:",
                    "",
                ]
                self.writes = []

            @classmethod
            def spawn(cls, argv, dimensions=(50, 250), env=None):
                return cls()

            def isalive(self):
                return bool(self._chunks)

            def read(self, *args, **kwargs):
                return self._chunks.pop(0) if self._chunks else ""

            def write(self, data):
                self.writes.append(data)

            def wait(self):
                pass

            def terminate(self, force=False):
                pass

        with mock.patch.object(terminal, "WinPty", _FakeWinPtyPostAuth, create=True):
            code, out, _tty = sshrun._spawn_windows(
                ["ssh", "192.168.1.20"], "pw", 5.0, 2.0, None, None, {},
                expected_hosts={"ubnt-24a43c112233", "192.168.1.20"},
            )
        self.assertEqual(code, 0)
        self.assertIn("encrypted-password:", out)

        # 2. _Watcher disarms immediately on seeing disarm_sentinel
        sentinel = "__OD_AUTH_deadbeef12345678__"
        writes = []
        w = sshrun._Watcher("secret", writes.append, None, disarm_sentinel=sentinel.encode("ascii"))
        w.feed(f"{sentinel}\r\nPassword: ".encode("ascii"))
        self.assertTrue(w.disarmed)
        self.assertFalse(w.unanswered)
        self.assertEqual(writes, [])
        self.assertEqual(sshrun._strip_sentinel(f"banner\n{sentinel}\nhello\n", sentinel), "banner\nhello\n")

        # 3. phonessh._PasswordTyper ignores non-matching post-auth config output & disarms on sentinel
        login = sshcommon.Login("10.0.0.2", 22, "ubnt", "secret", "ubnt-001122334455", self.kh)
        pw_writes = []
        typer = phonessh._PasswordTyper(login, pw_writes.append, disarm_sentinel=sentinel)
        typer.feed("ubnt@10.0.0.2's password: ")
        self.assertEqual(pw_writes, ["secret\r"])
        typer.feed("system {\n  login {\n    user ubnt {\n      encrypted-password:")
        self.assertFalse(typer.unanswered)
        typer.feed(f"\n{sentinel}\nubnt@10.0.0.2's password: ")
        self.assertTrue(typer.disarmed)
        self.assertFalse(typer.unanswered)
        self.assertEqual(pw_writes, ["secret\r"])

    def test_w4b_5_valid_user_rejects_openssh_config_delimiters(self):
        for bad in ("=root", "#root", "a=b", "a#b", "a;b", r"a\b"):
            self.assertFalse(sshcommon.valid_user(bad), f"Should reject {bad!r}")

    def test_w4b_6_savedlogins_entries_rejects_unstripped_newlines(self):
        settings = {
            "saved_logins": [
                {"id": "deadbeef", "label": "Sneaky", "user": "\nubnt\n"},
                {"id": "cafe1234", "label": "Spaced", "user": " ubnt "},
                {"id": "12345678", "label": "Clean", "user": "ubnt"},
            ]
        }
        valid = savedlogins.entries(settings)
        self.assertEqual([e["id"] for e in valid], ["12345678"])

    def test_w4b_7_phonessh_open_and_connect_validate_login(self):
        bad_login = sshcommon.Login("10.0.0.2", 22, "ubnt", "pw", "bad alias\n*", self.kh)
        with self.assertRaises(ValueError):
            asyncio.run(phonessh._open(bad_login))
        with self.assertRaises(ValueError):
            asyncio.run(phonessh._connect(bad_login, bad_login))

    def test_w4b_12_sshrun_remote_brackets_ipv6_and_scp_legacy_thread_safe(self):
        v6 = sshcommon.Login("2001:db8::1", 22, "ubnt", "pw", "2001:db8::1", self.kh)
        self.assertEqual(sshrun.remote(v6, "/tmp/fwupdate.bin"), "ubnt@[2001:db8::1]:/tmp/fwupdate.bin")

        saved = sshrun._SCP_LEGACY
        try:
            sshrun._SCP_LEGACY = None
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(lambda _: tuple(sshrun.scp_legacy_flag()), range(8)))
            self.assertEqual(len(set(results)), 1)
        finally:
            sshrun._SCP_LEGACY = saved


if __name__ == "__main__":
    unittest.main()
