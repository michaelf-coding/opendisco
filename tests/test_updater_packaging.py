"""Headless tests for updater anti-replay, TLS, updatekey, and packaging scripts (#60, #61, #62, #70-#72)."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import datetime
import hashlib
from http.server import BaseHTTPRequestHandler
import importlib.util
import json
from pathlib import Path
import socketserver
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from opendisco import tls, update, updatekey  # noqa: E402

# Signing test releases and making test certificates needs the cryptography package; the checks
# also run without it (the standard-library Ed25519 check), and these tests are skipped there.
HAVE_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None
needs_cryptography = unittest.skipUnless(HAVE_CRYPTOGRAPHY, "needs cryptography")


def _load_script(name: str, rel_path: str):
    path = REPO_ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _ed25519_keypair():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return priv, priv_pem, pub_raw


def _make_ca_cert_pem(cn: str) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _release(version: str, tag: str = "", base: str = "https://example.invalid/rel", assets=None, origin=""):
    tag = tag or f"v{version}"
    asset_map = assets if isinstance(assets, dict) else {a: f"{base}/{a}" for a in (assets or [])}
    return update.Release(
        version=version,
        title=f"OpenDisco {version}",
        notes="",
        page=base,
        assets=asset_map,
        tag=tag,
        base=base,
        origin=origin,
    )


class TestSignReleaseAndAntiReplay(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.sign_release = _load_script("sign_release_mod", "packaging/sign_release.py")

    def tearDown(self):
        self._tmp.cleanup()

    def _sign_folder(self, folder: Path, tag: str | None, priv_pem: bytes, pub_raw: bytes):
        argv = ["sign_release.py", str(folder)]
        if tag is not None:
            argv += ["--tag", tag]
        with (
            mock.patch.dict("os.environ", {"OPENDISCO_RELEASE_SIGNING_KEY": priv_pem.decode("ascii")}),
            mock.patch.object(self.sign_release.signing, "public_key", return_value=pub_raw),
            mock.patch.object(sys, "argv", argv),
        ):
            rc = self.sign_release.main()
        self.assertEqual(rc, 0)

    @needs_cryptography

    def test_sign_release_tag_writes_manifest_and_verifies_strict(self):
        _priv, priv_pem, pub_raw = _ed25519_keypair()

        rel_dir = self.tmp / "rel"
        rel_dir.mkdir()
        (rel_dir / "OpenDisco-2.1.0-linux-x86_64.tar.gz").write_bytes(b"tarball-bytes")
        (rel_dir / updatekey.NAME).write_text(base64.urlsafe_b64encode(pub_raw).decode("ascii").rstrip("=") + "\n")

        self._sign_folder(rel_dir, "v2.1.0", priv_pem, pub_raw)
        manifest_path = rel_dir / "RELEASE.json"
        self.assertTrue(manifest_path.is_file())
        meta = json.loads(manifest_path.read_text())
        self.assertEqual(meta["format"], 1)
        self.assertEqual(meta["version"], "2.1.0")
        self.assertEqual(meta["tag"], "v2.1.0")
        self.assertIn("RELEASE.json", (rel_dir / "SHA256SUMS").read_text())

        # verify() passes with matching tag and fails with wrong tag
        with mock.patch.object(self.sign_release.signing, "public_key", return_value=pub_raw):
            self.sign_release.verify(rel_dir, tag="v2.1.0")
            with self.assertRaises(SystemExit):
                self.sign_release.verify(rel_dir, tag="v2.2.0")

        # Mismatched installer filename rejected when --tag is passed
        bad_dir = self.tmp / "bad_rel"
        bad_dir.mkdir()
        (bad_dir / "OpenDisco-2.0.0-linux-x86_64.tar.gz").write_bytes(b"old-bytes")
        (bad_dir / updatekey.NAME).write_text(base64.urlsafe_b64encode(pub_raw).decode("ascii").rstrip("=") + "\n")
        with (
            mock.patch.dict("os.environ", {"OPENDISCO_RELEASE_SIGNING_KEY": priv_pem.decode("ascii")}),
            mock.patch.object(self.sign_release.signing, "public_key", return_value=pub_raw),
            mock.patch.object(sys, "argv", ["sign_release.py", str(bad_dir), "--tag", "v2.1.0"]),
        ):
            with self.assertRaises(SystemExit):
                self.sign_release.main()

    @needs_cryptography

    def test_verify_sums_rejects_cross_version_replay_and_bad_manifest(self):
        priv, _priv_pem, pub_raw = _ed25519_keypair()

        def make_signed_payload(version: str, tag: str, include_manifest=True, manifest_override=None):
            files = {f"OpenDisco-{version}-linux-x86_64.tar.gz": b"installer-payload"}
            if include_manifest:
                meta = manifest_override if manifest_override is not None else {
                    "format": 1, "version": version, "tag": tag, "signed_at": "2026-12-08T00:00:00Z"
                }
                files["RELEASE.json"] = json.dumps(meta).encode()
            lines = [f"{hashlib.sha256(data).hexdigest()}  {name}" for name, data in sorted(files.items())]
            sums = ("\n".join(lines) + "\n").encode()
            sig = base64.b64encode(priv.sign(sums)) + b"\n"
            files["SHA256SUMS"] = sums
            files["SHA256SUMS.sig"] = sig
            return files

        with mock.patch.object(update.signing, "public_key", return_value=pub_raw):
            # 1. Valid 2.1.0 release verifies cleanly
            good_files = make_signed_payload("2.1.0", "v2.1.0")
            rel_good = _release("2.1.0", "v2.1.0", assets=list(good_files))
            with mock.patch.object(update, "_small", side_effect=lambda u, *a, **kw: good_files[u.rsplit("/", 1)[-1]]):
                parsed = update.verify_sums(rel_good, "update-key")
            self.assertIn("RELEASE.json", parsed)

            # 2. Layer 1 replay: signed 2.0.0 SHA256SUMS replayed for claimed 2.1.0 release -> UpdateError
            old_files = make_signed_payload("2.0.0", "v2.0.0", include_manifest=False)
            rel_replay = _release("2.1.0", "v2.1.0", assets=list(old_files))
            with mock.patch.object(update, "_small", side_effect=lambda u, *a, **kw: old_files[u.rsplit("/", 1)[-1]]):
                with self.assertRaises(update.UpdateError):
                    update.verify_sums(rel_replay, "update-key")

            # 3. Layer 2: RELEASE.json tag mismatch -> UpdateError
            bad_manifest = make_signed_payload(
                "2.1.0", "v2.1.0",
                manifest_override={"format": 1, "version": "2.1.0", "tag": "v9.9.9"},
            )
            rel_bad_tag = _release("2.1.0", "v2.1.0", assets=list(bad_manifest))
            with mock.patch.object(update, "_small", side_effect=lambda u, *a, **kw: bad_manifest[u.rsplit("/", 1)[-1]]):
                with self.assertRaises(update.UpdateError):
                    update.verify_sums(rel_bad_tag, "update-key")

            # 4. Layer 2: RELEASE.json hash mismatch -> UpdateError
            tampered = dict(good_files)
            tampered["RELEASE.json"] = b'{"format":1,"version":"2.1.0","tag":"v2.1.0","extra":true}'
            rel_tampered = _release("2.1.0", "v2.1.0", assets=list(tampered))
            with mock.patch.object(update, "_small", side_effect=lambda u, *a, **kw: tampered[u.rsplit("/", 1)[-1]]):
                with self.assertRaises(update.UpdateError):
                    update.verify_sums(rel_tampered, "update-key")


class TestUpdaterFindPickTarballAndKey(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_custom_source_find_enforces_verify_sums(self):
        rel = _release("9.9.9", "v9.9.9", base="https://custom.example/rel")
        with (
            mock.patch.object(update, "latest", return_value=rel),
            mock.patch.object(update, "verify_sums", side_effect=update.UpdateError("bad sig")) as vmock,
        ):
            with self.assertRaises(update.UpdateError):
                update.find("k", url="https://custom.example/api")
        vmock.assert_called_once()

    def test_dual_source_find_concurrent_ordered_logs_and_forgejo_tiebreak(self):
        caller_tid = threading.get_ident()
        log_records = []

        def record_log(msg):
            log_records.append((threading.get_ident(), msg))

        rel_forgejo = _release("9.5.0", "v9.5.0", base="https://forgejo.example/v9.5.0", origin="forgejo")
        rel_github = _release("9.5.0", "v9.5.0", base="https://github.example/v9.5.0", origin="github")

        def fake_latest(*args, **kwargs):
            time.sleep(0.15)
            return rel_forgejo

        def fake_github(*args, **kwargs):
            time.sleep(0.15)
            return rel_github

        t0 = time.monotonic()
        with (
            mock.patch.object(update, "latest", side_effect=fake_latest),
            mock.patch.object(update, "latest_github", side_effect=fake_github),
            mock.patch.object(update, "verify_sums", return_value={}),
        ):
            winner = update.find("k", log=record_log)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.28)
        self.assertIs(winner, rel_forgejo)
        self.assertEqual(len(log_records), 2)
        self.assertTrue(all(tid == caller_tid for tid, _ in log_records))
        self.assertIn(update.DEFAULT_SOURCE, log_records[0][1])
        self.assertIn("GitHub", log_records[1][1])

    def test_ipv6_source_wrapping(self):
        self.assertEqual(update.source("https://[::1]:8443/api/v1"), "https://[::1]:8443/api/v1")
        self.assertEqual(update.source("https://[2001:db8::1]/rel"), "https://[2001:db8::1]/rel")

    def test_dynamic_deb_and_rpm_pick_asset(self):
        rel_deb = _release(
            "2.1.0",
            assets=[
                "OpenDisco-2.1.0-ubuntu-24.04-amd64.deb",
                "OpenDisco-2.1.0-debian-12-amd64.deb",
                "OpenDisco-2.1.0-ubuntu-26.04-amd64.deb",
            ],
        )
        with (
            mock.patch.object(update.platform, "machine", return_value="x86_64"),
            mock.patch.object(update, "asset_names", return_value=[]),
            mock.patch.object(update, "_os_release_info", return_value=("debian", "debian-12")),
        ):
            self.assertTrue(update.pick_asset(rel_deb, "deb").endswith("/OpenDisco-2.1.0-debian-12-amd64.deb"))

        with (
            mock.patch.object(update.platform, "machine", return_value="x86_64"),
            mock.patch.object(update, "asset_names", return_value=[]),
            mock.patch.object(update, "_os_release_info", return_value=("pop", "pop-22.04")),
        ):
            self.assertTrue(update.pick_asset(rel_deb, "deb").endswith("/OpenDisco-2.1.0-ubuntu-26.04-amd64.deb"))

        rel_rpm = _release(
            "2.1.0",
            assets=["OpenDisco-2.1.0-fedora-41-aarch64.rpm", "OpenDisco-2.1.0-fedora-42-aarch64.rpm"],
        )
        with (
            mock.patch.object(update.platform, "machine", return_value="arm64"),
            mock.patch.object(update, "asset_names", return_value=[]),
            mock.patch.object(update, "_os_release_info", return_value=("fedora", "fedora-41")),
        ):
            self.assertTrue(update.pick_asset(rel_rpm, "rpm").endswith("/OpenDisco-2.1.0-fedora-41-aarch64.rpm"))

    def test_install_tarball_manifest_and_rollback_preserves_original_error(self):
        install_dir = self.tmp / "app"
        install_dir.mkdir()
        (install_dir / "old-shipped.txt").write_text("stale")
        (install_dir / "user-data.txt").write_text("keep-me")
        (install_dir / ".opendisco-manifest").write_text("old-shipped.txt\n.opendisco-manifest\n")

        # Build a valid new release tarball (with opendisco launcher + src/opendisco/__init__.py)
        arc = self.tmp / "new.tar.gz"
        staging = self.tmp / "stage"
        top = staging / "opendisco-2.1.0"
        (top / "src" / "opendisco").mkdir(parents=True)
        (top / "src" / "opendisco" / "__init__.py").write_text('__version__ = "2.1.0"\n')
        (top / "opendisco").write_text("#!/bin/sh\n")
        (top / ".opendisco-manifest").write_text("opendisco\nsrc\n.opendisco-manifest\n")
        with tarfile.open(arc, "w:gz") as tf:
            tf.add(top, arcname="opendisco-2.1.0")

        update.install_tarball(arc, install_dir, "2.1.0", log=lambda m: None)
        self.assertTrue((install_dir / "opendisco").is_file())
        self.assertTrue((install_dir / "user-data.txt").is_file())
        self.assertFalse((install_dir / "old-shipped.txt").exists())

        # Rollback OSError preserves original UpdateError (when new.rename(folder) fails with OSError)
        logs = []
        real_rename = Path.rename

        def flaky_rename(self_p, target):
            if "-replaced-" in self_p.name:
                raise OSError(5, "rollback disk error")
            if self_p.name == "opendisco-2.1.0":
                raise OSError(13, "simulated install failure")
            return real_rename(self_p, target)

        with mock.patch.object(Path, "rename", flaky_rename):
            with self.assertRaises(update.UpdateError) as ctx:
                update.install_tarball(arc, install_dir, "2.1.0", log=logs.append)
        self.assertIn("simulated install failure", str(ctx.exception))
        self.assertTrue(any("rollback failed" in m for m in logs))

    def test_relaunch_after_exit_bounded_shell_loop(self):
        captured = {}

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = cmd

        with mock.patch.object(update.subprocess, "Popen", side_effect=fake_popen):
            update.relaunch_after_exit(["/usr/bin/opendisco"])
        script = captured["cmd"][2]
        self.assertIn("300", script)
        self.assertIn("sleep 0.2 2>/dev/null || sleep 1", script)

    @needs_cryptography

    def test_concurrent_updatekey_write_atomic_0600(self):
        target = self.tmp / "update-key.pending"
        _priv, _pem, pub_raw = _ed25519_keypair()
        key_text = base64.urlsafe_b64encode(pub_raw).decode("ascii").rstrip("=")

        def writer(i):
            updatekey._write(target, key_text, f"2.1.{i}")

        with ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(writer, range(10)))
        self.assertTrue(target.is_file())
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        lines = target.read_text().splitlines()
        self.assertEqual(lines[0], key_text)
        self.assertRegex(lines[1], r"^2\.1\.\d+$")

    @needs_cryptography

    def test_tls_load_system_roots_skips_corrupt_pem_and_dedups_symlinks(self):
        cert_dir = self.tmp / "certs"
        cert_dir.mkdir()
        valid_pem = _make_ca_cert_pem("OpenDisco Test CA")
        corrupt_pem = "-----BEGIN CERTIFICATE-----\nNOT_VALID_BASE64!!!\n-----END CERTIFICATE-----\n"

        good_file = cert_dir / "01-good.pem"
        good_file.write_text(valid_pem)
        (cert_dir / "02-corrupt.pem").write_text(corrupt_pem)
        (cert_dir / "03-link.pem").symlink_to(good_file)

        blocks = list(tls._iter_folder_certs(str(cert_dir)))
        self.assertEqual(len(blocks), 2)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with (
            mock.patch.object(tls, "CA_FILES", ()),
            mock.patch.object(tls, "CA_DIRS", (str(cert_dir),)),
        ):
            loaded_from = tls._load_system_roots(ctx)
        self.assertEqual(loaded_from, str(cert_dir))
        self.assertEqual(ctx.cert_store_stats()["x509_ca"], 1)


class TestPackagingScriptsAndWorkflows(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_forgejo_release_https_only_signed_and_streaming_multipart(self):
        fr = _load_script("forgejo_release_mod", "packaging/forgejo_release.py")
        self.assertIn("RELEASE.json", fr.SIGNED)

        fake_release = {
            "assets": [
                {"name": "OpenDisco-2.1.0.tar.gz", "browser_download_url": "http://git.nekohosting.moe/a.tar.gz"}
            ]
        }
        with (
            mock.patch.dict("os.environ", {"FORGEJO_SERVER": "https://git.nekohosting.moe", "FORGEJO_REPO": "o/r", "FORGEJO_TOKEN": "tok"}),
            mock.patch.object(fr, "api", return_value=fake_release),
        ):
            with self.assertRaises(SystemExit):
                fr.download("v2.1.0", self.tmp)

        received = {}

        class UploadHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                cl = int(self.headers.get("Content-Length", "0"))
                received["length"] = cl
                received["body"] = self.rfile.read(cl)
                self.send_response(201)
                self.end_headers()

        srv = socketserver.TCPServer(("127.0.0.1", 0), UploadHandler)
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        try:
            payload_file = self.tmp / "asset.bin"
            payload_file.write_bytes(b"STREAM-BYTES-" * 200)
            head = b"--boundary123\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"asset.bin\"\r\n\r\n"
            tail = b"\r\n--boundary123--\r\n"
            mp = fr._MultipartFile(head, payload_file, tail)
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{srv.server_address[1]}/upload",
                    data=mp,
                    headers={
                        "Content-Type": "multipart/form-data; boundary=boundary123",
                        "Content-Length": str(len(mp)),
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    self.assertEqual(resp.status, 201)
            finally:
                mp.close()
        finally:
            t.join(timeout=2.0)
            srv.server_close()

        self.assertEqual(received["length"], len(received["body"]))
        self.assertIn(b"STREAM-BYTES-" * 200, received["body"])

    def test_build_packages_rpm_changelog_and_tarball_manifest(self):
        bp = _load_script("build_packages_mod", "packaging/linux/build_packages.py")
        changelog_text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        out = bp.rpm_changelog(changelog_text)
        self.assertNotIn("Unreleased", out)
        headers = [ln for ln in out.splitlines() if ln.startswith("* ")]
        self.assertGreaterEqual(len(headers), 20)
        self.assertIn(f"{bp.app_version()}-1", headers[0])  # the newest release comes first
        self.assertIn("1.8.3-1", "\n".join(headers))
        for h in headers:
            self.assertRegex(h, r"^\* (Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ")

        tar_path = bp.build_tarball(self.tmp, "2.0.0")
        self.assertTrue(tar_path.is_file())
        with tarfile.open(tar_path, "r:gz") as tf:
            names = tf.getnames()
            prefix = names[0].split("/", 1)[0]
            manifest_member = f"{prefix}/.opendisco-manifest"
            self.assertIn(manifest_member, names)
            manifest_lines = [
                ln.strip() for ln in tf.extractfile(manifest_member).read().decode().splitlines() if ln.strip()
            ]
            top_entries = {n.split("/", 2)[1] for n in names if "/" in n}
            self.assertEqual(set(manifest_lines), top_entries)

    def test_fetch_xterm_https_only_and_committed_sha512(self):
        fx = _load_script("fetch_xterm_mod", "packaging/fetch_xterm.py")
        with self.assertRaises(SystemExit):
            fx.get("http://registry.npmjs.org/@xterm/xterm")
        for pkg_name, pkg_ver, _files in fx.PACKAGES:
            self.assertIn((pkg_name, pkg_ver), fx.EXPECTED_SHA512)
            self.assertTrue(fx.EXPECTED_SHA512[(pkg_name, pkg_ver)].startswith("sha512-"))

    def test_workflow_yaml_and_bash_syntax_valid(self):
        wf_dir = REPO_ROOT / ".forgejo" / "workflows"
        wf_files = sorted(wf_dir.glob("*.yml"))
        self.assertGreaterEqual(len(wf_files), 4)

        yaml_py = None
        if importlib.util.find_spec("yaml") is not None:
            yaml_py = sys.executable
        else:
            if Path("/usr/bin/python3").is_file():
                chk = subprocess.run(["/usr/bin/python3", "-c", "import yaml"], capture_output=True)
                if chk.returncode == 0:
                    yaml_py = "/usr/bin/python3"

        if yaml_py is not None:
            script = (
                "import re, subprocess, sys, yaml\n"
                "from pathlib import Path\n"
                "for p in sys.argv[1:]:\n"
                "    doc = yaml.safe_load(Path(p).read_text())\n"
                "    assert isinstance(doc, dict) and 'jobs' in doc, p\n"
                "    for j in doc['jobs'].values():\n"
                "        for s in (j.get('steps') or []):\n"
                "            if s.get('run'):\n"
                "                body = re.sub(r'\\$\\{\\{[^}]+\\}\\}', 'X', s['run'])\n"
                "                r = subprocess.run(['bash', '-n'], input=body, text=True, capture_output=True)\n"
                "                assert r.returncode == 0, (p, r.stderr)\n"
            )
            res = subprocess.run([yaml_py, "-c", script, *[str(f) for f in wf_files]], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
        else:
            for f in wf_files:
                text = f.read_text()
                self.assertRegex(text, r"(?m)^jobs:\s*$")


class TestWave4UpdaterAndPackagingRegressions(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    @needs_cryptography

    def test_w4b_4_prerelease_to_final_prefix_collision_rejected(self):
        priv, priv_pem, pub_raw = _ed25519_keypair()
        # 1. update.verify_sums MUST reject signed 2.1.0-rc.1 SHA256SUMS replayed as final 2.1.0
        rc_name = "OpenDisco-2.1.0-rc.1-linux.tar.gz"
        sums = f"{hashlib.sha256(b'rc-payload').hexdigest()}  {rc_name}\n".encode("utf-8")
        sig = base64.b64encode(priv.sign(sums)) + b"\n"
        files = {"SHA256SUMS": sums, "SHA256SUMS.sig": sig}
        rel_final = _release("2.1.0", "v2.1.0", assets=[rc_name, "SHA256SUMS", "SHA256SUMS.sig"])
        with (
            mock.patch.object(update.signing, "public_key", return_value=pub_raw),
            mock.patch.object(update, "_small", side_effect=lambda u, *a, **kw: files[u.rsplit("/", 1)[-1]]),
        ):
            with self.assertRaises(update.UpdateError):
                update.verify_sums(rel_final, "k")

        # Valid prerelease 2.1.0-rc.1 verifies cleanly when claimed as 2.1.0-rc.1
        rel_rc = _release("2.1.0-rc.1", "v2.1.0-rc.1", assets=[rc_name, "SHA256SUMS", "SHA256SUMS.sig"])
        with (
            mock.patch.object(update.signing, "public_key", return_value=pub_raw),
            mock.patch.object(update, "_small", side_effect=lambda u, *a, **kw: files[u.rsplit("/", 1)[-1]]),
        ):
            parsed = update.verify_sums(rel_rc, "k")
        self.assertIn(rc_name, parsed)

        # 2. sign_release.py MUST reject mixed 2.1.0 + 2.1.0-rc.1 directory (both with --tag and without)
        sr = _load_script("sign_release_w4b4", "packaging/sign_release.py")
        mixed = self.tmp / "mixed"
        mixed.mkdir()
        (mixed / "OpenDisco-2.1.0-linux.tar.gz").write_bytes(b"final")
        (mixed / "OpenDisco-2.1.0-rc.1-linux.tar.gz").write_bytes(b"rc1")
        (mixed / updatekey.NAME).write_text(base64.urlsafe_b64encode(pub_raw).decode("ascii").rstrip("=") + "\n")
        for argv in (
            ["sign_release.py", str(mixed), "--tag", "v2.1.0"],
            ["sign_release.py", str(mixed)],
        ):
            with (
                mock.patch.dict("os.environ", {"OPENDISCO_RELEASE_SIGNING_KEY": priv_pem.decode("ascii")}),
                mock.patch.object(sr.signing, "public_key", return_value=pub_raw),
                mock.patch.object(sys, "argv", argv),
            ):
                with self.assertRaises(SystemExit):
                    sr.main()

    def test_w4b_8_forgejo_release_api_refuses_http_redirects(self):
        fr = _load_script("forgejo_release_w4b8", "packaging/forgejo_release.py")
        import urllib.error

        handler = fr._NoRedirect()
        req = urllib.request.Request("https://git.nekohosting.moe/api/v1/repos/o/r/releases")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/steal")
        self.assertEqual(ctx.exception.code, 302)

        # Verify api() builds opener with _NoRedirect (not plain urlopen)
        opened_handlers = []

        class _FakeOpener:
            def open(self, request, timeout=None):
                raise urllib.error.HTTPError(request.full_url, 302, "refusing to follow a redirect (302)", {}, None)

        def fake_build_opener(*handlers):
            opened_handlers.extend(handlers)
            return _FakeOpener()

        with (
            mock.patch.dict(
                "os.environ",
                {"FORGEJO_SERVER": "https://git.nekohosting.moe", "FORGEJO_REPO": "o/r", "FORGEJO_TOKEN": "SECRET"},
            ),
            mock.patch.object(fr.urllib.request, "build_opener", side_effect=fake_build_opener),
        ):
            with self.assertRaises(urllib.error.HTTPError):
                fr.api("GET", "/releases")
        self.assertIn(fr._NoRedirect, opened_handlers)

    def test_w4b_10_ci_workflows_strip_cr_and_mask_keystore_base64(self):
        rel_yml = (REPO_ROOT / ".forgejo" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("line=${line%$'\\r'}", rel_yml)
        and_yml = (REPO_ROOT / ".forgejo" / "workflows" / "build-android.yml").read_text(encoding="utf-8")
        self.assertIn('done <<< "$OPENDISCO_KEYSTORE_BASE64"', and_yml)
        self.assertIn("line=${line%$'\\r'}", and_yml)

    def test_w4b_11_build_installer_strips_prerelease_for_viproductversion(self):
        src = (REPO_ROOT / "packaging" / "windows" / "build_installer.py").read_text(encoding="utf-8")
        self.assertIn('version.split("-", 1)[0]', src)
        version = "2.1.0-rc.1"
        base_ver = version.split("-", 1)[0]
        numeric = ".".join((base_ver.split(".") + ["0"] * 4)[:4])
        self.assertEqual(numeric, "2.1.0.0")


if __name__ == "__main__":
    unittest.main()
