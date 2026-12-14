"""Headless tests for i18n, terms, and packaging/i18n_check.py catalog completeness (#92)."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from opendisco import i18n, terms  # noqa: E402


class TestI18nBehavior(unittest.TestCase):
    def setUp(self):
        self._orig_lang = i18n.language

    def tearDown(self):
        i18n.set_language(self._orig_lang)

    def test_catalog_loading_and_tr_placeholder_safety(self):
        from unittest import mock

        for lang in ("en", "es", "pt-BR", "ja"):
            i18n.set_language(lang)
            self.assertEqual(i18n.language, lang)
            translated = i18n._("Settings")
            self.assertTrue(translated)
            formatted = i18n.tr("{count} taking a factory login", count=3)
            self.assertIn("3", formatted)

        # Mismatched placeholder in translated catalog safely falls back to English template
        with mock.patch.dict(i18n._catalog, {"Hello {name}": "Hola {wrong_placeholder}"}):
            self.assertEqual(i18n.tr("Hello {name}", name="World"), "Hello World")

    def test_match_and_choose(self):
        self.assertEqual(i18n.match("es-MX"), "es")
        self.assertEqual(i18n.match("pt_BR"), "pt-BR")
        self.assertEqual(i18n.match("ja-JP"), "ja")
        self.assertEqual(i18n.match("en-US"), "en")
        self.assertEqual(i18n.choose("es"), "es")
        self.assertEqual(i18n.choose("ja"), "ja")

    def test_a_hand_edited_language_setting_is_the_systems(self):
        # settings.json's "language" as a list or object stopped startup with a TypeError (#103)
        with mock.patch.object(i18n, "system_languages", return_value=[]):
            for value in ([], {}, None, 7, "xx", "system"):
                with self.subTest(value=value):
                    self.assertEqual(i18n.choose(value), i18n.ENGLISH)
                    self.assertEqual(i18n.setting_value(value), i18n.SYSTEM)
        for code in i18n.LANGUAGES:
            self.assertEqual(i18n.setting_value(code), code)

    def test_fill_english_and_japanese_wide_cjk_wrapping(self):
        en_wrapped = i18n.fill("This is a moderately long sentence that should wrap cleanly across lines.", 25)
        self.assertIn("\n", en_wrapped)
        for line in en_wrapped.splitlines():
            self.assertLessEqual(i18n.width(line), 25)

        # Japanese CJK wrapping respects _NO_START / _NO_END punctuation rules
        ja_text = "これは日本語の長いテスト文章です。行頭禁則文字「」や句読点が適切に折り返されることを確認します。"
        ja_wrapped = i18n.fill(ja_text, 20)
        lines = ja_wrapped.splitlines()
        self.assertGreater(len(lines), 1)
        for line in lines[1:]:
            self.assertNotIn(line[0], i18n._NO_START)


class TestTermsAcceptanceAndPermissions(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_terms_record_accepted_agreed_digest_and_kept_trimming(self):
        folder = self.tmp / "terms_data"
        self.assertFalse(terms.agreed(folder))
        self.assertEqual(terms.accepted(folder), [])
        self.assertTrue(terms.shown())
        self.assertEqual(len(terms.digest()), 64)

        rec = terms.record(folder, via="cli", platform="linux", channel="forgejo", language="en")
        self.assertEqual(rec["via"], "cli")
        self.assertTrue(terms.agreed(folder))
        self.assertEqual(len(terms.accepted(folder)), 1)
        self.assertTrue((folder / terms.RECORD).is_file())

        # Writing more than terms.KEPT records trims history to terms.KEPT
        for i in range(terms.KEPT + 5):
            terms.record(folder, via=f"run-{i}", platform="linux")
        self.assertLessEqual(len(terms.accepted(folder)), terms.KEPT)

    def test_terms_private_hardens_existing_dir(self):
        target = self.tmp / "priv_dir"
        target.mkdir(mode=0o755)
        terms.private(target)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)


class TestI18nCheckScript(unittest.TestCase):
    def test_i18n_check_all_catalogs_complete(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / "packaging" / "i18n_check.py")],
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
        )
        self.assertEqual(res.returncode, 0, f"i18n_check failed:\nstdout={res.stdout}\nstderr={res.stderr}")
        self.assertIn("all catalogs complete", res.stdout)


if __name__ == "__main__":
    unittest.main()
