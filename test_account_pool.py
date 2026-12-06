import asyncio
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

from account_pool import (
    AccountPool,
    AccountProfile,
    _parse_group_buckets,
    classify_failover_error,
    mask_email,
    quota_group_for_model,
)


class TestAccountPool(unittest.TestCase):
    def test_quota_group_for_model(self):
        self.assertEqual(quota_group_for_model("gemini-4-neon"), "gemini")
        self.assertEqual(quota_group_for_model("antigravity-default"), "gemini")
        self.assertEqual(quota_group_for_model("claude-sonnet-5-5"), "3p")
        self.assertEqual(quota_group_for_model("claude-opus-5-5"), "3p")
        self.assertEqual(quota_group_for_model("gpt-5"), "3p")
        self.assertEqual(quota_group_for_model("o3-mini"), "3p")

    def test_classify_failover_error(self):
        self.assertEqual(classify_failover_error("Please sign in to continue"), "auth")
        self.assertEqual(classify_failover_error("Unauthenticated request", -32000), "auth")
        self.assertEqual(classify_failover_error("oauth invalid_grant"), "auth")
        self.assertEqual(classify_failover_error("Token expired or revoked"), "auth")
        self.assertEqual(classify_failover_error("PERMISSION_DENIED: missing billing"), "auth")

        self.assertEqual(classify_failover_error("Some error", 429), "quota")
        self.assertEqual(classify_failover_error("HTTP 429 Too Many Requests"), "quota")
        self.assertEqual(classify_failover_error("RESOURCE_EXHAUSTED: quota exceeded"), "quota")
        self.assertEqual(classify_failover_error("You have hit your weekly limit"), "quota")
        self.assertEqual(classify_failover_error("5-hour limit reached"), "quota")
        self.assertEqual(classify_failover_error("Model overloaded / no capacity"), "quota")

        self.assertIsNone(classify_failover_error("Invalid JSON syntax", -32602))
        self.assertIsNone(classify_failover_error("Context length exceeded"))

    def test_threshold_strict_greater_than_5_percent(self):
        now = time.time()
        acc = AccountProfile(slug="alice", email="alice@example.com", home_dir=Path("/tmp"))
        acc.gemini_fraction = 0.05
        self.assertFalse(acc.is_eligible("gemini", now))
        acc.gemini_fraction = 0.051
        self.assertTrue(acc.is_eligible("gemini", now))

        acc.cooldown_until["gemini"] = now + 60
        self.assertFalse(acc.is_eligible("gemini", now))

    def test_disabled_bucket_handling(self):
        frac, rt = _parse_group_buckets([
            {"id": "3p-weekly", "remaining_fraction": 0, "reset_time": "2026-12-07T10:19:57Z"},
            {"id": "3p-5h", "disabled": True, "remaining_fraction": 1},
        ])
        self.assertEqual(frac, 0.0)
        self.assertEqual(rt, "2026-12-07T10:19:57Z")

        frac2, _ = _parse_group_buckets([
            {"id": "a", "disabled": True, "remaining_fraction": 1},
            {"id": "b", "disabled": True, "remaining_fraction": 0.9},
        ])
        self.assertEqual(frac2, 0.0)

        frac3, rt3 = _parse_group_buckets([
            {"id": "weekly", "remaining_fraction": 0.95, "reset_time": "2026-12-13T02:10:03Z"},
            {"id": "5h", "remaining_fraction": 0.88, "reset_time": "2026-12-06T07:10:03Z"},
        ])
        self.assertAlmostEqual(frac3, 0.88)
        self.assertEqual(rt3, "2026-12-06T07:10:03Z")

    def test_round_robin_and_3p_skipping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles = root / "profiles"
            legacy = root / "legacy"
            for slug in ("alice", "bob", "charlie", "revoked"):
                h = profiles / slug / "home" / ".gemini" / "antigravity-cli"
                h.mkdir(parents=True)
                (h / "antigravity-oauth-token").write_text(
                    json.dumps({"id_token_email": f"{slug}@example.com"}),
                    encoding="utf-8",
                )

            pool = AccountPool(profiles_dir=profiles, legacy_home=legacy)
            self.assertEqual(sorted(pool.accounts), ["alice", "bob", "charlie", "revoked"])

            pool.accounts["revoked"].auth_ok = False
            pool.accounts["bob"].gemini_fraction = 0.881
            pool.accounts["bob"].third_party_fraction = 0.0
            pool.accounts["alice"].gemini_fraction = 0.964
            pool.accounts["alice"].third_party_fraction = 0.462
            pool.accounts["charlie"].gemini_fraction = 1.0
            pool.accounts["charlie"].third_party_fraction = 1.0

            gem_picks = [pool.select_account("gemini-4-neon").slug for _ in range(6)]
            self.assertEqual(
                gem_picks,
                [
                    "alice", "bob", "charlie",
                    "alice", "bob", "charlie",
                ],
            )

            tp_picks = [pool.select_account("claude-sonnet-5-5").slug for _ in range(4)]
            self.assertEqual(
                tp_picks,
                ["alice", "charlie", "alice", "charlie"],
            )
            self.assertNotIn("bob", tp_picks)
            self.assertNotIn("revoked", tp_picks)

            # Sticky session preserved when eligible
            sticky = pool.select_account("gemini-4-neon", preferred_slug="bob")
            self.assertEqual(sticky.slug, "bob")

            # Migrates off bob when switching to claude
            migrated = pool.select_account("claude-sonnet-5-5", preferred_slug="bob")
            self.assertIn(migrated.slug, ("alice", "charlie"))

            # Explicit selection by slug or email prefix
            self.assertEqual(pool.select_account("claude-sonnet-5-5", explicit_slug="bob").slug, "bob")
            self.assertEqual(pool.select_account("gemini-4-neon", explicit_slug="charlie@example.com").slug, "charlie")
            with self.assertRaises(KeyError):
                pool.select_account("gemini-4-neon", explicit_slug="nonexistent")

            # Fallback when all accounts <= 5%
            pool.accounts["alice"].third_party_fraction = 0.03
            pool.accounts["charlie"].third_party_fraction = 0.02
            fb = pool.select_account("claude-sonnet-5-5")
            self.assertEqual(fb.slug, "alice")

    def test_mask_email(self):
        self.assertEqual(mask_email("charlie@example.com"), "cha***@example.com")
        self.assertEqual(mask_email("ab@example.com"), "a***@example.com")

    def test_async_refresh_with_mock_agy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles = root / "profiles"
            for slug in ("good", "bad"):
                (profiles / slug / "home").mkdir(parents=True)

            mock_py = root / "mock_agy.py"
            mock_py.write_text(
                "import json, os, sys\n"
                "home = os.environ.get('HOME', '')\n"
                "if 'bad' in home.replace('\\\\', '/').split('/'):\n"
                "    sys.stderr.write('Error: Please sign in to view account usage.\\n')\n"
                "    sys.exit(1)\n"
                "print(json.dumps({\n"
                "    'status': 'SUCCESS',\n"
                "    'command': {'data': {'groups': [\n"
                "        {'name': 'Gemini Models', 'buckets': [{'id': 'g-w', 'remaining_fraction': 0.9, 'reset_time': '2026-12-13T00:00:00Z'}]},\n"
                "        {'name': 'Claude and GPT models', 'buckets': [{'id': '3p-w', 'remaining_fraction': 0, 'reset_time': '2026-12-07T00:00:00Z'}, {'id': '3p-5h', 'disabled': True, 'remaining_fraction': 1}]}\n"
                "    ]}}\n"
                "}))\n",
                encoding="utf-8",
            )

            if sys.platform == "win32":
                mock_agy = root / "mock_agy.bat"
                mock_agy.write_text(f'@echo off\r\n"{sys.executable}" "{mock_py}" %*\r\n', encoding="utf-8")
            else:
                mock_agy = root / "mock_agy.sh"
                mock_agy.write_text(f'#!/usr/bin/env sh\nexec "{sys.executable}" "{mock_py}" "$@"\n', encoding="utf-8")
                os.chmod(mock_agy, 0o755)

            pool = AccountPool(profiles_dir=profiles, legacy_home=root / "none", agy_bin=mock_agy)
            asyncio.run(pool.refresh_all())
            self.assertFalse(pool.accounts["bad"].auth_ok)
            self.assertTrue(pool.accounts["good"].auth_ok)
            self.assertAlmostEqual(pool.accounts["good"].gemini_fraction, 0.9)
            self.assertEqual(pool.accounts["good"].third_party_fraction, 0.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
