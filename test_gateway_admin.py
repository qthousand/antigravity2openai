import json
import os
import re
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

# Isolate data directory before importing bridge so tests leave the repo clean.
_TEST_TMP = tempfile.TemporaryDirectory()
os.environ["AGY_DATA_DIR"] = _TEST_TMP.name
os.environ["AGY_AUTO_INSTALL"] = "0"

import account_pool  # noqa: E402
import bridge  # noqa: E402

_PRIVACY_RE = re.compile(
    r"/data/home|acp-native-pro-test|carneiro|feras|rhianne|ahvfm|3250325|instabox|ibk_|github_pat_",
    re.I,
)


class TestGatewayAdminAndPrivacy(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        bridge.DATA_DIR = root
        bridge.PROFILES_DIR = root / "profiles"
        bridge.SESSION_ROOT = root / "sessions"
        bridge.BIN_DIR = root / "bin"
        bridge.HOME = root / "default_home"
        bridge.TOKEN_FILE = root / "gateway-token"
        bridge.AUTH_FILE = root / "gemini-api-key"
        for d in (bridge.DATA_DIR, bridge.PROFILES_DIR, bridge.SESSION_ROOT, bridge.BIN_DIR):
            d.mkdir(parents=True, exist_ok=True)
        bridge.POOL = account_pool.AccountPool(
            profiles_dir=bridge.PROFILES_DIR,
            legacy_home=bridge.HOME,
            agy_bin=None,
        )
        bridge.sessions.clear()
        os.environ.pop("AGY_REQUIRE_LOCAL_AUTH", None)
        os.environ.pop("GATEWAY_API_KEY", None)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_webui_renders_200(self):
        client = TestClient(bridge.APP, client=("127.0.0.1", 12345))
        r1 = client.get("/")
        self.assertEqual(r1.status_code, 200)
        self.assertIn("Antigravity2OpenAI", r1.text)
        r2 = client.get("/ui")
        self.assertEqual(r2.status_code, 200)
        self.assertIn("Antigravity2OpenAI", r2.text)

    def test_local_bootstrap_vs_remote_401_auth(self):
        local_client = TestClient(bridge.APP, client=("127.0.0.1", 12345))
        boot = local_client.get("/api/admin/bootstrap")
        self.assertEqual(boot.status_code, 200)
        boot_data = boot.json()
        self.assertTrue(boot_data["loopback_auto_auth"])
        api_key = boot_data["api_key"]
        self.assertTrue(api_key.startswith("sk-agy-"))

        # Proxy header must disable loopback auto-auth even from 127.0.0.1.
        proxied = local_client.get(
            "/api/admin/bootstrap",
            headers={"X-Forwarded-For": "203.0.113.9"},
        )
        self.assertEqual(proxied.status_code, 200)
        self.assertEqual(proxied.json(), {"loopback_auto_auth": False})

        # Remote IP must also get loopback_auto_auth=False and 401 without Bearer key.
        remote_client = TestClient(bridge.APP, client=("203.0.113.50", 54321))
        remote_boot = remote_client.get("/api/admin/bootstrap")
        self.assertEqual(remote_boot.status_code, 200)
        self.assertEqual(remote_boot.json(), {"loopback_auto_auth": False})

        unauth_status = remote_client.get("/api/admin/status")
        self.assertEqual(unauth_status.status_code, 401)

        wrong_auth = remote_client.get(
            "/api/admin/status",
            headers={"Authorization": "Bearer wrong-key"},
        )
        self.assertEqual(wrong_auth.status_code, 401)

        ok_status = remote_client.get(
            "/api/admin/status",
            headers={"Authorization": f"Bearer {api_key}"},
        )
        self.assertEqual(ok_status.status_code, 200)
        self.assertEqual(ok_status.json()["api_key"], api_key)

    def test_import_json_bundle_and_bare_token_and_delete(self):
        client = TestClient(bridge.APP, client=("127.0.0.1", 12345))
        api_key = client.get("/api/admin/bootstrap").json()["api_key"]
        headers = {"Authorization": f"Bearer {api_key}"}

        # 1. Full bundle with Windows-only writer_id that must be stripped
        full_bundle = {
            "token": {
                "access_token": "ya29.dummy-access",
                "refresh_token": "1//dummy-refresh",
                "expiry": "2026-12-31T00:00:00Z",
            },
            "auth_method": "consumer",
            "id_token_email": "alice@example.com",
            "writer_id": "win-machine-id-should-strip",
        }
        imp1 = client.post(
            "/api/admin/accounts/import",
            headers=headers,
            json={"credential": json.dumps(full_bundle)},
        )
        self.assertEqual(imp1.status_code, 200)
        d1 = imp1.json()
        self.assertTrue(d1["ok"])
        self.assertEqual(d1["email"], "alice@example.com")
        slug1 = d1["slug"]

        home1 = bridge.PROFILES_DIR / slug1 / "home"
        tok_file = home1 / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
        self.assertTrue(tok_file.is_file())
        saved_tok = json.loads(tok_file.read_text(encoding="utf-8"))
        self.assertNotIn("writer_id", saved_tok)
        self.assertTrue((home1 / ".gemini" / "antigravity-cli" / "installation_id").is_file())
        self.assertTrue((home1 / ".gemini" / "antigravity-cli" / "jetski_state.pbtxt").is_file())
        self.assertTrue((home1 / ".gemini" / "config" / "config.json").is_file())

        # 2. Bare token dict with explicit email override
        bare = {"access_token": "ya29.bare-access", "refresh_token": "1//bare-refresh"}
        imp2 = client.post(
            "/api/admin/accounts/import",
            headers=headers,
            json={"credential": bare, "email": "bob@example.com"},
        )
        self.assertEqual(imp2.status_code, 200)
        self.assertEqual(imp2.json()["email"], "bob@example.com")
        self.assertEqual(imp2.json()["pool"]["total"], 2)

        # 3. Delete one account
        dele = client.delete(f"/api/admin/accounts/{slug1}", headers=headers)
        self.assertEqual(dele.status_code, 200)
        self.assertEqual(dele.json()["pool"]["total"], 1)
        self.assertFalse((bridge.PROFILES_DIR / slug1).exists())

    def test_key_rotation(self):
        client = TestClient(bridge.APP, client=("127.0.0.1", 12345))
        old_key = client.get("/api/admin/bootstrap").json()["api_key"]
        rot = client.post(
            "/api/admin/key/rotate",
            headers={"Authorization": f"Bearer {old_key}"},
            json={},
        )
        self.assertEqual(rot.status_code, 200)
        new_key = rot.json()["api_key"]
        self.assertNotEqual(new_key, old_key)
        self.assertEqual(
            client.get("/api/admin/status", headers={"Authorization": f"Bearer {old_key}"}).status_code,
            401,
        )
        self.assertEqual(
            client.get("/api/admin/status", headers={"Authorization": f"Bearer {new_key}"}).status_code,
            200,
        )

    def test_privacy_sanitization_all_repo_files(self):
        repo_dir = Path(__file__).resolve().parent
        skip_dirs = {".venv", "data", "__pycache__", ".git", ".pytest_cache"}
        hits = []
        for path in repo_dir.rglob("*"):
            if any(part in skip_dirs for part in path.parts):
                continue
            if not path.is_file():
                continue
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            # Skip matching our own regex literal inside test_gateway_admin.py
            if path.name == "test_gateway_admin.py":
                lines = [
                    ln for ln in content.splitlines()
                    if "_PRIVACY_RE" not in ln and "r\"/data/home" not in ln
                ]
                content = "\n".join(lines)
            m = _PRIVACY_RE.search(content)
            if m:
                hits.append(f"{path.name}: {m.group(0)}")
        self.assertEqual(hits, [], f"Privacy leak patterns found: {hits}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
