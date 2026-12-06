"""Cross-platform Antigravity CLI auto-installer, headless OAuth login manager, and local credential extractor."""
from __future__ import annotations

import asyncio
import base64
import ctypes
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any

import httpx

MANIFEST_BASE = "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests"
_GOOGLE_AUTH_URL_RE = re.compile(r"https://accounts\.google\.com/o/oauth2/\S+")
_STALE_LOGIN_SECONDS = 600


def safe_chmod(path: Path, mode: int) -> None:
    """Apply POSIX file permissions best-effort (ignores OS errors on Windows)."""
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def get_default_data_dir() -> Path:
    env_dir = os.environ.get("AGY_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return Path(__file__).resolve().parent / "data"


def isolated_env_for_home(home_dir: Path, strip_display: bool = True) -> dict[str, str]:
    """Build an isolated subprocess environment pointing home/config dirs to home_dir."""
    keep_keys = {
        "PATH",
        "LANG",
        "LC_ALL",
        "TZ",
        "TERM",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
    }
    if not strip_display:
        keep_keys.update({"DISPLAY", "WAYLAND_DISPLAY"})
    env = {k: v for k, v in os.environ.items() if k in keep_keys}
    env["HOME"] = str(home_dir)
    env["XDG_CONFIG_HOME"] = str(home_dir / ".config")
    env["XDG_DATA_HOME"] = str(home_dir / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(home_dir / ".cache")
    if sys.platform == "win32":
        env["USERPROFILE"] = str(home_dir)
        env["APPDATA"] = str(home_dir / "AppData" / "Roaming")
        env["LOCALAPPDATA"] = str(home_dir / "AppData" / "Local")
    return env


def resolve_agy_bin(bin_dir: Path | None = None) -> Path | None:
    """Locate the official agy CLI binary across env, local bin dir, and OS install paths."""
    env_bin = os.environ.get("AGY_BIN", "").strip()
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p

    exe_name = "agy.exe" if sys.platform == "win32" else "agy"
    candidates: list[Path] = []
    if bin_dir is not None:
        candidates.append(Path(bin_dir) / exe_name)
    else:
        candidates.append(get_default_data_dir() / "bin" / exe_name)

    candidates.append(Path.home() / ".local" / "bin" / exe_name)

    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            candidates.append(Path(local_app) / "Programs" / "antigravity" / "resources" / "app" / "bin" / "agy.exe")

    for cand in candidates:
        if cand.is_file():
            return cand

    which_hit = shutil.which("agy")
    if which_hit:
        p = Path(which_hit)
        if p.is_file():
            return p
    return None


def detect_platform_key() -> tuple[str, str]:
    """Return (manifest_platform_key, target_executable_name) for the current OS/arch."""
    machine = platform.machine().lower()
    is_arm64 = machine in ("arm64", "aarch64")

    if sys.platform == "win32":
        return "windows_amd64", "agy.exe"
    if sys.platform == "darwin":
        return ("darwin_arm64" if is_arm64 else "darwin_amd64"), "agy"

    arch = "arm64" if is_arm64 else "amd64"
    musl_lib = Path("/lib/libc.musl-aarch64.so.1" if is_arm64 else "/lib/libc.musl-x86_64.so.1")
    suffix = "_musl" if musl_lib.exists() else ""
    return f"linux_{arch}{suffix}", "agy"


def _extract_binary_from_tar_gz(payload: bytes) -> bytes:
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            base = Path(member.name).name.lower()
            if base in ("antigravity", "agy", "antigravity.exe", "agy.exe"):
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                return fobj.read()
    raise RuntimeError("Official archive did not contain antigravity binary")


def _extract_binary_from_zip(payload: bytes) -> bytes:
    with zipfile.ZipFile(io.BytesIO(payload)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            base = Path(info.filename).name.lower()
            if base in ("antigravity.exe", "agy.exe", "antigravity", "agy"):
                return zf.read(info)
    raise RuntimeError("Official zip archive did not contain antigravity binary")


def ensure_agy_installed(target_dir: Path | None = None, force: bool = False) -> Path:
    """Download, SHA-512 verify, and install the official agy binary into target_dir."""
    dest_dir = Path(target_dir) if target_dir is not None else (get_default_data_dir() / "bin")
    dest_dir.mkdir(parents=True, exist_ok=True)
    platform_key, exe_name = detect_platform_key()
    target_path = dest_dir / exe_name

    if not force and target_path.is_file() and target_path.stat().st_size > 0:
        return target_path

    manifest_url = f"{MANIFEST_BASE}/{platform_key}.json"
    with httpx.Client(timeout=httpx.Timeout(30.0, read=180.0), follow_redirects=True) as client:
        m_resp = client.get(manifest_url)
        m_resp.raise_for_status()
        manifest = m_resp.json()

        download_url = (
            manifest.get("url")
            or manifest.get("download_url")
            or manifest.get("downloadUrl")
            or ""
        ).strip()
        expected_sha = str(manifest.get("sha512") or "").strip().lower()
        if not download_url or not expected_sha:
            raise RuntimeError(f"Invalid manifest payload from {manifest_url}")

        b_resp = client.get(download_url)
        b_resp.raise_for_status()
        payload = b_resp.content

    actual_sha = hashlib.sha512(payload).hexdigest().lower()
    if actual_sha != expected_sha:
        raise RuntimeError(f"SHA-512 mismatch for {platform_key}: expected {expected_sha[:16]}..., got {actual_sha[:16]}...")

    low_url = download_url.lower()
    if low_url.endswith(".tar.gz") or low_url.endswith(".tgz") or payload[:2] == b"\x1f\x8b":
        binary_bytes = _extract_binary_from_tar_gz(payload)
    elif low_url.endswith(".zip") or payload[:4] == b"PK\x03\x04":
        binary_bytes = _extract_binary_from_zip(payload)
    else:
        binary_bytes = payload

    tmp_path = dest_dir / f".{exe_name}.{uuid.uuid4().hex[:8]}.tmp"
    tmp_path.write_bytes(binary_bytes)
    safe_chmod(tmp_path, 0o755)
    os.replace(tmp_path, target_path)
    safe_chmod(target_path, 0o755)
    return target_path


def _decode_jwt_email(token_str: str) -> str:
    if not token_str or "." not in token_str:
        return ""
    parts = token_str.split(".")
    if len(parts) < 2:
        return ""
    payload_b64 = parts[1]
    padding = "=" * (-len(payload_b64) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload_b64 + padding)
        claims = json.loads(decoded.decode("utf-8"))
        return str(claims.get("email") or "").strip()
    except Exception:
        return ""


def resolve_oauth_email(oauth_dict: dict[str, Any]) -> str:
    """Resolve account email from OAuth metadata, id_token JWT, or Google userinfo."""
    for key in ("id_token_email", "email"):
        val = str(oauth_dict.get(key) or "").strip()
        if val:
            return val

    tok = oauth_dict.get("token")
    if isinstance(tok, dict):
        for key in ("id_token_email", "email"):
            val = str(tok.get(key) or "").strip()
            if val:
                return val
        id_tok = str(tok.get("id_token") or "").strip()
        jwt_email = _decode_jwt_email(id_tok)
        if jwt_email:
            return jwt_email

        access_token = str(tok.get("access_token") or "").strip()
        if access_token:
            try:
                with httpx.Client(timeout=httpx.Timeout(10.0)) as client:
                    resp = client.get(
                        "https://www.googleapis.com/oauth2/v2/userinfo",
                        headers={"Authorization": f"Bearer {access_token}"},
                    )
                    if resp.status_code == 200:
                        email = str(resp.json().get("email") or "").strip()
                        if email:
                            return email
            except Exception:
                pass

    return f"account_{uuid.uuid4().hex[:6]}"


def _slug_for_email(profiles_dir: Path, email: str) -> str:
    base = re.sub(r"[^a-z0-9_-]+", "_", email.strip().lower()).strip("_")
    if not base:
        base = f"account_{uuid.uuid4().hex[:6]}"
    base = base[:56]

    # Reuse existing directory if it already belongs to the same email.
    if profiles_dir.is_dir():
        for tok_file in profiles_dir.glob("*/home/.gemini/antigravity-cli/antigravity-oauth-token"):
            try:
                existing = json.loads(tok_file.read_text(encoding="utf-8"))
                if str(existing.get("id_token_email") or "").strip().lower() == email.strip().lower():
                    return tok_file.parents[3].name
            except Exception:
                continue

    candidate = base
    if (profiles_dir / candidate).exists():
        suffix = hashlib.sha256(email.encode("utf-8")).hexdigest()[:6]
        candidate = f"{base[:48]}_{suffix}"
    return candidate


def _sanitize_oauth_dict(oauth_dict: dict[str, Any], email: str) -> dict[str, Any]:
    cleaned = json.loads(json.dumps(oauth_dict))
    cleaned.pop("writer_id", None)
    if isinstance(cleaned.get("token"), dict):
        cleaned["token"].pop("writer_id", None)
    if email:
        cleaned["id_token_email"] = email
    return cleaned


def install_profile_bundle(
    profiles_dir: Path,
    email: str,
    oauth_dict: dict[str, Any],
    scope_str: str = "",
) -> tuple[str, Path]:
    """Write a complete isolated home profile bundle for an Antigravity account."""
    profiles_dir = Path(profiles_dir)
    profiles_dir.mkdir(parents=True, exist_ok=True)
    slug = _slug_for_email(profiles_dir, email)
    home_dir = profiles_dir / slug / "home"

    cli_dir = home_dir / ".gemini" / "antigravity-cli"
    cfg_dir = home_dir / ".gemini" / "config"
    ag_cfg_dir = home_dir / ".config" / "antigravity"
    for d in (
        cli_dir,
        cfg_dir,
        ag_cfg_dir,
        home_dir / ".local" / "share",
        home_dir / ".cache",
        home_dir / "AppData" / "Roaming",
        home_dir / "AppData" / "Local",
    ):
        d.mkdir(parents=True, exist_ok=True)

    cleaned_oauth = _sanitize_oauth_dict(oauth_dict, email)
    token_path = cli_dir / "antigravity-oauth-token"
    token_path.write_text(json.dumps(cleaned_oauth, ensure_ascii=False, indent=2), encoding="utf-8")
    safe_chmod(token_path, 0o600)

    install_id_path = cli_dir / "installation_id"
    if not install_id_path.is_file():
        install_id_path.write_text(str(uuid.uuid4()), encoding="utf-8")

    jetski_path = cli_dir / "jetski_state.pbtxt"
    if not jetski_path.is_file():
        jetski_path.write_text("has_completed_onboarding: true\n", encoding="utf-8")

    cfg_path = cfg_dir / "config.json"
    if not cfg_path.is_file():
        cfg_path.write_text("{}\n", encoding="utf-8")

    if scope_str.strip():
        scope_path = ag_cfg_dir / "credential-user-scope"
        scope_path.write_text(scope_str.strip(), encoding="utf-8")
        safe_chmod(scope_path, 0o600)

    return slug, home_dir


def import_oauth_json(
    raw_json_or_dict: str | dict[str, Any],
    profiles_dir: Path,
    scope: str = "",
    email_override: str = "",
) -> dict[str, Any]:
    """Validate and import an Antigravity OAuth JSON payload (full bundle or bare token)."""
    if isinstance(raw_json_or_dict, str):
        text = raw_json_or_dict.strip()
        if not text:
            raise ValueError("Empty OAuth JSON payload")
        data = json.loads(text)
    elif isinstance(raw_json_or_dict, dict):
        data = dict(raw_json_or_dict)
    else:
        raise ValueError("OAuth credential must be a JSON object or JSON string")

    if not isinstance(data, dict):
        raise ValueError("OAuth credential must decode to a JSON object")

    if "token" not in data and ("access_token" in data or "refresh_token" in data):
        bundle: dict[str, Any] = {
            "token": data,
            "auth_method": str(data.get("auth_method") or "consumer"),
        }
    else:
        bundle = data

    tok = bundle.get("token")
    if not isinstance(tok, dict) or (not tok.get("access_token") and not tok.get("refresh_token")):
        raise ValueError("OAuth JSON must contain token.access_token or token.refresh_token")

    email = email_override.strip() or resolve_oauth_email(bundle)
    slug, home_dir = install_profile_bundle(profiles_dir, email, bundle, scope_str=scope)
    return {"ok": True, "slug": slug, "email": email, "home_dir": str(home_dir)}


def _extract_windows_credentials() -> list[dict[str, Any]]:
    if sys.platform != "win32":
        return []
    from ctypes import wintypes

    class FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class CREDENTIALW(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", FILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    pcred_t = ctypes.POINTER(CREDENTIALW)
    ppcred_t = ctypes.POINTER(pcred_t)
    advapi32.CredEnumerateW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ppcred_t),
    ]
    advapi32.CredEnumerateW.restype = wintypes.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]
    advapi32.CredFree.restype = None

    scope_str = ""
    appdata = os.environ.get("APPDATA", "").strip()
    if appdata:
        scope_file = Path(appdata) / "Antigravity" / "credential-user-scope"
        if scope_file.is_file():
            try:
                scope_str = scope_file.read_text(encoding="utf-8").strip()
            except Exception:
                pass

    count = wintypes.DWORD(0)
    creds_ptr = ppcred_t()
    ok = advapi32.CredEnumerateW(None, 0, ctypes.byref(count), ctypes.byref(creds_ptr))
    if not ok:
        return []

    results: list[dict[str, Any]] = []
    try:
        for idx in range(count.value):
            cred = creds_ptr[idx].contents
            target = (cred.TargetName or "").strip()
            if "antigravity" not in target.lower():
                continue
            if not cred.CredentialBlob or cred.CredentialBlobSize <= 0:
                continue
            raw_bytes = ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize)
            decoded_obj = None
            for enc in ("utf-8", "utf-16-le"):
                try:
                    txt = raw_bytes.decode(enc).strip("\x00 \r\n\t")
                    if txt.startswith("{"):
                        decoded_obj = json.loads(txt)
                        break
                except Exception:
                    continue
            if isinstance(decoded_obj, dict) and isinstance(decoded_obj.get("token"), dict):
                decoded_obj.pop("writer_id", None)
                email = resolve_oauth_email(decoded_obj)
                results.append(
                    {
                        "email": email,
                        "oauth": decoded_obj,
                        "scope": scope_str,
                        "source": f"windows_credential_manager:{target}",
                    }
                )
    finally:
        if creds_ptr:
            advapi32.CredFree(creds_ptr)
    return results


def _extract_macos_credentials() -> list[dict[str, Any]]:
    if sys.platform != "darwin":
        return []
    scope_str = ""
    scope_file = Path.home() / "Library" / "Application Support" / "Antigravity" / "credential-user-scope"
    if scope_file.is_file():
        try:
            scope_str = scope_file.read_text(encoding="utf-8").strip()
        except Exception:
            pass

    results: list[dict[str, Any]] = []
    try:
        proc = subprocess.run(
            ["security", "find-generic-password", "-s", "gemini:antigravity", "-w"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            raw = proc.stdout.strip()
            obj = json.loads(raw)
            if isinstance(obj, dict) and isinstance(obj.get("token"), dict):
                obj.pop("writer_id", None)
                results.append(
                    {
                        "email": resolve_oauth_email(obj),
                        "oauth": obj,
                        "scope": scope_str,
                        "source": "macos_keychain:gemini:antigravity",
                    }
                )
    except Exception:
        pass
    return results


def _extract_file_credentials() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    token_file = Path.home() / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
    if not token_file.is_file():
        return results

    scope_str = ""
    for cand in (
        Path.home() / ".config" / "antigravity" / "credential-user-scope",
        Path.home() / "Library" / "Application Support" / "Antigravity" / "credential-user-scope",
    ):
        if cand.is_file():
            try:
                scope_str = cand.read_text(encoding="utf-8").strip()
                break
            except Exception:
                pass

    try:
        obj = json.loads(token_file.read_text(encoding="utf-8"))
        if isinstance(obj, dict) and isinstance(obj.get("token"), dict):
            obj.pop("writer_id", None)
            results.append(
                {
                    "email": resolve_oauth_email(obj),
                    "oauth": obj,
                    "scope": scope_str,
                    "source": f"file:{token_file}",
                }
            )
    except Exception:
        pass
    return results


def extract_local_credentials() -> list[dict[str, Any]]:
    """Extract Antigravity OAuth credentials from local OS keychain/credential store/files."""
    found: list[dict[str, Any]] = []
    found.extend(_extract_windows_credentials())
    found.extend(_extract_macos_credentials())
    found.extend(_extract_file_credentials())

    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in found:
        tok = item.get("oauth", {}).get("token", {})
        key = str(item.get("email") or "").lower() or str(tok.get("refresh_token") or tok.get("access_token") or "")
        if key and key in seen:
            continue
        if key:
            seen.add(key)
        deduped.append(item)
    return deduped


class OAuthLoginManager:
    """Manages headless `agy acp --login` PKCE copy-paste OAuth sessions."""

    def __init__(self) -> None:
        self._sessions: dict[str, dict[str, Any]] = {}

    async def _cleanup_stale(self) -> None:
        now = time.time()
        stale_ids = [
            lid
            for lid, info in self._sessions.items()
            if now - info.get("created_at", 0) > _STALE_LOGIN_SECONDS
        ]
        for lid in stale_ids:
            info = self._sessions.pop(lid, None)
            if not info:
                continue
            proc = info.get("proc")
            if proc and proc.returncode is None:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            staging_home: Path | None = info.get("staging_home")
            if staging_home:
                shutil.rmtree(staging_home.parent, ignore_errors=True)

    async def start_login(self, agy_bin: Path, data_dir: Path | None = None) -> dict[str, str]:
        await self._cleanup_stale()
        base_data = Path(data_dir) if data_dir is not None else get_default_data_dir()
        login_id = uuid.uuid4().hex
        staging_root = base_data / "staging_login" / login_id
        staging_home = staging_root / "home"
        for sub in (
            staging_home / ".config",
            staging_home / ".local" / "share",
            staging_home / ".cache",
            staging_home / ".gemini" / "antigravity-cli",
            staging_home / "AppData" / "Roaming",
            staging_home / "AppData" / "Local",
        ):
            sub.mkdir(parents=True, exist_ok=True)

        env = isolated_env_for_home(staging_home, strip_display=True)
        proc = await asyncio.create_subprocess_exec(
            str(agy_bin),
            "acp",
            "--login",
            env=env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )

        captured: list[str] = []
        auth_url = ""
        deadline = time.monotonic() + 15.0
        try:
            while time.monotonic() < deadline:
                rem = max(0.1, deadline - time.monotonic())
                line_b = await asyncio.wait_for(proc.stdout.readline(), timeout=rem)
                if not line_b:
                    break
                line = line_b.decode("utf-8", errors="replace")
                captured.append(line)
                m = _GOOGLE_AUTH_URL_RE.search(line)
                if m:
                    auth_url = m.group(0).rstrip(").,]\"'")
                    break
        except asyncio.TimeoutError:
            pass

        if not auth_url:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
            shutil.rmtree(staging_root, ignore_errors=True)
            snippet = "".join(captured)[-400:].strip()
            raise RuntimeError(f"Timed out waiting for Google OAuth URL from agy acp --login. Output: {snippet}")

        self._sessions[login_id] = {
            "login_id": login_id,
            "proc": proc,
            "staging_home": staging_home,
            "created_at": time.time(),
        }
        return {"login_id": login_id, "auth_url": auth_url}

    async def complete_login(self, login_id: str, code_or_url: str, profiles_dir: Path) -> dict[str, Any]:
        info = self._sessions.pop(login_id, None)
        if not info:
            raise KeyError("OAuth login session not found or expired")

        proc = info["proc"]
        staging_home: Path = info["staging_home"]
        staging_root = staging_home.parent
        try:
            if proc.returncode is None and proc.stdin is not None:
                proc.stdin.write((code_or_url.strip() + "\n").encode("utf-8"))
                await proc.stdin.drain()
            try:
                await asyncio.wait_for(proc.wait(), timeout=25.0)
            except asyncio.TimeoutError:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()
                raise RuntimeError("Timed out waiting for agy acp --login to finish authentication")

            token_file = staging_home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
            if not token_file.is_file():
                out_tail = ""
                if proc.stdout:
                    try:
                        rem_b = await asyncio.wait_for(proc.stdout.read(), timeout=1.0)
                        out_tail = rem_b.decode("utf-8", errors="replace")[-300:].strip()
                    except Exception:
                        pass
                raise RuntimeError(f"OAuth token file was not created (exit={proc.returncode}). {out_tail}")

            oauth_dict = json.loads(token_file.read_text(encoding="utf-8"))
            if not isinstance(oauth_dict, dict) or not isinstance(oauth_dict.get("token"), dict):
                raise RuntimeError("Invalid OAuth token JSON generated by agy CLI")

            scope_str = ""
            for cand in (
                staging_home / ".config" / "antigravity" / "credential-user-scope",
                staging_home / "AppData" / "Roaming" / "Antigravity" / "credential-user-scope",
            ):
                if cand.is_file():
                    scope_str = cand.read_text(encoding="utf-8").strip()
                    break

            email = resolve_oauth_email(oauth_dict)
            slug, _ = install_profile_bundle(profiles_dir, email, oauth_dict, scope_str=scope_str)
            return {"ok": True, "slug": slug, "email": email}
        finally:
            if proc.returncode is None:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            shutil.rmtree(staging_root, ignore_errors=True)
