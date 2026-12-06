"""Quota-aware multi-account Round-Robin & failover pool for Antigravity ACP."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agy_installer import get_default_data_dir, isolated_env_for_home, resolve_agy_bin

QUOTA_MIN_FRACTION = 0.05
POLL_INTERVAL_SECONDS = 180
ERROR_COOLDOWN_SECONDS = 600

_DEFAULT_DATA_DIR = get_default_data_dir()
DEFAULT_PROFILES_DIR = _DEFAULT_DATA_DIR / "profiles"
DEFAULT_LEGACY_HOME = _DEFAULT_DATA_DIR / "default_home"
DEFAULT_AGY_BIN: Path | None = resolve_agy_bin(_DEFAULT_DATA_DIR / "bin")

_LOG = logging.getLogger("uvicorn.error")

_3P_TOKENS = ("claude", "gpt", "opus", "sonnet", "haiku", "o1", "o3", "o4")
_AUTH_ERROR_TERMS = (
    "please sign in",
    "authenticat",
    "unauthenticated",
    "invalid_grant",
    "expired or revoked",
    "account disabled",
    "eligible paid billing account",
    "permission_denied",
)
_QUOTA_ERROR_TERMS = (
    "quota",
    "exhausted",
    "resource_exhausted",
    "rate limit",
    "rate_limit",
    "too many requests",
    "429",
    "hit your weekly limit",
    "5-hour limit",
    "limit remaining",
    "overloaded",
    "capacity",
)


def quota_group_for_model(model: str) -> str:
    m = (model or "").lower()
    return "3p" if any(tok in m for tok in _3P_TOKENS) else "gemini"


def classify_failover_error(err_msg: str, err_code: int | str | None = None) -> str | None:
    msg = (err_msg or "").lower()
    if any(term in msg for term in _AUTH_ERROR_TERMS):
        return "auth"
    if str(err_code) == "429" or any(term in msg for term in _QUOTA_ERROR_TERMS):
        return "quota"
    return None


def mask_email(email: str) -> str:
    raw = (email or "").strip()
    if not raw:
        return "***"
    if "@" in raw:
        local, domain = raw.split("@", 1)
        prefix = local[:3] if len(local) > 3 else local[:1]
        return f"{prefix}***@{domain}"
    return (raw[:3] + "***") if len(raw) > 3 else "***"


def _read_email_from_home(home_dir: Path, fallback_slug: str) -> str:
    token_file = home_dir / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
    if token_file.is_file():
        try:
            data = json.loads(token_file.read_text(encoding="utf-8"))
            email = str(data.get("id_token_email") or "").strip()
            if email:
                return email
        except Exception:
            pass
    return fallback_slug


def _parse_group_buckets(buckets: list[dict[str, Any]]) -> tuple[float, str]:
    if not buckets:
        return 1.0, ""
    active = [b for b in buckets if not b.get("disabled")]
    if not active:
        frac = 0.0
        candidate_resets = [
            str(b.get("reset_time") or "").strip()
            for b in buckets
            if str(b.get("reset_time") or "").strip() not in ("", "1970-01-01T00:00:00Z")
        ]
    else:
        frac = min(float(b.get("remaining_fraction", 1.0)) for b in active)
        candidate_resets = [
            str(b.get("reset_time") or "").strip()
            for b in active
            if float(b.get("remaining_fraction", 1.0)) == frac
            and str(b.get("reset_time") or "").strip() not in ("", "1970-01-01T00:00:00Z")
        ]
        if not candidate_resets:
            candidate_resets = [
                str(b.get("reset_time") or "").strip()
                for b in buckets
                if str(b.get("reset_time") or "").strip() not in ("", "1970-01-01T00:00:00Z")
            ]
    reset_time = min(candidate_resets) if candidate_resets else ""
    return frac, reset_time


@dataclass
class AccountProfile:
    slug: str
    email: str
    home_dir: Path
    auth_ok: bool = True
    last_error: str = ""
    last_checked: float = 0.0
    gemini_fraction: float = 1.0
    gemini_reset: str = ""
    third_party_fraction: float = 1.0
    third_party_reset: str = ""
    cooldown_until: dict[str, float] = field(default_factory=lambda: {"gemini": 0.0, "3p": 0.0})
    turns_since_refresh: int = 0

    def fraction_for(self, group: str) -> float:
        return self.third_party_fraction if group == "3p" else self.gemini_fraction

    def is_eligible(self, group: str, now: float, min_fraction: float = QUOTA_MIN_FRACTION) -> bool:
        return (
            self.auth_ok
            and now >= self.cooldown_until.get(group, 0.0)
            and self.fraction_for(group) > min_fraction
        )


class AccountPool:
    def __init__(
        self,
        profiles_dir: Path = DEFAULT_PROFILES_DIR,
        legacy_home: Path = DEFAULT_LEGACY_HOME,
        agy_bin: Path | None = DEFAULT_AGY_BIN,
    ) -> None:
        self.profiles_dir = Path(profiles_dir)
        self.legacy_home = Path(legacy_home)
        self.agy_bin: Path | None = Path(agy_bin) if agy_bin else None
        self.accounts: dict[str, AccountProfile] = {}
        self._rr_cursor: int = 0
        self._bg_task: asyncio.Task | None = None
        self._refresh_tasks: set[asyncio.Task] = set()
        self.discover_profiles()

    def discover_profiles(self) -> list[str]:
        discovered: dict[str, Path] = {}
        if self.profiles_dir.is_dir():
            for home_path in sorted(self.profiles_dir.glob("*/home"), key=lambda p: p.parent.name):
                if not home_path.is_dir():
                    continue
                slug = home_path.parent.name
                discovered[slug] = home_path

        legacy_tok = self.legacy_home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
        if legacy_tok.is_file() and "default" not in discovered:
            discovered["default"] = self.legacy_home

        for slug in list(self.accounts):
            if slug not in discovered:
                del self.accounts[slug]

        ordered_slugs = sorted(discovered)
        for slug in ordered_slugs:
            home_dir = discovered[slug]
            email = _read_email_from_home(home_dir, slug)
            if slug in self.accounts:
                self.accounts[slug].home_dir = home_dir
                self.accounts[slug].email = email
            else:
                self.accounts[slug] = AccountProfile(slug=slug, email=email, home_dir=home_dir)
        return ordered_slugs

    def _isolated_env(self, home_dir: Path) -> dict[str, str]:
        return isolated_env_for_home(home_dir, strip_display=True)

    async def refresh_account(self, slug: str, clear_cooldown: bool = True) -> None:
        acc = self.accounts.get(slug)
        if not acc:
            return
        if not self.agy_bin or not self.agy_bin.is_file():
            acc.last_checked = time.time()
            acc.last_error = "agy CLI not installed"
            return
        env = self._isolated_env(acc.home_dir)
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                str(self.agy_bin),
                "usage",
                "--json",
                env=env,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=20.0)
        except asyncio.TimeoutError:
            if proc and proc.returncode is None:
                proc.kill()
                await proc.wait()
            acc.last_checked = time.time()
            acc.last_error = "agy usage timed out"
            return
        except Exception as e:
            acc.last_checked = time.time()
            acc.last_error = str(e)[:200]
            return

        acc.last_checked = time.time()
        stdout = stdout_b.decode("utf-8", errors="replace").strip()
        stderr = stderr_b.decode("utf-8", errors="replace").strip()
        combined = f"{stderr}\n{stdout}".strip()

        data = None
        if stdout:
            try:
                data = json.loads(stdout)
            except Exception:
                data = None

        if proc.returncode != 0 or not isinstance(data, dict) or data.get("status") != "SUCCESS":
            low = combined.lower()
            if "sign in" in low or "authenticat" in low:
                acc.auth_ok = False
            acc.last_error = (stderr or stdout or f"exit={proc.returncode}")[:200]
            return

        groups = ((data.get("command") or {}).get("data") or {}).get("groups") or []
        for grp in groups:
            if not isinstance(grp, dict):
                continue
            name = str(grp.get("name") or "")
            buckets = grp.get("buckets") or []
            frac, reset_time = _parse_group_buckets(buckets)
            low_name = name.lower()
            if "gemini" in low_name:
                acc.gemini_fraction = frac
                acc.gemini_reset = reset_time
                if clear_cooldown and frac > QUOTA_MIN_FRACTION:
                    acc.cooldown_until["gemini"] = 0.0
            elif "claude" in low_name or "gpt" in low_name or "3p" in low_name:
                acc.third_party_fraction = frac
                acc.third_party_reset = reset_time
                if clear_cooldown and frac > QUOTA_MIN_FRACTION:
                    acc.cooldown_until["3p"] = 0.0

        acc.auth_ok = True
        acc.last_error = ""
        acc.turns_since_refresh = 0

    async def refresh_all(self) -> None:
        slugs = list(sorted(self.accounts))
        if not slugs:
            return
        await asyncio.gather(*(self.refresh_account(s) for s in slugs), return_exceptions=True)

    def _schedule_refresh(self, slug: str, clear_cooldown: bool = True) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(self.refresh_account(slug, clear_cooldown=clear_cooldown))
        self._refresh_tasks.add(task)
        task.add_done_callback(self._refresh_tasks.discard)

    def select_account(
        self,
        model: str,
        preferred_slug: str | None = None,
        exclude: set[str] | None = None,
        explicit_slug: str | None = None,
    ) -> AccountProfile:
        exclude = exclude or set()
        group = quota_group_for_model(model)
        now = time.time()
        ordered = [self.accounts[s] for s in sorted(self.accounts)]
        if not ordered:
            raise RuntimeError("No accounts discovered in pool")

        if explicit_slug:
            target = explicit_slug.strip()
            for acc in ordered:
                email_prefix = acc.email.split("@", 1)[0] if "@" in acc.email else acc.email
                if acc.slug == target or acc.email == target or email_prefix == target:
                    return acc
            raise KeyError(explicit_slug)

        if preferred_slug and preferred_slug in self.accounts and preferred_slug not in exclude:
            acc = self.accounts[preferred_slug]
            if acc.is_eligible(group, now, QUOTA_MIN_FRACTION):
                return acc

        n = len(ordered)
        start = self._rr_cursor % n
        for offset in range(n):
            idx = (start + offset) % n
            acc = ordered[idx]
            if acc.slug not in exclude and acc.is_eligible(group, now, QUOTA_MIN_FRACTION):
                self._rr_cursor = (idx + 1) % n
                return acc

        # Graceful fallback: any auth_ok account not in cooldown with >0% remaining.
        fallback = [
            acc
            for acc in ordered
            if acc.slug not in exclude
            and acc.auth_ok
            and now >= acc.cooldown_until.get(group, 0.0)
            and acc.fraction_for(group) > 0.0
        ]
        if fallback:
            return max(fallback, key=lambda a: a.fraction_for(group))

        # Last resort: any auth_ok account not excluded.
        last_resort = [acc for acc in ordered if acc.slug not in exclude and acc.auth_ok]
        if last_resort:
            return max(last_resort, key=lambda a: a.fraction_for(group))

        raise RuntimeError("No eligible or auth_ok accounts remaining in pool")

    def mark_error(self, slug: str | None, model: str, kind: str, message: str) -> None:
        if not slug or slug not in self.accounts:
            return
        acc = self.accounts[slug]
        acc.last_error = (message or "")[:240]
        if kind == "auth":
            acc.auth_ok = False
            _LOG.warning("account_pool_auth_disabled slug=%s err=%s", slug, acc.last_error)
        elif kind == "quota":
            group = quota_group_for_model(model)
            acc.cooldown_until[group] = time.time() + ERROR_COOLDOWN_SECONDS
            _LOG.warning("account_pool_quota_cooldown slug=%s group=%s err=%s", slug, group, acc.last_error)
            self._schedule_refresh(slug, clear_cooldown=False)

    def record_turn(self, slug: str | None) -> None:
        if not slug or slug not in self.accounts:
            return
        acc = self.accounts[slug]
        acc.turns_since_refresh += 1
        if acc.turns_since_refresh >= 5:
            acc.turns_since_refresh = 0
            self._schedule_refresh(slug, clear_cooldown=True)

    def get_home(self, slug: str | None) -> Path | None:
        if slug and slug in self.accounts:
            return self.accounts[slug].home_dir
        return None

    def healthy_count(self) -> int:
        return sum(1 for acc in self.accounts.values() if acc.auth_ok)

    def quota_header_for(self, slug: str | None, model: str) -> str:
        if not slug or slug not in self.accounts:
            return "unknown"
        group = quota_group_for_model(model)
        frac = self.accounts[slug].fraction_for(group)
        return f"{round(frac * 100, 1)}%"

    def summary(self) -> dict[str, Any]:
        now = time.time()
        accounts_out = []
        for slug in sorted(self.accounts):
            acc = self.accounts[slug]
            accounts_out.append(
                {
                    "slug": acc.slug,
                    "email": mask_email(acc.email),
                    "auth_ok": acc.auth_ok,
                    "gemini_pct": round(acc.gemini_fraction * 100, 1),
                    "third_party_pct": round(acc.third_party_fraction * 100, 1),
                    "gemini_eligible": acc.is_eligible("gemini", now),
                    "third_party_eligible": acc.is_eligible("3p", now),
                }
            )
        return {
            "total": len(self.accounts),
            "healthy": self.healthy_count(),
            "quota_min_pct": round(QUOTA_MIN_FRACTION * 100, 1),
            "accounts": accounts_out,
        }

    def detailed_status(self) -> dict[str, Any]:
        now = time.time()
        accounts_out = []
        for slug in sorted(self.accounts):
            acc = self.accounts[slug]
            accounts_out.append(
                {
                    "slug": acc.slug,
                    "email": acc.email,
                    "home_dir": str(acc.home_dir),
                    "auth_ok": acc.auth_ok,
                    "gemini_fraction": acc.gemini_fraction,
                    "gemini_pct": round(acc.gemini_fraction * 100, 1),
                    "gemini_reset": acc.gemini_reset,
                    "third_party_fraction": acc.third_party_fraction,
                    "third_party_pct": round(acc.third_party_fraction * 100, 1),
                    "third_party_reset": acc.third_party_reset,
                    "cooldown_until": dict(acc.cooldown_until),
                    "gemini_eligible": acc.is_eligible("gemini", now),
                    "third_party_eligible": acc.is_eligible("3p", now),
                    "last_checked": acc.last_checked,
                    "last_error": acc.last_error,
                    "turns_since_refresh": acc.turns_since_refresh,
                }
            )
        return {
            "total": len(self.accounts),
            "healthy": self.healthy_count(),
            "quota_min_fraction": QUOTA_MIN_FRACTION,
            "rr_cursor": self._rr_cursor,
            "accounts": accounts_out,
        }

    async def _poll_loop(self) -> None:
        while True:
            try:
                await asyncio.sleep(POLL_INTERVAL_SECONDS)
                self.discover_profiles()
                await self.refresh_all()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                _LOG.warning("account_pool_poll_error err=%s", e)

    def start_background_loop(self) -> None:
        if self._bg_task and not self._bg_task.done():
            return
        self._bg_task = asyncio.create_task(self._poll_loop())

    async def stop_background_loop(self) -> None:
        if self._bg_task and not self._bg_task.done():
            self._bg_task.cancel()
            await asyncio.gather(self._bg_task, return_exceptions=True)
        self._bg_task = None
        if self._refresh_tasks:
            for t in list(self._refresh_tasks):
                t.cancel()
            await asyncio.gather(*list(self._refresh_tasks), return_exceptions=True)
            self._refresh_tasks.clear()

    async def initialize(self) -> None:
        self.discover_profiles()
        await self.refresh_all()
        self.start_background_loop()

    async def shutdown(self) -> None:
        await self.stop_background_loop()
