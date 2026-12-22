# -*- coding: utf-8 -*-
"""Small, bounded-time Supabase REST store for Telegram Group Guard.

Uses the server-side service-role key only. Never expose this module or key to a browser.
The bot degrades to in-memory state when Supabase is temporarily unavailable.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Optional
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter

log = logging.getLogger("group-guard.storage")


class GuardStore:
    def __init__(self, url: str = "", service_key: str = "", timeout: float = 2.5):
        self.url = (url or "").strip().rstrip("/")
        self.key = (service_key or "").strip()
        self.enabled = bool(self.url and self.key)
        self.timeout = max(0.8, min(float(timeout), 5.0))
        self.session = requests.Session()
        adapter = HTTPAdapter(pool_connections=12, pool_maxsize=24, max_retries=0)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
        self.session.headers.update({
            "apikey": self.key,
            "Authorization": f"Bearer {self.key}",
            "Content-Type": "application/json",
            "Accept-Profile": "public",
            "Content-Profile": "public",
        })
        self._last_healthcheck = 0.0
        self._healthy = False

    def _request(self, method: str, path: str, *, params=None, payload=None, prefer=None):
        if not self.enabled:
            raise RuntimeError("Supabase is not configured")
        headers = {}
        if prefer:
            headers["Prefer"] = prefer
        response = self.session.request(
            method,
            f"{self.url}/rest/v1/{path.lstrip('/')}",
            params=params,
            json=payload,
            headers=headers,
            timeout=(1.2, self.timeout),
        )
        if response.status_code >= 400:
            body = (response.text or "")[:400]
            raise RuntimeError(f"Supabase HTTP {response.status_code}: {body}")
        if not response.content:
            return None, response.headers
        try:
            return response.json(), response.headers
        except ValueError:
            return response.text, response.headers

    def table_get(self, table: str, params: dict):
        data, headers = self._request("GET", table, params=params)
        return data if isinstance(data, list) else [], headers

    def upsert(self, table: str, payload: dict, on_conflict: str):
        data, _ = self._request(
            "POST", table,
            params={"on_conflict": on_conflict},
            payload=payload,
            prefer="resolution=merge-duplicates,return=representation",
        )
        return data

    def delete(self, table: str, params: dict):
        self._request("DELETE", table, params=params, prefer="return=minimal")

    def rpc(self, function: str, payload: dict):
        data, _ = self._request("POST", f"rpc/{function}", payload=payload)
        return data

    def health(self, force: bool = False) -> bool:
        if not self.enabled:
            return False
        now = time.monotonic()
        if not force and now - self._last_healthcheck < 20:
            return self._healthy
        self._last_healthcheck = now
        try:
            self.table_get("guard_groups", {"select": "chat_id", "limit": "1"})
            self._healthy = True
        except Exception as exc:
            self._healthy = False
            log.warning("Supabase health check failed: %s", exc)
        return self._healthy

    def load_group_settings(self, chat_id: int, defaults: dict, title: str = "") -> dict:
        rows, _ = self.table_get(
            "guard_groups",
            {"chat_id": f"eq.{int(chat_id)}", "select": "settings,title", "limit": "1"},
        )
        if rows:
            data = dict(defaults)
            saved = rows[0].get("settings") or {}
            if isinstance(saved, dict):
                data.update(saved)
            if title and title != rows[0].get("title", ""):
                self.upsert("guard_groups", {"chat_id": int(chat_id), "title": title, "settings": data}, "chat_id")
            return data
        self.upsert("guard_groups", {"chat_id": int(chat_id), "title": title, "settings": defaults}, "chat_id")
        return dict(defaults)

    def save_group_settings(self, chat_id: int, title: str, settings: dict):
        self.upsert(
            "guard_groups",
            {"chat_id": int(chat_id), "title": title or "", "settings": settings, "updated_at": time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())},
            "chat_id",
        )

    def register_violation(
        self, *, chat_id: int, user_id: int, display_name: str, username: str,
        reason: str, points: int, message_id: Optional[int], warn_limit: int,
    ) -> tuple[int, int]:
        result = self.rpc("guard_register_violation", {
            "p_chat_id": int(chat_id),
            "p_user_id": int(user_id),
            "p_display_name": (display_name or "")[:160],
            "p_username": (username or "")[:64],
            "p_reason": (reason or "Violation")[:240],
            "p_points": int(points),
            "p_message_id": int(message_id) if message_id else None,
            "p_warn_limit": int(warn_limit),
        })
        if isinstance(result, list) and result:
            row = result[0]
        elif isinstance(result, dict):
            row = result
        else:
            row = {}
        return int(row.get("warning_count", warn_limit)), int(row.get("risk_score", 0))

    def get_warning_count(self, chat_id: int, user_id: int) -> int:
        rows, _ = self.table_get(
            "guard_user_stats",
            {"chat_id": f"eq.{int(chat_id)}", "user_id": f"eq.{int(user_id)}", "select": "warning_count", "limit": "1"},
        )
        return int(rows[0].get("warning_count", 0)) if rows else 0

    def reset_warnings(self, chat_id: int, user_id: int):
        self.rpc("guard_reset_warnings", {"p_chat_id": int(chat_id), "p_user_id": int(user_id)})

    def get_custom_terms(self, chat_id: int) -> set[str]:
        rows, _ = self.table_get(
            "guard_custom_terms",
            {"chat_id": f"eq.{int(chat_id)}", "select": "normalized_term"},
        )
        return {str(row.get("normalized_term", "")) for row in rows if row.get("normalized_term")}

    def add_custom_term(self, chat_id: int, normalized: str, display: str, added_by: int):
        self.upsert("guard_custom_terms", {
            "chat_id": int(chat_id), "normalized_term": normalized,
            "display_term": display[:160], "created_by": int(added_by),
        }, "chat_id,normalized_term")

    def delete_custom_term(self, chat_id: int, normalized: str):
        self.delete("guard_custom_terms", {
            "chat_id": f"eq.{int(chat_id)}", "normalized_term": f"eq.{normalized}"
        })

    def clear_custom_terms(self, chat_id: int):
        self.delete("guard_custom_terms", {"chat_id": f"eq.{int(chat_id)}"})

    def get_allowlist(self, chat_id: int) -> set[int]:
        rows, _ = self.table_get(
            "guard_allowlist",
            {"chat_id": f"eq.{int(chat_id)}", "select": "user_id"},
        )
        return {int(row["user_id"]) for row in rows if row.get("user_id") is not None}

    def set_allowlist(self, chat_id: int, user_id: int, added_by: int):
        self.upsert("guard_allowlist", {
            "chat_id": int(chat_id), "user_id": int(user_id), "added_by": int(added_by)
        }, "chat_id,user_id")

    def remove_allowlist(self, chat_id: int, user_id: int):
        self.delete("guard_allowlist", {
            "chat_id": f"eq.{int(chat_id)}", "user_id": f"eq.{int(user_id)}"
        })

    def is_global_admin(self, user_id: int) -> bool:
        rows, _ = self.table_get(
            "guard_owner_admins",
            {"user_id": f"eq.{int(user_id)}", "select": "user_id", "limit": "1"},
        )
        return bool(rows)

    def add_global_admin(self, user_id: int, added_by: int):
        self.upsert("guard_owner_admins", {"user_id": int(user_id), "added_by": int(added_by)}, "user_id")

    def remove_global_admin(self, user_id: int):
        self.delete("guard_owner_admins", {"user_id": f"eq.{int(user_id)}"})

    def record_group_seen(self, chat_id: int, title: str, settings: dict):
        self.upsert("guard_groups", {
            "chat_id": int(chat_id), "title": (title or "")[:200], "settings": settings,
            "updated_at": time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        }, "chat_id")

    def dashboard_stats(self, chat_id: int) -> dict:
        _, headers = self._request(
            "GET", "guard_events",
            params={"chat_id": f"eq.{int(chat_id)}", "created_at": f"gte.{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time()-86400))}", "select": "event_id"},
            prefer="count=exact",
        )
        content_range = headers.get("Content-Range", "")
        count_24h = 0
        if "/" in content_range:
            try:
                count_24h = int(content_range.rsplit("/", 1)[1])
            except ValueError:
                pass
        top, _ = self.table_get(
            "guard_user_stats",
            {"chat_id": f"eq.{int(chat_id)}", "select": "user_id,display_name,warning_count,risk_score", "order": "warning_count.desc", "limit": "5"},
        )
        return {"events_24h": count_24h, "top_users": top}


    # Owner-managed groups and channels. This registry is separate from the
    # moderation settings table so owner decisions survive bot restarts.
    def get_bot_setting(self, setting_key: str, default=None):
        rows, _ = self.table_get(
            "guard_bot_settings",
            {"setting_key": f"eq.{setting_key}", "select": "setting_value", "limit": "1"},
        )
        if not rows:
            return default
        value = rows[0].get("setting_value")
        if isinstance(value, dict) and "enabled" in value:
            return value.get("enabled")
        return value if value is not None else default

    def set_bot_setting(self, setting_key: str, value):
        self.upsert(
            "guard_bot_settings",
            {
                "setting_key": str(setting_key),
                "setting_value": {"enabled": bool(value)},
                "updated_at": time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            },
            "setting_key",
        )

    def get_managed_chat(self, chat_id: int) -> Optional[dict]:
        rows, _ = self.table_get(
            "guard_chat_registry",
            {"chat_id": f"eq.{int(chat_id)}", "select": "chat_id,title,chat_type,status,is_allowed,updated_at", "limit": "1"},
        )
        return rows[0] if rows else None

    def register_managed_chat(self, chat_id: int, title: str, chat_type: str, status: str = "active"):
        # Do not include is_allowed in this upsert: existing owner approval is preserved.
        self.upsert(
            "guard_chat_registry",
            {
                "chat_id": int(chat_id),
                "title": (title or "")[:200],
                "chat_type": (chat_type or "unknown")[:32],
                "status": (status or "active")[:32],
                "updated_at": time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            },
            "chat_id",
        )

    def set_managed_chat_allowed(self, chat_id: int, allowed: bool, title: str = "", chat_type: str = "unknown"):
        self.upsert(
            "guard_chat_registry",
            {
                "chat_id": int(chat_id),
                "title": (title or "")[:200],
                "chat_type": (chat_type or "unknown")[:32],
                "is_allowed": bool(allowed),
                "updated_at": time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            },
            "chat_id",
        )

    def set_managed_chat_status(self, chat_id: int, status: str):
        self.upsert(
            "guard_chat_registry",
            {
                "chat_id": int(chat_id),
                "status": (status or "unknown")[:32],
                "updated_at": time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            },
            "chat_id",
        )

    def list_managed_chats(self, limit: int = 50) -> list[dict]:
        rows, _ = self.table_get(
            "guard_chat_registry",
            {
                "select": "chat_id,title,chat_type,status,is_allowed,updated_at",
                "order": "updated_at.desc",
                "limit": str(max(1, min(100, int(limit)))),
            },
        )
        return rows

    def owner_groups(self) -> list[dict]:
        rows, _ = self.table_get(
            "guard_groups",
            {"select": "chat_id,title,updated_at", "order": "updated_at.desc", "limit": "30"},
        )
        return rows
