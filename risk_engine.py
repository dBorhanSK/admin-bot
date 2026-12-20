# -*- coding: utf-8 -*-
"""Fast in-process behavioral signals for group anti-spam moderation."""
from __future__ import annotations

import hashlib
import threading
import time
from collections import defaultdict, deque
from typing import Optional

from moderation import normalize_text


class RiskEngine:
    """Sliding-window flood and duplicate detector with action cooldowns.

    This is a deterministic rules engine, not an AI model. It deliberately
    uses bounded memory and returns at most one action per cooldown window.
    Persistent warning/risk totals are stored in Supabase by the caller.
    """

    def __init__(self, max_tracked_users: int = 12000):
        self._lock = threading.RLock()
        self._messages = defaultdict(deque)
        self._duplicates = defaultdict(deque)
        self._cooldowns: dict[tuple[int, int, str], float] = {}
        self._max_tracked_users = max(100, int(max_tracked_users))

    def inspect(self, chat_id: int, user_id: int, text: str, settings: dict, now: Optional[float] = None):
        now = time.monotonic() if now is None else float(now)
        key = (int(chat_id), int(user_id))
        compact = normalize_text(text or "")[1]
        with self._lock:
            if settings.get("anti_flood", True):
                window = max(2, min(30, int(settings.get("flood_window_seconds", 5))))
                limit = max(3, min(30, int(settings.get("flood_limit", 6))))
                events = self._messages[key]
                events.append(now)
                while events and now - events[0] > window:
                    events.popleft()
                if len(events) >= limit:
                    reason = "ارسال بیش از حد پیام (Flood)"
                    if self._allow_action(key, "flood", now, 12):
                        self._trim_if_needed(now)
                        return reason, 35

            if settings.get("anti_duplicate", True) and compact:
                window = max(5, min(300, int(settings.get("duplicate_window_seconds", 30))))
                limit = max(2, min(10, int(settings.get("duplicate_limit", 3))))
                digest = hashlib.blake2s(compact.encode("utf-8"), digest_size=12).digest()
                events = self._duplicates[key]
                events.append((now, digest))
                while events and now - events[0][0] > window:
                    events.popleft()
                repeats = sum(1 for _stamp, item_digest in events if item_digest == digest)
                if repeats >= limit:
                    reason = "ارسال پیام تکراری"
                    if self._allow_action(key, "duplicate", now, 20):
                        self._trim_if_needed(now)
                        return reason, 25

            self._trim_if_needed(now)
        return None

    def _allow_action(self, key, kind: str, now: float, cooldown: int) -> bool:
        cooldown_key = (key[0], key[1], kind)
        previous = self._cooldowns.get(cooldown_key)
        if previous is not None and now - previous < cooldown:
            return False
        self._cooldowns[cooldown_key] = now
        return True

    def _trim_if_needed(self, now: float):
        if len(self._messages) <= self._max_tracked_users:
            return
        cutoff = now - 60
        for key in list(self._messages.keys())[: max(100, len(self._messages) - self._max_tracked_users + 100)]:
            events = self._messages.get(key)
            if not events or events[-1] < cutoff:
                self._messages.pop(key, None)
                self._duplicates.pop(key, None)
        if len(self._messages) > self._max_tracked_users:
            for key in list(self._messages.keys())[: len(self._messages) - self._max_tracked_users]:
                self._messages.pop(key, None)
                self._duplicates.pop(key, None)
        if len(self._cooldowns) > self._max_tracked_users * 3:
            for key, stamp in list(self._cooldowns.items()):
                if now - stamp > 120:
                    self._cooldowns.pop(key, None)
