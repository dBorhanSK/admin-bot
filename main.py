# -*- coding: utf-8 -*-
"""Borhan_SK Group Guard — standalone multi-group Telegram moderation service."""

from __future__ import annotations

import hashlib
import hmac
import html
import io
import logging
import os
import subprocess
import tempfile
import threading
import time
import requests
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

from flask import Flask, jsonify, request
from dotenv import load_dotenv
load_dotenv()
import telebot
from telebot import types

from moderation import contains_link, detect_prohibited, normalize_text
from storage import GuardStore
from risk_engine import RiskEngine

# -----------------------------------------------------------------------------
# Standalone service configuration (Render Environment or local .env)
# -----------------------------------------------------------------------------

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
PORT = int(os.getenv("PORT", "10000"))
DEFAULT_WARN_LIMIT = max(1, min(20, int(os.getenv("WARN_LIMIT", "5"))))
try:
    OWNER_ID = int(os.getenv("OWNER_ID", "0") or 0)
except (TypeError, ValueError):
    OWNER_ID = 0  # get your numeric ID with /myid, then set OWNER_ID in Render
SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
MUTE_MODE_DEFAULT = os.getenv("MUTE_MODE", "digi").strip().lower()
if MUTE_MODE_DEFAULT not in {"digi", "local", "both"}:
    MUTE_MODE_DEFAULT = "digi"
OCR_ENABLED = os.getenv("OCR_ENABLED", "1").strip().lower() not in {"0", "false", "no", "off"}
OCR_MAX_FILE_MB = max(1, int(os.getenv("OCR_MAX_FILE_MB", "5")))
OCR_MAX_FRAMES = min(16, max(1, int(os.getenv("OCR_MAX_FRAMES", "5"))))
# Keep two OCR workers on small Render instances; bound the total running + pending jobs.
OCR_WORKERS = max(1, min(4, int(os.getenv("OCR_WORKERS", "2"))))
OCR_QUEUE_LIMIT = max(OCR_WORKERS, min(64, int(os.getenv("OCR_QUEUE_LIMIT", "32"))))
BIO_CACHE_TTL_SECONDS = max(0, int(os.getenv("BIO_CACHE_TTL_SECONDS", "60")))
WARNING_DELETE_SECONDS_DEFAULT = 30
MUTE_MINUTES_DEFAULT = 60
START_MENU_TTL_SECONDS = max(30, min(900, int(os.getenv("START_MENU_TTL_SECONDS", "180"))))
AUTO_LEAVE_UNAPPROVED_DEFAULT = os.getenv("AUTO_LEAVE_UNAPPROVED_CHATS", "0").strip().lower() in {"1", "true", "yes", "on"}

WEBHOOK_BASE_URL = (
    os.getenv("WEBHOOK_URL", "").strip()
    or os.getenv("RENDER_EXTERNAL_URL", "").strip()
).rstrip("/")

WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "").strip()
if not WEBHOOK_SECRET and BOT_TOKEN:
    WEBHOOK_SECRET = hashlib.sha256((BOT_TOKEN + ":telegram-group-guard").encode()).hexdigest()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger("group-guard")

app = Flask(__name__)
bot: Optional[telebot.TeleBot] = telebot.TeleBot(BOT_TOKEN, threaded=True, num_threads=8) if BOT_TOKEN else None
store = GuardStore(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)
risk_engine = RiskEngine()
_ocr_executor = ThreadPoolExecutor(max_workers=OCR_WORKERS, thread_name_prefix="guard-ocr")
_ocr_slots = threading.BoundedSemaphore(OCR_QUEUE_LIMIT)

# Supabase is the durable source of truth. Memory is a bounded low-latency cache/fallback.
_warning_counts: dict[tuple[int, int], int] = defaultdict(int)
_warning_lock = threading.RLock()
_settings_lock = threading.RLock()
_settings_loaded_at: dict[int, float] = {}
_SETTINGS_CACHE_TTL = 15.0
_default_group_settings = {
    "warn_limit": DEFAULT_WARN_LIMIT,
    "warning_delete_seconds": WARNING_DELETE_SECONDS_DEFAULT,
    "mute_minutes": MUTE_MINUTES_DEFAULT,
    "mute_mode": MUTE_MODE_DEFAULT,
    "be_filter": True,
    "family_filter": True,
    "bio_link_check": True,
    "media_ocr": OCR_ENABLED,
    "delete_violations": True,
    "anti_flood": True,
    "flood_limit": 6,
    "flood_window_seconds": 5,
    "anti_duplicate": True,
    "duplicate_limit": 3,
    "duplicate_window_seconds": 30,
    "link_filter": False,
    "forward_filter": False,
    "lock_photos": False,
    "lock_videos": False,
    "lock_stickers": False,
    "lock_documents": False,
    "lock_voice": False,
    "lock_polls": False,
    "welcome_enabled": True,
    "goodbye_enabled": False,
    "welcome_text": "سلام {name}، به گروه {group} خوش اومدی! 👋",
    "goodbye_text": "{name} از گروه خارج شد.",
    "required_channel_enabled": False,
    "required_channel": "",
}
_group_settings: dict[int, dict] = {}
_custom_terms: dict[int, set[str]] = defaultdict(set)
_custom_terms_loaded: set[int] = set()
_whitelisted_users: dict[int, set[int]] = defaultdict(set)
_allowlist_loaded: set[int] = set()
_known_groups: set[int] = set()
_threshold_action_times: dict[tuple[int, int], float] = {}
_global_admin_cache: dict[int, tuple[float, bool]] = {}
_group_admin_cache: dict[tuple[int, int], tuple[float, bool]] = {}
_group_title_cache: dict[int, str] = {}

_user_bio_cache: dict[int, tuple[float, Optional[str]]] = {}
_user_bio_lock = threading.Lock()
_bio_violation_times: dict[tuple[int, int], float] = {}
_bio_violation_lock = threading.Lock()
_required_member_cache: dict[tuple[int, int, str], tuple[float, Optional[bool]]] = {}
_required_member_lock = threading.Lock()
_threshold_action_lock = threading.Lock()
_auto_leave_cache = {"value": AUTO_LEAVE_UNAPPROVED_DEFAULT, "loaded_at": 0.0}
_auto_leave_lock = threading.Lock()

# -----------------------------------------------------------------------------
# General helpers
# -----------------------------------------------------------------------------


def _get_user_name(user) -> str:
    name = " ".join(
        part for part in [getattr(user, "first_name", ""), getattr(user, "last_name", "")]
        if part
    )
    if not name:
        name = getattr(user, "username", None) or "کاربر"
    return html.escape(name)


def _user_mention(user) -> str:
    return f'<a href="tg://user?id={int(user.id)}">{_get_user_name(user)}</a>'


def _is_group_chat(chat) -> bool:
    return getattr(chat, "type", "") in {"group", "supergroup"}


def _is_group(message) -> bool:
    return _is_group_chat(getattr(message, "chat", None))


def _is_owner(user_id: int) -> bool:
    return OWNER_ID > 0 and int(user_id) == OWNER_ID


def _is_global_admin(user_id: int) -> bool:
    user_id = int(user_id)
    if _is_owner(user_id):
        return True
    if not store.enabled:
        return False
    now = time.monotonic()
    cached = _global_admin_cache.get(user_id)
    if cached and now - cached[0] < 60:
        return cached[1]
    try:
        allowed = store.is_global_admin(user_id)
    except Exception as exc:
        logger.warning("Global-admin lookup failed: %s", exc)
        allowed = cached[1] if cached else False
    _global_admin_cache[user_id] = (now, allowed)
    return allowed


def _is_admin(chat_id: int, user_id: int) -> bool:
    chat_id, user_id = int(chat_id), int(user_id)
    if _is_owner(user_id):
        return True
    if bot is None:
        return False
    now = time.monotonic()
    key = (chat_id, user_id)
    cached = _group_admin_cache.get(key)
    if cached and now - cached[0] < 20:
        return cached[1]
    try:
        member = bot.get_chat_member(chat_id, user_id)
        allowed = getattr(member, "status", "") in {"creator", "administrator"}
    except Exception as exc:
        logger.warning("Could not check admin status for %s in %s: %s", user_id, chat_id, exc)
        allowed = cached[1] if cached else False
    if len(_group_admin_cache) > 20000:
        _group_admin_cache.clear()
    _group_admin_cache[key] = (now, allowed)
    return allowed

def _can_manage(chat_id: int, user_id: int) -> bool:
    return _is_global_admin(user_id) or _is_admin(chat_id, user_id)


def _group_title(chat_id: int) -> str:
    chat_id = int(chat_id)
    if chat_id in _group_title_cache:
        return _group_title_cache[chat_id]
    if bot is None:
        return ""
    try:
        chat = bot.get_chat(chat_id)
        title = getattr(chat, "title", "") or getattr(chat, "username", "") or ""
    except Exception:
        title = ""
    _group_title_cache[chat_id] = title
    return title

def _ensure_group_recorded(chat_id: int, title: str = "") -> None:
    chat_id = int(chat_id)
    if chat_id in _known_groups or not store.enabled:
        return
    try:
        resolved_title = title or _group_title(chat_id)
        store.record_group_seen(chat_id, resolved_title, _get_settings(chat_id))
        store.register_managed_chat(chat_id, resolved_title, "group", "active")
        _known_groups.add(chat_id)
    except Exception as exc:
        logger.warning("Could not persist group %s: %s", chat_id, exc)


def _get_settings(chat_id: int) -> dict:
    chat_id = int(chat_id)
    now = time.monotonic()
    with _settings_lock:
        cached = _group_settings.get(chat_id)
        loaded_at = _settings_loaded_at.get(chat_id, 0.0)
        if cached is not None and now - loaded_at < _SETTINGS_CACHE_TTL:
            return cached.copy()
    settings = _default_group_settings.copy()
    if store.enabled:
        try:
            settings = store.load_group_settings(chat_id, _default_group_settings, _group_title(chat_id))
            _known_groups.add(chat_id)
        except Exception as exc:
            logger.warning("Supabase settings read failed for %s; using cache/defaults: %s", chat_id, exc)
            with _settings_lock:
                settings.update(_group_settings.get(chat_id, {}))
    with _settings_lock:
        _group_settings[chat_id] = settings.copy()
        _settings_loaded_at[chat_id] = now
        return settings.copy()


def _set_group_setting(chat_id: int, key: str, value) -> None:
    chat_id = int(chat_id)
    if key not in _default_group_settings:
        return
    with _settings_lock:
        current = _group_settings.get(chat_id, _default_group_settings.copy())
        current[key] = value
        _group_settings[chat_id] = current.copy()
        _settings_loaded_at[chat_id] = time.monotonic()
        snapshot = current.copy()
    if store.enabled:
        try:
            store.save_group_settings(chat_id, _group_title(chat_id), snapshot)
            _known_groups.add(chat_id)
        except Exception as exc:
            logger.error("Could not save setting %s for %s: %s", key, chat_id, exc)


def _get_custom_terms(chat_id: int) -> set[str]:
    chat_id = int(chat_id)
    with _settings_lock:
        if chat_id in _custom_terms_loaded:
            return set(_custom_terms.get(chat_id, set()))
    terms = set()
    if store.enabled:
        try:
            terms = store.get_custom_terms(chat_id)
        except Exception as exc:
            logger.warning("Could not load custom terms for %s: %s", chat_id, exc)
    with _settings_lock:
        _custom_terms[chat_id] = set(terms)
        _custom_terms_loaded.add(chat_id)
        return set(terms)


def _get_allowlist(chat_id: int) -> set[int]:
    chat_id = int(chat_id)
    with _settings_lock:
        if chat_id in _allowlist_loaded:
            return set(_whitelisted_users.get(chat_id, set()))
    users = set()
    if store.enabled:
        try:
            users = store.get_allowlist(chat_id)
        except Exception as exc:
            logger.warning("Could not load allowlist for %s: %s", chat_id, exc)
    with _settings_lock:
        _whitelisted_users[chat_id] = set(users)
        _allowlist_loaded.add(chat_id)
        return set(users)


def _warning_count(chat_id: int, user_id: int) -> int:
    if store.enabled:
        try:
            return store.get_warning_count(int(chat_id), int(user_id))
        except Exception as exc:
            logger.warning("Persistent warning lookup failed: %s", exc)
    with _warning_lock:
        return int(_warning_counts[(int(chat_id), int(user_id))])


def _reset_warning(chat_id: int, user_id: int) -> None:
    if store.enabled:
        try:
            store.reset_warnings(int(chat_id), int(user_id))
        except Exception as exc:
            logger.warning("Could not reset persistent warnings: %s", exc)
    with _warning_lock:
        _warning_counts[(int(chat_id), int(user_id))] = 0


def _record_violation(chat_id: int, user, reason: str, message, limit: int, points: int) -> tuple[int, int]:
    user_id = int(user.id)
    if store.enabled:
        try:
            display = " ".join(part for part in [getattr(user, "first_name", ""), getattr(user, "last_name", "")] if part)
            return store.register_violation(
                chat_id=int(chat_id), user_id=user_id, display_name=display,
                username=getattr(user, "username", "") or "", reason=reason,
                points=points, message_id=getattr(message, "message_id", None), warn_limit=limit,
            )
        except Exception as exc:
            logger.error("Supabase violation write failed; using memory fallback: %s", exc)
    key = (int(chat_id), user_id)
    with _warning_lock:
        _warning_counts[key] = min(int(limit), _warning_counts[key] + 1)
        return int(_warning_counts[key]), min(100, points)

def _get_user_bio(user_id: int) -> Optional[str]:
    """Best-effort getChat bio lookup; Telegram does not guarantee every member's bio."""
    if bot is None:
        return None

    now = time.monotonic()
    user_id = int(user_id)
    if BIO_CACHE_TTL_SECONDS > 0:
        with _user_bio_lock:
            cached = _user_bio_cache.get(user_id)
            if cached and now - cached[0] < BIO_CACHE_TTL_SECONDS:
                return cached[1]

    bio: Optional[str]
    try:
        user_chat = bot.get_chat(user_id)
        raw_bio = getattr(user_chat, "bio", None)
        bio = str(raw_bio) if raw_bio is not None else None
    except Exception as exc:
        logger.debug("Bio unavailable for user %s: %s", user_id, exc)
        bio = None

    if BIO_CACHE_TTL_SECONDS > 0:
        with _user_bio_lock:
            _user_bio_cache[user_id] = (now, bio)
            if len(_user_bio_cache) > 5000:
                cutoff = now - BIO_CACHE_TTL_SECONDS
                expired = [uid for uid, (stamp, _value) in _user_bio_cache.items() if stamp < cutoff]
                for uid in expired:
                    _user_bio_cache.pop(uid, None)
                if len(_user_bio_cache) > 5000:
                    for uid in list(_user_bio_cache)[:1000]:
                        _user_bio_cache.pop(uid, None)
    return bio


def _delete_message_ids(chat_id: int, message_id: int) -> None:
    if bot is None:
        return
    try:
        bot.delete_message(int(chat_id), int(message_id))
    except Exception as exc:
        logger.debug("Could not delete message %s in %s: %s", message_id, chat_id, exc)


def _schedule_delete(chat_id: int, message_id: int, delay_seconds: int) -> None:
    if delay_seconds <= 0:
        return
    timer = threading.Timer(
        int(delay_seconds), _delete_message_ids,
        args=(int(chat_id), int(message_id)),
    )
    timer.daemon = True
    timer.start()


def _delete_original_message(message, delay_seconds: int = 0) -> None:
    if message is None:
        return
    if delay_seconds > 0:
        _schedule_delete(message.chat.id, message.message_id, delay_seconds)
    else:
        _delete_message_ids(message.chat.id, message.message_id)


def _mute_duration_label(minutes: int) -> str:
    minutes = int(minutes)
    if minutes <= 0:
        return "نامحدود"
    if minutes < 60:
        return f"{minutes} دقیقه"
    if minutes % 1440 == 0:
        return f"{minutes // 1440} روز"
    if minutes % 60 == 0:
        return f"{minutes // 60} ساعت"
    return f"{minutes} دقیقه"


def _apply_mute(chat_id: int, user_id: int, minutes: int) -> tuple[bool, str]:
    """Mute a member. Requires the bot to be an admin with Restrict Members."""
    if bot is None:
        return False, "ربات راه‌اندازی نشده است"
    try:
        permissions = types.ChatPermissions(
            can_send_messages=False,
            can_send_audios=False,
            can_send_documents=False,
            can_send_photos=False,
            can_send_videos=False,
            can_send_video_notes=False,
            can_send_voice_notes=False,
            can_send_polls=False,
            can_send_other_messages=False,
            can_add_web_page_previews=False,
        )
        until_date = None if int(minutes) <= 0 else int(time.time()) + int(minutes) * 60
        result = bot.restrict_chat_member(
            chat_id=int(chat_id),
            user_id=int(user_id),
            permissions=permissions,
            until_date=until_date,
            use_independent_chat_permissions=True,
        )
        if result is False:
            return False, "تلگرام محدودیت را نپذیرفت"
        return True, _mute_duration_label(minutes)
    except Exception as exc:
        logger.warning("Could not mute user %s in %s: %s", user_id, chat_id, exc)
        return False, str(exc)


def _unmute_user(chat_id: int, user_id: int) -> tuple[bool, str]:
    if bot is None:
        return False, "ربات راه‌اندازی نشده است"
    try:
        permissions = types.ChatPermissions(
            can_send_messages=True,
            can_send_audios=True,
            can_send_documents=True,
            can_send_photos=True,
            can_send_videos=True,
            can_send_video_notes=True,
            can_send_voice_notes=True,
            can_send_polls=True,
            can_send_other_messages=True,
            can_add_web_page_previews=True,
        )
        result = bot.restrict_chat_member(
            chat_id=int(chat_id), user_id=int(user_id),
            permissions=permissions, use_independent_chat_permissions=True,
        )
        return (result is not False), "رفع سکوت" if result is not False else "تلگرام درخواست را نپذیرفت"
    except Exception as exc:
        logger.warning("Could not unmute user %s in %s: %s", user_id, chat_id, exc)
        return False, str(exc)


def _send_ephemeral_notice(
    chat_id: int,
    text: str,
    *,
    reply_to_message_id: Optional[int] = None,
    delete_after: Optional[int] = None,
):
    if bot is None:
        return None
    try:
        sent = bot.send_message(
            int(chat_id), text,
            parse_mode="HTML",
            disable_web_page_preview=True,
            reply_to_message_id=reply_to_message_id,
            allow_sending_without_reply=True,
        )
        delay = WARNING_DELETE_SECONDS_DEFAULT if delete_after is None else int(delete_after)
        if delay > 0:
            _schedule_delete(sent.chat.id, sent.message_id, delay)
        return sent
    except Exception as exc:
        logger.warning("Could not send moderation notice to %s: %s", chat_id, exc)
        return None

# -----------------------------------------------------------------------------
# Warning and fifth-warning action
# -----------------------------------------------------------------------------


def _warning_text(user, reason: str, count: int, limit: int, muted: bool = False, mute_label: str = "") -> str:
    mention = _user_mention(user)
    user_id = int(user.id)
    if muted:
        return (
            "🚫 <b>سکوت اعمال شد</b>\n"
            f"👤 {mention}  <code>{user_id}</code>\n"
            f"⚠️ اخطار: <b>{count}/{limit}</b>\n"
            f"🔇 مدت سکوت: <b>{html.escape(mute_label)}</b>"
        )

    reason_line = "🔗 لینک در بیو" if reason == "وجود لینک در بیو" else f"📌 {html.escape(reason)}"
    if reason == "وجود لینک در بیو":
        instruction = "لینک بیوت رو بردار؛ تکرار کنی سکوت می‌شی."
    elif "توهین" in reason or "بی‌غیرتی" in reason or "بی‌ناموسی" in reason:
        instruction = "این نوع توهین در گروه ممنوعه؛ تکرار کنی سکوت می‌شی."
    else:
        instruction = "این رفتار در گروه مجاز نیست؛ تکرار کنی سکوت می‌شی."
    return (
        f"⚠️ <b>اخطار {count}/{limit}</b>\n"
        f"👤 {mention}  <code>{user_id}</code>\n"
        f"{reason_line}\n"
        f"{instruction}"
    )


def _send_silence_reply(message, delete_after: int) -> bool:
    """Send the exact command expected by Digi Bot as a reply to the offender."""
    if bot is None or message is None:
        return False
    try:
        sent = bot.send_message(
            message.chat.id,
            "سکوت",
            reply_to_message_id=message.message_id,
            allow_sending_without_reply=False,
        )
        if delete_after > 0:
            _schedule_delete(sent.chat.id, sent.message_id, delete_after)
        return True
    except Exception as exc:
        logger.warning("Could not send the Digi Bot silence reply: %s", exc)
        return False


def _violation_points(reason: str) -> int:
    reason = reason or ""
    if "Flood" in reason:
        return 35
    if "تکراری" in reason:
        return 25
    if "بیو" in reason:
        return 30
    if "لینک" in reason:
        return 30
    if "فوروارد" in reason:
        return 20
    if "قفل" in reason:
        return 20
    if "خانواده" in reason or "بی‌غیرتی" in reason or "بی‌ناموسی" in reason:
        return 25
    return 15


def register_violation(
    *, chat_id: int, user, reason: str, message=None,
    private_chat_id: Optional[int] = None, member_is_present: bool = True,
    reject_join_request: bool = False,
) -> int:
    settings = _get_settings(chat_id)
    limit = int(settings["warn_limit"])
    count, risk_score = _record_violation(
        chat_id, user, reason, message, limit, _violation_points(reason)
    )
    delete_after = int(settings["warning_delete_seconds"])

    if message is not None and settings["delete_violations"] and count < limit:
        _delete_original_message(message)

    if private_chat_id is not None:
        text = (
            f"⚠️ <b>اخطار {count}/{limit}</b>\n"
            "🔗 لینک داخل بیوت وجود دارد؛ لطفاً لینک را حذف کن و دوباره درخواست عضویت بده."
        )
        _send_ephemeral_notice(private_chat_id, text, delete_after=delete_after)
        if reject_join_request or count >= limit:
            try:
                if bot is not None:
                    bot.decline_chat_join_request(int(chat_id), int(user.id))
            except Exception as exc:
                logger.warning("Could not decline join request for %s: %s", user.id, exc)
        return count

    action_done = False
    if member_is_present and message is not None and count >= limit:
        key = (int(chat_id), int(user.id))
        now = time.monotonic()
        with _threshold_action_lock:
            previous = _threshold_action_times.get(key, 0.0)
            should_trigger = now - previous >= 60
            if should_trigger:
                _threshold_action_times[key] = now
            if len(_threshold_action_times) > 20000:
                cutoff = now - 3600
                for old_key, stamp in list(_threshold_action_times.items()):
                    if stamp < cutoff:
                        _threshold_action_times.pop(old_key, None)
        if should_trigger:
            mode = str(settings.get("mute_mode", "digi"))
            if mode in {"digi", "both"}:
                action_done = _send_silence_reply(message, delete_after) or action_done
            if mode in {"local", "both"}:
                muted, _mute_label = _apply_mute(chat_id, int(user.id), int(settings["mute_minutes"]))
                action_done = muted or action_done
            if settings["delete_violations"]:
                _delete_original_message(message, delay_seconds=3 if mode in {"digi", "both"} else 0)
        else:
            # The threshold action was already triggered recently; do not spam Digi Bot.
            action_done = True

    if count >= limit:
        mode = str(settings.get("mute_mode", "digi"))
        if mode == "digi" and action_done:
            text = (
                f"🚨 <b>اخطار نهایی {count}/{limit}</b>\n"
                f"👤 {_user_mention(user)}  <code>{int(user.id)}</code>\n"
                "✅ فرمان «سکوت» به‌صورت ریپلای برای Digi Bot ارسال شد."
            )
        elif mode == "digi":
            text = (
                f"🚨 <b>اخطار نهایی {count}/{limit}</b>\n"
                f"👤 {_user_mention(user)}  <code>{int(user.id)}</code>\n"
                "⚠️ فرمان سکوت ارسال نشد؛ دسترسی ارسال پیام و قابلیت Digi Bot را بررسی کنید."
            )
        elif action_done:
            text = (
                f"🚫 <b>محدودیت اعمال شد</b>\n👤 {_user_mention(user)}\n"
                f"⚠️ اخطار: <b>{count}/{limit}</b>\n📊 امتیاز ریسک: <b>{risk_score}/100</b>"
            )
        else:
            text = (
                f"🚨 <b>اخطار نهایی {count}/{limit}</b>\n"
                f"👤 {_user_mention(user)}\n"
                "⚠️ اقدام سکوت انجام نشد؛ دسترسی ربات را بررسی کنید."
            )
    else:
        text = _warning_text(user, reason, count, limit)
        text += f"\n📊 امتیاز ریسک: <b>{risk_score}/100</b>"

    _send_ephemeral_notice(
        chat_id, text, reply_to_message_id=getattr(message, "message_id", None),
        delete_after=delete_after,
    )
    return count

# -----------------------------------------------------------------------------
# GIF / sticker OCR
# -----------------------------------------------------------------------------


def _get_animation_file_id(message) -> Optional[str]:
    content_type = getattr(message, "content_type", "")
    if content_type == "animation" and getattr(message, "animation", None):
        return message.animation.file_id
    if content_type == "document" and getattr(message, "document", None):
        doc = message.document
        mime = (getattr(doc, "mime_type", "") or "").lower()
        file_name = (getattr(doc, "file_name", "") or "").lower()
        if mime in {"image/gif", "application/x-tgsticker", "video/webm"} or file_name.endswith(
            (".gif", ".tgs", ".webm")
        ):
            return doc.file_id
    if content_type == "sticker" and getattr(message, "sticker", None):
        return message.sticker.file_id
    if content_type == "video" and getattr(message, "video", None):
        return message.video.file_id
    return None


def _ocr_pillow_image(image, pytesseract) -> str:
    """OCR transparent Telegram stickers with light/dark and threshold variants.

    This reads visible lettering only; it is not semantic image recognition.
    """
    from PIL import Image, ImageOps, ImageFilter

    try:
        rgba = image.convert("RGBA")
        width, height = rgba.size
        scale = 3 if max(width, height) < 420 else (2 if max(width, height) < 800 else 1)
        if scale > 1:
            rgba = rgba.resize((width * scale, height * scale))

        recognized: list[str] = []
        # Transparent stickers are common. Composite against both light and dark
        # backgrounds so light or dark lettering does not disappear. Use the
        # faster general OCR pass first and threshold fallback only when needed.
        for background in ((255, 255, 255, 255), (24, 24, 24, 255)):
            canvas = Image.new("RGBA", rgba.size, background)
            canvas.alpha_composite(rgba)
            gray = ImageOps.autocontrast(ImageOps.grayscale(canvas.convert("RGB")))
            gray = gray.filter(ImageFilter.SHARPEN)
            text = ""
            try:
                text = pytesseract.image_to_string(
                    gray, lang="fas+eng", config="--oem 1 --psm 6", timeout=3.0
                )
            except Exception as exc:
                logger.debug("OCR grayscale pass skipped: %s", exc)
            text = (text or "").strip()
            if text and text not in recognized:
                recognized.append(text)
            if not text:
                threshold = gray.point(lambda px: 255 if px >= 158 else 0)
                try:
                    fallback = pytesseract.image_to_string(
                        threshold, lang="fas+eng", config="--oem 1 --psm 11", timeout=3.0
                    )
                    fallback = (fallback or "").strip()
                    if fallback and fallback not in recognized:
                        recognized.append(fallback)
                    text = fallback
                except Exception as exc:
                    logger.debug("OCR threshold fallback skipped: %s", exc)
            # Most frames are readable on one background. Skip the second OCR
            # pass when useful text was already found to keep the queue responsive.
            if len(normalize_text(text or "")[1]) >= 3:
                break
        return "\n".join(recognized)
    except Exception as exc:
        logger.debug("OCR image preprocessing failed: %s", exc)
        return ""


def extract_animation_text(message, max_frames: Optional[int] = None) -> str:
    """Read visible text from GIF, static WebP, TGS and WebM sticker frames.

    OCR only reads text visible in sampled frames. It does not understand a
    purely visual/sexual image or infer context from artwork without text.
    """
    if bot is None:
        return ""
    file_id = _get_animation_file_id(message)
    if not file_id:
        return ""

    frame_limit = min(16, max(1, int(max_frames or OCR_MAX_FRAMES)))
    max_bytes = OCR_MAX_FILE_MB * 1024 * 1024
    try:
        file_info = bot.get_file(file_id)
        file_size = int(getattr(file_info, "file_size", 0) or 0)
        if file_size and file_size > max_bytes:
            logger.info("Skipping OCR: media exceeds %s MB", OCR_MAX_FILE_MB)
            return ""
        media_bytes = bot.download_file(file_info.file_path)
        if not media_bytes or len(media_bytes) > max_bytes:
            return ""

        import pytesseract
        from PIL import Image

        recognized: list[str] = []
        remote_suffix = Path(file_info.file_path).suffix.lower()

        # Telegram animated vector sticker (TGS): render representative Lottie frames.
        if remote_suffix == ".tgs":
            from rlottie_python import LottieAnimation

            with tempfile.TemporaryDirectory(prefix="guard_tgs_") as temp_dir:
                tgs_path = Path(temp_dir) / "sticker.tgs"
                tgs_path.write_bytes(media_bytes)
                with LottieAnimation.from_tgs(path=str(tgs_path)) as animation:
                    total_frames = max(1, int(animation.lottie_animation_get_totalframe()))
                    sample_count = min(frame_limit, total_frames)
                    frame_numbers = (
                        [0] if sample_count <= 1 else sorted({
                            round(index * (total_frames - 1) / (sample_count - 1))
                            for index in range(sample_count)
                        })
                    )
                    for frame_number in frame_numbers:
                        try:
                            frame = animation.render_pillow_frame(frame_num=frame_number)
                            text = _ocr_pillow_image(frame, pytesseract)
                            if text:
                                recognized.append(text)
                        except Exception as exc:
                            logger.debug("TGS OCR frame %s skipped: %s", frame_number, exc)
            return "\n".join(recognized)

        # Static Telegram stickers (WebP).
        if remote_suffix == ".webp":
            with Image.open(io.BytesIO(media_bytes)) as sticker_image:
                return _ocr_pillow_image(sticker_image, pytesseract)

        # GIF animations and Telegram video stickers (WebM).
        with tempfile.TemporaryDirectory(prefix="guard_media_ocr_") as temp_dir:
            temp_path = Path(temp_dir)
            suffix = remote_suffix if remote_suffix in {".gif", ".mp4", ".webm"} else ".mp4"
            input_path = temp_path / f"source{suffix}"
            input_path.write_bytes(media_bytes)
            output_pattern = str(temp_path / "frame_%02d.png")

            duration = 0.0
            try:
                probe = subprocess.run(
                    ["ffprobe", "-v", "error", "-show_entries", "format=duration",
                     "-of", "default=noprint_wrappers=1:nokey=1", str(input_path)],
                    capture_output=True, text=True, timeout=6, check=False,
                )
                if probe.returncode == 0:
                    duration = float((probe.stdout or "").strip() or 0)
            except Exception:
                duration = 0.0

            fps = min(10.0, max(0.5, frame_limit / max(duration, 0.25))) if duration else 1.0
            command = [
                "ffmpeg", "-hide_banner", "-loglevel", "error", "-threads", "1",
                "-i", str(input_path), "-vf", f"fps={fps:.6f},scale=1000:-2",
                "-frames:v", str(frame_limit), output_pattern,
            ]
            result = subprocess.run(command, capture_output=True, timeout=30, check=False)
            if result.returncode != 0:
                logger.info("ffmpeg could not decode media: %s", result.stderr[-250:].decode("utf-8", "ignore"))
                return ""

            for frame_path in sorted(temp_path.glob("frame_*.png"))[:frame_limit]:
                try:
                    with Image.open(frame_path) as frame:
                        text = _ocr_pillow_image(frame, pytesseract)
                    if text:
                        recognized.append(text)
                except Exception as exc:
                    logger.debug("Animation OCR frame skipped: %s", exc)

        # Keep unique OCR outputs while preserving frame order. Several sampled
        # frames often contain the same caption and need not be re-matched.
        unique_text: list[str] = []
        seen_compact: set[str] = set()
        for item in recognized:
            compact = normalize_text(item)[1]
            if compact and compact not in seen_compact:
                seen_compact.add(compact)
                unique_text.append(item)
        return "\n".join(unique_text)
    except FileNotFoundError as exc:
        logger.warning("OCR dependency missing (ffmpeg/Tesseract): %s", exc)
    except Exception as exc:
        logger.warning("Animation OCR failed: %s", exc)
    return ""

# -----------------------------------------------------------------------------
# Group community tools: welcome / goodbye / required channel
# -----------------------------------------------------------------------------


def _required_channel_member(chat_id: int, user_id: int, channel: str) -> Optional[bool]:
    """Return True/False when Telegram confirms status, None when unavailable."""
    channel = (channel or "").strip()
    if not channel or bot is None:
        return None
    # Telegram getChatMember expects @username / chat id, not a t.me URL.
    if channel.startswith("https://t.me/"):
        slug = channel.rstrip("/").split("/")[-1]
        if slug.startswith("+") or slug == "joinchat":
            return None  # private invite links cannot be used as chat identifiers
        channel = "@" + slug.lstrip("@")
    key = (int(chat_id), int(user_id), channel.lower())
    now = time.monotonic()
    with _required_member_lock:
        cached = _required_member_cache.get(key)
        if cached and now - cached[0] < 30:
            return cached[1]
    try:
        member = bot.get_chat_member(channel, int(user_id))
        status = getattr(member, "status", "")
        allowed = status in {"creator", "administrator", "member"} or (
            status == "restricted" and bool(getattr(member, "is_member", False))
        )
    except Exception as exc:
        logger.debug("Required-channel membership check unavailable for %s: %s", user_id, exc)
        allowed = None
    with _required_member_lock:
        if len(_required_member_cache) > 20000:
            _required_member_cache.clear()
        _required_member_cache[key] = (now, allowed)
    return allowed


def _join_button_url(channel: str) -> Optional[str]:
    channel = (channel or "").strip()
    if channel.startswith("https://t.me/"):
        return channel
    if channel.startswith("@") and len(channel) > 1:
        return "https://t.me/" + channel[1:]
    if channel and not channel.startswith(("http://", "https://")):
        return "https://t.me/" + channel.lstrip("/")
    return None


def _send_join_required_notice(message, channel: str, delete_after: int = 30) -> None:
    if bot is None:
        return
    url = _join_button_url(channel)
    markup = types.InlineKeyboardMarkup()
    if url:
        markup.add(types.InlineKeyboardButton("عضویت در کانال", url=url))
    try:
        sent = bot.send_message(
            message.chat.id,
            "🔒 برای ارسال پیام ابتدا در کانال الزامی عضو شو.\n"
            "پس از عضویت، دوباره پیام بفرست.",
            reply_markup=markup if url else None,
            reply_to_message_id=message.message_id,
            allow_sending_without_reply=True,
        )
        if delete_after > 0:
            _schedule_delete(sent.chat.id, sent.message_id, delete_after)
    except Exception as exc:
        logger.debug("Could not send required-channel notice: %s", exc)


def _render_member_template(template: str, user, group_title: str) -> str:
    safe_name = _get_user_name(user)
    safe_group = html.escape(group_title or "گروه")
    safe_template = html.escape(template or "")
    return safe_template.replace("{name}", safe_name).replace("{id}", str(int(user.id))).replace("{group}", safe_group)[:1000]


def handle_new_members(message) -> None:
    if not _is_group(message):
        return
    chat_id = int(message.chat.id)
    settings = _get_settings(chat_id)
    _ensure_group_recorded(chat_id, getattr(message.chat, "title", "") or "")
    members = getattr(message, "new_chat_members", []) or []
    for member in members:
        if getattr(member, "is_bot", False):
            continue
        # Check a new member's public bio once at join time when Telegram allows
        # getChat(user_id). Unavailable bios are never assumed to be link-free.
        if settings.get("bio_link_check"):
            bio = _get_user_bio(int(member.id))
            if bio and contains_link(bio):
                now = time.monotonic()
                bio_key = (chat_id, int(member.id))
                with _bio_violation_lock:
                    last_notice = _bio_violation_times.get(bio_key, 0.0)
                    should_warn = now - last_notice >= 300
                    if should_warn:
                        _bio_violation_times[bio_key] = now
                if should_warn:
                    register_violation(
                        chat_id=chat_id, user=member, reason="وجود لینک در بیو",
                        message=None, member_is_present=True,
                    )
                continue
        if settings.get("required_channel_enabled") and settings.get("required_channel"):
            joined = _required_channel_member(chat_id, int(member.id), settings["required_channel"])
            if joined is False:
                _send_join_required_notice(message, settings["required_channel"], settings["warning_delete_seconds"])
                continue
        if settings.get("welcome_enabled"):
            text = _render_member_template(settings.get("welcome_text", ""), member, getattr(message.chat, "title", ""))
            if text:
                _send_ephemeral_notice(chat_id, text, reply_to_message_id=message.message_id, delete_after=settings["warning_delete_seconds"])


def handle_left_member(message) -> None:
    if not _is_group(message):
        return
    settings = _get_settings(message.chat.id)
    member = getattr(message, "left_chat_member", None)
    if member and settings.get("goodbye_enabled"):
        text = _render_member_template(settings.get("goodbye_text", ""), member, getattr(message.chat, "title", ""))
        if text:
            _send_ephemeral_notice(message.chat.id, text, reply_to_message_id=message.message_id, delete_after=settings["warning_delete_seconds"])


# -----------------------------------------------------------------------------
# Moderation pipeline
# -----------------------------------------------------------------------------


def _message_lock_reason(message, settings: dict) -> Optional[str]:
    content_type = getattr(message, "content_type", "")
    lock_map = {
        "photo": ("lock_photos", "ارسال عکس در این گروه قفل است"),
        "video": ("lock_videos", "ارسال ویدیو در این گروه قفل است"),
        "animation": ("lock_stickers", "ارسال GIF در این گروه قفل است"),
        "sticker": ("lock_stickers", "ارسال استیکر در این گروه قفل است"),
        "document": ("lock_documents", "ارسال فایل در این گروه قفل است"),
        "voice": ("lock_voice", "ارسال پیام صوتی در این گروه قفل است"),
        "audio": ("lock_voice", "ارسال فایل صوتی در این گروه قفل است"),
        "video_note": ("lock_videos", "ارسال ویدیوی گرد در این گروه قفل است"),
        "poll": ("lock_polls", "ارسال نظرسنجی در این گروه قفل است"),
    }
    item = lock_map.get(content_type)
    if item and settings.get(item[0], False):
        return item[1]
    return None


def _queue_ocr_check(message, settings: dict) -> bool:
    if not _ocr_slots.acquire(blocking=False):
        logger.info("OCR queue is full; media inspection skipped for this update")
        return False

    def worker():
        try:
            image_text = extract_animation_text(message)
            if not image_text:
                return
            reason = detect_prohibited(
                image_text,
                enable_be_filter=bool(settings["be_filter"]),
                enable_family_filter=bool(settings["family_filter"]),
                extra_terms=_get_custom_terms(message.chat.id),
            )
            if reason:
                register_violation(
                    chat_id=message.chat.id, user=message.from_user,
                    reason=f"نوشته نامناسب داخل GIF/استیکر: {reason}",
                    message=message, member_is_present=True,
                )
        except Exception:
            logger.exception("Background OCR moderation failed")
        finally:
            _ocr_slots.release()

    try:
        _ocr_executor.submit(worker)
        return True
    except Exception:
        _ocr_slots.release()
        logger.exception("Could not queue OCR task")
        return False


def moderate_message(message) -> None:
    if bot is None or not _is_group(message):
        return
    user = getattr(message, "from_user", None)
    if user is None or getattr(user, "is_bot", False):
        return

    chat_id = int(message.chat.id)
    user_id = int(user.id)
    _ensure_group_recorded(chat_id, getattr(message.chat, "title", "") or "")
    text = getattr(message, "text", None) or getattr(message, "caption", None) or ""
    if text.strip().startswith("/"):
        return
    if _is_admin(chat_id, user_id):
        return
    if user_id in _get_allowlist(chat_id):
        return

    settings = _get_settings(chat_id)

    # Required-channel enforcement uses a short per-user cache to avoid an API
    # request for every message. API failures fail open rather than blocking everyone.
    if settings.get("required_channel_enabled") and settings.get("required_channel"):
        membership = _required_channel_member(chat_id, user_id, settings["required_channel"])
        if membership is False:
            _delete_original_message(message)
            _send_join_required_notice(message, settings["required_channel"], settings["warning_delete_seconds"])
            return

    # The previously requested bio-link rule is retained. Telegram may not expose
    # every member's bio through getChat, so unavailable bio is never treated as clean.
    if settings["bio_link_check"]:
        user_bio = _get_user_bio(user_id)
        bio_key = (chat_id, user_id)
        if user_bio and contains_link(user_bio):
            now = time.monotonic()
            with _bio_violation_lock:
                last_notice = _bio_violation_times.get(bio_key, 0.0)
                should_warn = now - last_notice >= 300
                if should_warn:
                    _bio_violation_times[bio_key] = now
                if len(_bio_violation_times) > 20000:
                    cutoff = now - 3600
                    for old_key, stamp in list(_bio_violation_times.items()):
                        if stamp < cutoff:
                            _bio_violation_times.pop(old_key, None)
            if should_warn:
                register_violation(chat_id=chat_id, user=user, reason="وجود لینک در بیو", message=message)
            elif settings["delete_violations"]:
                _delete_original_message(message)
            return
        else:
            with _bio_violation_lock:
                _bio_violation_times.pop(bio_key, None)

    reason = _message_lock_reason(message, settings)
    if reason is None and settings.get("forward_filter"):
        if getattr(message, "forward_origin", None) or getattr(message, "forward_from", None) or getattr(message, "forward_from_chat", None):
            reason = "فوروارد پیام در این گروه ممنوع است"
    if reason is None and settings.get("link_filter") and contains_link(text):
        reason = "ارسال لینک در گروه ممنوع است"
    if reason is None:
        reason = detect_prohibited(
            text,
            enable_be_filter=bool(settings["be_filter"]),
            enable_family_filter=bool(settings["family_filter"]),
            extra_terms=_get_custom_terms(chat_id),
        )
    if reason is None and (settings.get("anti_flood") or (settings.get("anti_duplicate") and text)):
        signal_text = text or f"[media:{getattr(message, 'content_type', 'unknown')}]"
        risk_settings = settings if text else {**settings, "anti_duplicate": False}
        risk_result = risk_engine.inspect(chat_id, user_id, signal_text, risk_settings)
        if risk_result:
            reason = risk_result[0]

    if reason:
        register_violation(chat_id=chat_id, user=user, reason=reason, message=message)
        return

    if settings["media_ocr"]:
        content_type = getattr(message, "content_type", "")
        if content_type in {"animation", "document", "sticker", "video"} and _get_animation_file_id(message):
            _queue_ocr_check(message, settings)

# -----------------------------------------------------------------------------
# Admin panel
# -----------------------------------------------------------------------------


def _setting_label(settings: dict, key: str, title: str) -> str:
    return f"{title}: {'✅ روشن' if settings[key] else '❌ خاموش'}"


def _panel_text(chat_id: int, page: str = "main") -> str:
    s = _get_settings(chat_id)
    title = html.escape(_group_title(chat_id) or str(chat_id))
    storage_label = "🟢 Supabase متصل" if store.health() else "🟡 حافظه موقت / دیتابیس در دسترس نیست"
    head = (
        "🛡️ <b>BORHAN GUARD • CONTROL CENTER</b>\n"
        "━━━━━━━━━━━━━━━━━━━━\n"
        f"🏷️ گروه: <b>{title}</b>\n"
        f"💾 ذخیره‌سازی: <b>{storage_label}</b>\n"
        f"⚠️ آستانه اخطار: <b>{s['warn_limit']}</b>  ·  "
        f"🔇 حالت سکوت: <b>{html.escape(str(s.get('mute_mode','digi')))}</b>\n"
    )
    if page == "security":
        body = (
            "\n<b>🔐 امنیت و فیلترها</b>\n"
            f"{_setting_label(s, 'bio_link_check', 'بررسی لینک بیو')}\n"
            f"{_setting_label(s, 'be_filter', 'فیلتر بی‌غیرتی/بی‌ناموسی')}\n"
            f"{_setting_label(s, 'family_filter', 'فیلتر توهین خانوادگی')}\n"
            f"{_setting_label(s, 'link_filter', 'قفل لینک پیام')}\n"
            f"{_setting_label(s, 'forward_filter', 'قفل فوروارد')}\n"
            f"{_setting_label(s, 'anti_flood', 'ضدفلود')}\n"
            f"{_setting_label(s, 'anti_duplicate', 'ضدپیام تکراری')}\n"
        )
    elif page == "media":
        body = (
            "\n<b>🧩 قفل محتوا و رسانه</b>\n"
            f"{_setting_label(s, 'media_ocr', 'بررسی متن GIF و استیکر')}\n"
            f"{_setting_label(s, 'lock_photos', 'قفل عکس')}\n"
            f"{_setting_label(s, 'lock_videos', 'قفل ویدیو')}\n"
            f"{_setting_label(s, 'lock_stickers', 'قفل استیکر و GIF')}\n"
            f"{_setting_label(s, 'lock_documents', 'قفل فایل و سند')}\n"
            f"{_setting_label(s, 'lock_voice', 'قفل صوت و ویس')}\n"
            f"{_setting_label(s, 'lock_polls', 'قفل نظرسنجی')}\n"
        )
    elif page == "limits":
        body = (
            "\n<b>⚙️ الگوریتم و محدودیت‌ها</b>\n"
            f"⚡ فلود: <b>{s['flood_limit']} پیام / {s['flood_window_seconds']} ثانیه</b>\n"
            f"🔁 تکرار: <b>{s['duplicate_limit']} بار / {s['duplicate_window_seconds']} ثانیه</b>\n"
            f"🧹 حذف پیام اخطار: <b>{s['warning_delete_seconds']} ثانیه</b>\n"
            f"🔇 مدت سکوت محلی: <b>{html.escape(_mute_duration_label(s['mute_minutes']))}</b>\n"
            f"🧠 روش اجرا: <b>{html.escape(s.get('mute_mode','digi'))}</b>\n"
            f"{_setting_label(s, 'delete_violations', 'حذف پیام متخلف')}\n"
        )
    elif page == "community":
        channel = html.escape(str(s.get("required_channel", "") or "تنظیم نشده"))
        body = (
            "\n<b>👋 خوشامدگویی و عضویت اجباری</b>\n"
            f"{_setting_label(s, 'welcome_enabled', 'پیام خوشامدگویی')}\n"
            f"{_setting_label(s, 'goodbye_enabled', 'پیام خداحافظی')}\n"
            f"{_setting_label(s, 'required_channel_enabled', 'عضویت اجباری')}\n"
            f"📣 کانال: <code>{channel}</code>\n"
            "تنظیم کانال: <code>/setrequired @channel</code>\n"
            "لغو کانال: <code>/unsetrequired</code>\n"
            "متن خوشامد: <code>/setwelcome متن</code>\n"
            "متن خداحافظی: <code>/setgoodbye متن</code>\n"
            "جای‌نگهدارها: <code>{name}</code>، <code>{id}</code>، <code>{group}</code>"
        )
    elif page == "tools":
        terms = _get_custom_terms(chat_id)
        allowlist = _get_allowlist(chat_id)
        body = (
            "\n<b>🧰 ابزارهای مدیریتی</b>\n"
            f"🧩 عبارت سفارشی: <b>{len(terms)}</b>\n"
            f"👥 کاربران سفید: <b>{len(allowlist)}</b>\n"
            "افزودن عبارت: <code>/addword عبارت</code>\n"
            "حذف عبارت: <code>/delword عبارت</code>\n"
            "نمایش عبارت‌ها: <code>/words</code>\n"
            "استثنا با ریپلای: <code>/allowuser</code>\n"
            "حذف استثنا با ریپلای: <code>/unallowuser</code>\n"
            "پاک‌کردن اخطار با ریپلای: <code>/resetwarn</code>\n"
            "رفع سکوت با ریپلای: <code>/unmute</code>\n"
        )
    elif page == "stats":
        try:
            stats = store.dashboard_stats(chat_id) if store.enabled else {"events_24h": 0, "top_users": []}
            top = stats.get("top_users", [])
            top_text = "\n".join(
                f"• <code>{int(x.get('user_id',0))}</code> — اخطار <b>{int(x.get('warning_count',0))}</b> — ریسک <b>{int(x.get('risk_score',0))}/100</b>"
                for x in top
            ) or "هنوز داده‌ای ثبت نشده است."
            body = (
                "\n<b>📊 گزارش عملکرد ۲۴ ساعت اخیر</b>\n"
                f"🚨 رویدادهای ثبت‌شده: <b>{int(stats.get('events_24h',0))}</b>\n\n"
                "<b>کاربران با بیشترین اخطار</b>\n" + top_text
            )
        except Exception as exc:
            logger.warning("Stats panel failed: %s", exc)
            body = "\n📊 آمار در حال حاضر در دسترس نیست. اتصال Supabase را بررسی کنید."
    else:
        body = (
            "\n<b>⚡ پنل کنترل هوشمند</b>\n"
            "از بخش‌های زیر تنظیمات امنیت، رسانه و الگوریتم را کنترل کن.\n\n"
            f"{_setting_label(s, 'bio_link_check', 'بررسی لینک بیو')}\n"
            f"{_setting_label(s, 'anti_flood', 'ضدفلود')}\n"
            f"{_setting_label(s, 'anti_duplicate', 'ضدپیام تکراری')}\n"
            f"{_setting_label(s, 'media_ocr', 'OCR رسانه')}\n"
            f"{_setting_label(s, 'delete_violations', 'حذف پیام متخلف')}\n\n"
            "<i>اخطارها، تنظیمات و رویدادها در Supabase ذخیره می‌شوند.</i>"
        )
    return head + body


def _panel_markup(chat_id: int, page: str = "main"):
    s = _get_settings(chat_id)
    markup = types.InlineKeyboardMarkup(row_width=2)
    if page == "main":
        markup.add(
            types.InlineKeyboardButton("🔐 امنیت و ضداسپم", callback_data="gg:page:security"),
            types.InlineKeyboardButton("🧩 قفل رسانه", callback_data="gg:page:media"),
        )
        markup.add(
            types.InlineKeyboardButton("⚙️ الگوریتم و محدودیت", callback_data="gg:page:limits"),
            types.InlineKeyboardButton("🧰 ابزارها", callback_data="gg:page:tools"),
        )
        markup.add(types.InlineKeyboardButton("👋 خوشامد و عضویت", callback_data="gg:page:community"))
        markup.add(types.InlineKeyboardButton("📊 آمار و گزارش", callback_data="gg:page:stats"))
    elif page == "security":
        keys = ["bio_link_check", "be_filter", "family_filter", "link_filter", "forward_filter", "anti_flood", "anti_duplicate"]
        for key in keys:
            title = {
                "bio_link_check":"🔗 لینک بیو", "be_filter":"فیلتر بی‌غیرتی", "family_filter":"توهین خانوادگی",
                "link_filter":"قفل لینک پیام", "forward_filter":"قفل فوروارد", "anti_flood":"ضدفلود", "anti_duplicate":"ضدتکرار"
            }[key]
            markup.add(types.InlineKeyboardButton(_setting_label(s, key, title), callback_data=f"gg:toggle:{key}"))
    elif page == "media":
        keys = ["media_ocr", "lock_photos", "lock_videos", "lock_stickers", "lock_documents", "lock_voice", "lock_polls"]
        for key in keys:
            title = {
                "media_ocr":"🔎 OCR GIF/استیکر", "lock_photos":"🖼 قفل عکس", "lock_videos":"🎬 قفل ویدیو",
                "lock_stickers":"✨ قفل استیکر/GIF", "lock_documents":"📁 قفل فایل", "lock_voice":"🎙 قفل صوت", "lock_polls":"📊 قفل نظرسنجی"
            }[key]
            markup.add(types.InlineKeyboardButton(_setting_label(s, key, title), callback_data=f"gg:toggle:{key}"))
    elif page == "limits":
        markup.add(types.InlineKeyboardButton(f"⚠️ اخطار: {s['warn_limit']}", callback_data="gg:cycle:warn_limit"))
        markup.add(types.InlineKeyboardButton(f"⚡ فلود: {s['flood_limit']}/{s['flood_window_seconds']}s", callback_data="gg:cycle:flood_limit"))
        markup.add(types.InlineKeyboardButton(f"🔁 تکراری: {s['duplicate_limit']}", callback_data="gg:cycle:duplicate_limit"))
        markup.add(types.InlineKeyboardButton(f"🧹 حذف اخطار: {s['warning_delete_seconds']}s", callback_data="gg:cycle:warning_delete_seconds"))
        markup.add(types.InlineKeyboardButton(f"🔇 سکوت: {_mute_duration_label(s['mute_minutes'])}", callback_data="gg:cycle:mute_minutes"))
        markup.add(types.InlineKeyboardButton(f"🎛 روش سکوت: {s.get('mute_mode','digi')}", callback_data="gg:cycle:mute_mode"))
        markup.add(types.InlineKeyboardButton(_setting_label(s, "delete_violations", "🧹 حذف تخلف"), callback_data="gg:toggle:delete_violations"))
    elif page == "community":
        for key, title in [
            ("welcome_enabled", "👋 خوشامدگویی"),
            ("goodbye_enabled", "👋 خداحافظی"),
            ("required_channel_enabled", "📣 عضویت اجباری"),
        ]:
            markup.add(types.InlineKeyboardButton(_setting_label(s, key, title), callback_data=f"gg:toggle:{key}"))
    elif page == "tools":
        markup.add(types.InlineKeyboardButton("🧩 مدیریت کلمات", callback_data="gg:terms"))
        markup.add(types.InlineKeyboardButton("👥 لیست سفید", callback_data="gg:allowlist"))
        markup.add(types.InlineKeyboardButton("📊 آمار", callback_data="gg:page:stats"))
    elif page == "stats":
        markup.add(types.InlineKeyboardButton("🔄 به‌روزرسانی آمار", callback_data="gg:page:stats"))
    markup.add(types.InlineKeyboardButton("⬅️ بازگشت", callback_data="gg:page:main"))
    markup.add(types.InlineKeyboardButton("✖ بستن پنل", callback_data="gg:close"))
    return markup

def _require_admin_message(message) -> bool:
    if not _is_group(message):
        bot.reply_to(message, "این دستور را داخل گروه اجرا کنید.")
        return False
    if not _can_manage(message.chat.id, message.from_user.id):
        bot.reply_to(message, "⛔ فقط مالک، مدیر کل یا مدیران همین گروه اجازه استفاده از پنل را دارند.")
        return False
    return True


def _send_panel(message) -> None:
    if not _require_admin_message(message):
        return
    bot.send_message(
        message.chat.id,
        _panel_text(message.chat.id, "main"),
        parse_mode="HTML",
        reply_markup=_panel_markup(message.chat.id, "main"),
        disable_web_page_preview=True,
    )


def _send_terms_help(chat_id: int) -> None:
    bot.send_message(
        chat_id,
        "🧩 <b>مدیریت عبارت‌های ممنوعه</b>\n"
        "برای افزودن عبارت:\n<code>/addword عبارت</code>\n\n"
        "برای حذف عبارت:\n<code>/delword عبارت</code>\n\n"
        "نمایش عبارت‌ها: <code>/words</code>\n"
        "پاک‌کردن همه: <code>/clearwords</code>\n\n"
        "عبارت سفارشی فقط در همین گروه اعمال می‌شود و در Supabase ذخیره می‌شود.\n"
        "نکته: افزودن کلمهٔ تنها «بی» ممنوع است، چون در فارسی کاربرد عادی زیادی دارد.",
        parse_mode="HTML",
    )


def _send_allowlist_help(chat_id: int) -> None:
    bot.send_message(
        chat_id,
        "👥 <b>استثنای کاربران</b>\n"
        "برای مستثناکردن یک عضو، روی پیام او ریپلای کن و بفرست:\n"
        "<code>/allowuser</code>\n\n"
        "برای حذف از استثنا:\n<code>/unallowuser</code>\n\n"
        "کاربران مستثناشده از فیلتر خودکار این گروه عبور می‌کنند.",
        parse_mode="HTML",
    )


def _auto_leave_unapproved_enabled(force_refresh: bool = False) -> bool:
    now = time.monotonic()
    with _auto_leave_lock:
        if not force_refresh and now - _auto_leave_cache["loaded_at"] < 30:
            return bool(_auto_leave_cache["value"])
    value = AUTO_LEAVE_UNAPPROVED_DEFAULT
    if store.enabled:
        try:
            value = bool(store.get_bot_setting("auto_leave_unapproved_chats", value))
        except Exception as exc:
            logger.warning("Could not read owner chat policy; using configured default: %s", exc)
    with _auto_leave_lock:
        _auto_leave_cache["value"] = value
        _auto_leave_cache["loaded_at"] = now
    return value


def _set_auto_leave_unapproved(enabled: bool) -> None:
    if store.enabled:
        store.set_bot_setting("auto_leave_unapproved_chats", bool(enabled))
    with _auto_leave_lock:
        _auto_leave_cache["value"] = bool(enabled)
        _auto_leave_cache["loaded_at"] = time.monotonic()


def _resolve_chat_reference(value: str):
    value = (value or "").strip()
    if not value:
        raise ValueError("شناسه گروه/کانال یا @username را وارد کن.")
    if value.startswith("https://t.me/"):
        slug = value.rstrip("/").split("/")[-1]
        if slug.startswith("+") or slug == "joinchat":
            raise ValueError("لینک دعوت خصوصی برای شناسایی چت کافی نیست؛ Chat ID را وارد کن.")
        value = "@" + slug.lstrip("@")
    if value.lstrip("-").isdigit():
        chat_id = int(value)
        try:
            chat = bot.get_chat(chat_id) if bot is not None else None
        except Exception:
            chat = None
        return chat_id, chat
    if not value.startswith("@"):
        value = "@" + value
    if bot is None:
        raise RuntimeError("ربات در دسترس نیست.")
    chat = bot.get_chat(value)
    return int(chat.id), chat


def _chat_type_and_title(chat, fallback_title: str = "") -> tuple[str, str]:
    chat_type = getattr(chat, "type", "unknown") if chat is not None else "unknown"
    title = (getattr(chat, "title", "") or getattr(chat, "username", "") or fallback_title or "") if chat is not None else fallback_title
    return str(chat_type), str(title)[:200]


def _owner_chat_summary_text() -> str:
    enabled = _auto_leave_unapproved_enabled(force_refresh=True)
    rows = store.list_managed_chats(50) if store.enabled else []
    lines = []
    for row in rows:
        chat_id = int(row.get("chat_id", 0))
        title = html.escape(str(row.get("title") or "بدون عنوان"))
        kind = html.escape(str(row.get("chat_type") or "unknown"))
        status = html.escape(str(row.get("status") or "unknown"))
        allowed = bool(row.get("is_allowed"))
        badge = "✅ مجاز" if allowed else "⏳ تأییدنشده"
        lines.append(f"• <b>{title}</b> ({kind})\n  <code>{chat_id}</code> · {status} · {badge}")
    content = "\n\n".join(lines) if lines else "هنوز گروه یا کانالی ثبت نشده است."
    return (
        "👑 <b>مدیریت گروه‌ها و کانال‌های ربات</b>\n"
        f"🚪 خروج خودکار از چت‌های تأییدنشده: <b>{'فعال' if enabled else 'خاموش'}</b>\n\n"
        + content
        + "\n\n<b>دستورها</b>\n"
        "/keepchat CHAT_ID — نگه‌داشتن گروه/کانال\n"
        "/leavechat CHAT_ID — خروج فوری\n"
        "/autoleave on — خروج خودکار از چت‌های تأییدنشده\n"
        "/autoleave off — غیرفعال‌کردن خروج خودکار\n"
        "/chats — تازه‌سازی فهرست"
    )


def _send_start_menu(message) -> None:
    user = message.from_user
    name = _get_user_name(user)
    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.add(
        types.InlineKeyboardButton("🛡 امکانات ربات", callback_data="startmenu:features"),
        types.InlineKeyboardButton("📚 راهنما و دستورها", callback_data="startmenu:help"),
    )
    markup.add(
        types.InlineKeyboardButton("🆔 شناسه من", callback_data="startmenu:id"),
        types.InlineKeyboardButton("📊 وضعیت ربات", callback_data="startmenu:status"),
    )
    if _is_owner(user.id):
        markup.add(types.InlineKeyboardButton("👑 کنسول مالک", callback_data="startmenu:owner"))
    markup.add(types.InlineKeyboardButton("✖ بستن منو", callback_data="startmenu:close"))
    text = (
        f"سلام {name}! 👋\n\n"
        "به <b>Borhan_SK Group Guard</b> خوش آمدی.\n"
        "یک دستیار مدیریت گروه با فیلتر هوشمند، ضداسپم، بررسی بیو و OCR متن GIF و استیکر.\n\n"
        "از منوی زیر قابلیت موردنظرت را انتخاب کن.\n"
        f"⏳ این منو پس از {START_MENU_TTL_SECONDS // 60 or 1} دقیقه به‌صورت خودکار بسته می‌شود؛ هر زمان هم می‌توانی دکمه بستن را بزنی."
    )
    sent = bot.send_message(message.chat.id, text, parse_mode="HTML", reply_markup=markup, disable_web_page_preview=True)
    _schedule_delete(sent.chat.id, sent.message_id, START_MENU_TTL_SECONDS)


def _start_menu_page(page: str, user_id: int) -> tuple[str, object]:
    if page == "features":
        text = (
            "🛡️ <b>امکانات Borhan_SK Group Guard</b>\n\n"
            "• فیلتر توهین بی‌غیرتی/بی‌ناموسی و توهین خانوادگی\n"
            "• تشخیص لینک بیو در حد اطلاعات قابل‌دسترسی Telegram\n"
            "• OCR فریم‌های GIF، استیکر WebP، TGS و WebM برای خواندن نوشته\n"
            "• ضدفلود، ضدپیام تکراری، قفل لینک و رسانه\n"
            "• اخطار مرحله‌ای؛ در حالت پیش‌فرض اخطار پنجم فرمان «سکوت» را برای Digi Bot می‌فرستد\n"
            "• خوشامدگویی، خداحافظی، عضویت اجباری و پنل تنظیمات گروه\n\n"
            "نکته: OCR نوشته داخل تصویر را می‌خواند؛ محتوای تصویری بدون نوشته را از نظر معنایی تشخیص نمی‌دهد."
        )
    elif page == "help":
        text = (
            "📚 <b>راهنمای سریع</b>\n\n"
            "/panel — پنل مدیر گروه\n"
            "/stats — آمار گروه\n"
            "/warns — تعداد اخطارهای شما\n"
            "/myid — شناسه تلگرام\n"
            "/owner — کنسول مالک در PV\n"
            "/chats — فهرست گروه‌ها/کانال‌های ربات (مالک)\n"
            "/keepchat ID — تأیید و نگه‌داشتن چت (مالک)\n"
            "/leavechat ID — خروج از چت (مالک)\n"
            "/autoleave on|off — سیاست خروج خودکار (مالک)"
        )
    elif page == "id":
        text = f"🆔 شناسه عددی تلگرام شما:\n<code>{int(user_id)}</code>"
    elif page == "status":
        text = (
            "📊 <b>وضعیت سرویس</b>\n"
            f"ربات: {'✅ آماده' if bot is not None else '❌ تنظیم نشده'}\n"
            f"Supabase: {'✅ متصل' if store.health() else '⚠️ در دسترس نیست'}\n"
            f"مالک تنظیم شده: {'✅' if OWNER_ID > 0 else '❌'}\n"
            "برای جزئیات بیشتر /status را اجرا کن."
        )
    elif page == "owner" and _is_owner(user_id):
        text = (
            "👑 <b>کنسول مالک Borhan_SK</b>\n\n"
            f"شناسه مالک: <code>{OWNER_ID}</code>\n"
            f"Supabase: <b>{'متصل' if store.health() else 'قطع/تنظیم‌نشده'}</b>\n"
            f"خروج خودکار از چت‌های تأییدنشده: <b>{'فعال' if _auto_leave_unapproved_enabled() else 'خاموش'}</b>\n\n"
            "دستورهای مدیریت گروه‌ها و کانال‌ها: /chats ، /keepchat ID ، /leavechat ID ، /autoleave on|off\n"
            "مدیریت مدیرکل: /owner_add_admin ID و /owner_del_admin ID"
        )
    else:
        text = "این بخش در دسترس نیست."

    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.add(
        types.InlineKeyboardButton("🏠 منوی اصلی", callback_data="startmenu:home"),
        types.InlineKeyboardButton("✖ بستن", callback_data="startmenu:close"),
    )
    return text, markup


def _handle_bot_membership_update(update) -> None:
    if bot is None:
        return
    chat = getattr(update, "chat", None)
    new_member = getattr(update, "new_chat_member", None)
    if chat is None or new_member is None:
        return
    chat_id = int(chat.id)
    chat_type, title = _chat_type_and_title(chat)
    new_status = str(getattr(new_member, "status", "unknown"))
    is_member = new_status in {"creator", "administrator", "member"} or (
        new_status == "restricted" and bool(getattr(new_member, "is_member", False))
    )
    if is_member:
        allowed = False
        if store.enabled:
            try:
                existing = store.get_managed_chat(chat_id)
                allowed = bool(existing and existing.get("is_allowed"))
                store.register_managed_chat(chat_id, title, chat_type, "active")
            except Exception as exc:
                logger.error("Could not save bot membership for %s: %s", chat_id, exc)
        if _auto_leave_unapproved_enabled() and not allowed:
            try:
                bot.leave_chat(chat_id)
                if store.enabled:
                    store.set_managed_chat_status(chat_id, "left_auto_unapproved")
                if OWNER_ID > 0:
                    bot.send_message(
                        OWNER_ID,
                        "🚪 ربات به چتی اضافه شد که در فهرست مجاز نبود و طبق سیاست خروج خودکار آن را ترک کرد.\n"
                        f"عنوان: <b>{html.escape(title or 'بدون عنوان')}</b>\n"
                        f"نوع: <code>{html.escape(chat_type)}</code>\n"
                        f"شناسه: <code>{chat_id}</code>\n\n"
                        "برای نگه‌داشتن آن، قبل از افزودن ربات از /keepchat استفاده کن.",
                        parse_mode="HTML",
                    )
                logger.info("Auto-left unapproved chat %s (%s)", chat_id, title)
            except Exception as exc:
                logger.warning("Could not auto-leave unapproved chat %s: %s", chat_id, exc)
                if OWNER_ID > 0:
                    try:
                        bot.send_message(OWNER_ID, f"⚠️ خروج خودکار از چت {chat_id} ناموفق بود: {html.escape(str(exc)[:180])}", parse_mode="HTML")
                    except Exception:
                        pass
        else:
            logger.info("Bot joined chat %s (%s); approved=%s", chat_id, title, allowed)
            if OWNER_ID > 0:
                try:
                    bot.send_message(OWNER_ID, f"➕ ربات به چت جدید اضافه شد:\n<b>{html.escape(title or 'بدون عنوان')}</b>\nنوع: <code>{html.escape(chat_type)}</code>\nشناسه: <code>{chat_id}</code>\nتأییدشده: <b>{'بله' if allowed else 'خیر'}</b>\nبرای نگه‌داشتن: <code>/keepchat {chat_id}</code>\nبرای خروج: <code>/leavechat {chat_id}</code>", parse_mode="HTML")
                except Exception:
                    pass
    else:
        if store.enabled:
            try:
                store.register_managed_chat(chat_id, title, chat_type, "left")
                store.set_managed_chat_status(chat_id, "left" if new_status == "left" else new_status)
            except Exception as exc:
                logger.warning("Could not save bot left status for %s: %s", chat_id, exc)
        logger.info("Bot membership changed in %s to %s", chat_id, new_status)


if bot is not None:

    @bot.message_handler(commands=["start"])
    def command_start(message):
        if getattr(message.chat, "type", "") == "private":
            _send_start_menu(message)
        else:
            bot.reply_to(message, "سلام! 👋 برای راهنما /help و برای تنظیمات گروه /panel را بزن.")

    @bot.message_handler(commands=["help", "rules"])
    def command_help(message):
        text = (
            "🛡️ <b>گارد مدیریت گروه</b>\n"
            "━━━━━━━━━━━━━━━━━━\n"
            "• فیلتر بی‌غیرتی/بی‌ناموسی و توهین یا صحبت جنسی درباره خانواده.\n"
            "• محتوای جنسی بدون توهین خانوادگی به‌تنهایی تخلف نیست.\n"
            "• نوشتهٔ قابل‌خواندن در GIF، استیکر ثابت، TGS و WebM بررسی می‌شود؛ تصویر بدون نوشته قابل فهم معنایی نیست.\n"
            "• لینک بیو فقط وقتی تشخیص داده می‌شود که تلگرام اطلاعات بیو را در اختیار ربات بگذارد.\n"
            "• در اخطار پنجم، فرمان «سکوت» به‌صورت ریپلای برای Digi Bot ارسال می‌شود.\n"
            "• ضدفلود، ضدتکرار، قفل لینک/فوروارد و قفل رسانه قابل تنظیم است.\n"
            "• تنظیمات، اخطارها و گزارش‌ها در Supabase ذخیره می‌شوند.\n\n"
            "<b>دستورات اعضا</b>\n"
            "<code>/warns</code> — تعداد اخطارهای شما\n"
            "<code>/status</code> — وضعیت ربات\n"
            "<code>/myid</code> — نمایش شناسه عددی تلگرام\n\n"
            "<b>دستورات مدیران</b>\n"
            "<code>/panel</code> — پنل تنظیمات\n"
            "<code>/stats</code> — آمار گروه\n"
            "<code>/owner</code> — پنل مالک (فقط خصوصی)\n"
            "<code>/resetwarn</code> — پاک‌کردن اخطار (با ریپلای)\n"
            "<code>/unmute</code> — رفع سکوت (با ریپلای)\n"
            "<code>/addword</code> و <code>/delword</code> — مدیریت عبارت‌ها\n"
            "<code>/allowuser</code> و <code>/unallowuser</code> — مدیریت استثناها\n"
            "<code>/warn</code>، <code>/mute</code>، <code>/ban</code>، <code>/unban</code>، <code>/kick</code> — مدیریت اعضا\n"
            "<code>/setrequired @channel</code> — عضویت اجباری\n"
            "<code>/setwelcome</code> و <code>/setgoodbye</code> — تنظیم پیام ورود/خروج"
        )
        bot.send_message(message.chat.id, text, parse_mode="HTML", disable_web_page_preview=True)

    @bot.message_handler(commands=["panel", "guardpanel", "settings"])
    def command_panel(message):
        _send_panel(message)

    @bot.message_handler(commands=["warns"])
    def command_warns(message):
        if not _is_group(message):
            bot.reply_to(message, "این دستور را داخل گروه اجرا کنید.")
            return
        s = _get_settings(message.chat.id)
        count = _warning_count(message.chat.id, message.from_user.id)
        bot.reply_to(
            message,
            f"📊 اخطارهای شما: <b>{count}/{s['warn_limit']}</b>",
            parse_mode="HTML",
        )

    @bot.message_handler(commands=["status"])
    def command_status(message):
        s = _get_settings(message.chat.id) if _is_group(message) else _default_group_settings
        status_text = (
            "🛡️ <b>وضعیت گارد</b>\n"
            f"اخطار: <b>{s['warn_limit']}</b>\n"
            f"حذف پیام اخطار: <b>{s['warning_delete_seconds']} ثانیه</b>\n"
            f"مدت سکوت: <b>{html.escape(_mute_duration_label(s['mute_minutes']))}</b>\n"
            f"OCR رسانه: <b>{'فعال' if s['media_ocr'] else 'غیرفعال'}</b>\n"
            f"ذخیره‌سازی: <b>{'Supabase' if store.health() else 'حافظه موقت'}</b>"
        )
        bot.send_message(message.chat.id, status_text, parse_mode="HTML")

    @bot.message_handler(commands=["resetwarn"])
    def command_reset_warn(message):
        if not _require_admin_message(message):
            return
        target = getattr(getattr(message, "reply_to_message", None), "from_user", None)
        if target is None:
            bot.reply_to(message, "برای پاک‌کردن اخطار، این دستور را با ریپلای روی پیام کاربر بفرست.")
            return
        _reset_warning(message.chat.id, int(target.id))
        bot.reply_to(message, f"✅ اخطارهای {_user_mention(target)} پاک شد.", parse_mode="HTML")

    @bot.message_handler(commands=["unmute"])
    def command_unmute(message):
        if not _require_admin_message(message):
            return
        target = getattr(getattr(message, "reply_to_message", None), "from_user", None)
        if target is None:
            bot.reply_to(message, "برای رفع سکوت، این دستور را با ریپلای روی پیام کاربر بفرست.")
            return
        ok, detail = _unmute_user(message.chat.id, int(target.id))
        bot.reply_to(
            message,
            ("✅ سکوت کاربر برداشته شد." if ok else f"❌ رفع سکوت انجام نشد: {html.escape(detail)}"),
            parse_mode="HTML",
        )

    @bot.message_handler(commands=["addword", "delword"])
    def command_manage_word(message):
        if not _require_admin_message(message):
            return
        parts = (message.text or "").split(maxsplit=1)
        if len(parts) < 2 or not parts[1].strip():
            bot.reply_to(message, "عبارت را هم بنویس. مثال: <code>/addword بی‌غیرت</code>", parse_mode="HTML")
            return
        term = parts[1].strip()
        from moderation import normalize_text
        _readable, compact = normalize_text(term)
        if len(compact) < 3 or compact == "بی":
            bot.reply_to(message, "⛔ این عبارت بیش از حد کوتاه یا عمومی است و اضافه نمی‌شود.")
            return
        command = message.text.split(maxsplit=1)[0].split("@")[0]
        if command == "/addword":
            with _settings_lock:
                _custom_terms[int(message.chat.id)].add(compact)
                _custom_terms_loaded.add(int(message.chat.id))
            if store.enabled:
                try:
                    store.add_custom_term(message.chat.id, compact, term, message.from_user.id)
                except Exception as exc:
                    logger.warning("Could not persist custom term: %s", exc)
            response = f"✅ عبارت <code>{html.escape(term)}</code> به فیلتر همین گروه اضافه شد."
        else:
            existed = compact in _get_custom_terms(message.chat.id)
            with _settings_lock:
                _custom_terms[int(message.chat.id)].discard(compact)
            if store.enabled:
                try:
                    store.delete_custom_term(message.chat.id, compact)
                except Exception as exc:
                    logger.warning("Could not delete persistent custom term: %s", exc)
            response = f"✅ عبارت <code>{html.escape(term)}</code> حذف شد." if existed else "این عبارت در فهرست سفارشی نبود."
        bot.reply_to(message, response, parse_mode="HTML")

    @bot.message_handler(commands=["words"])
    def command_words(message):
        if not _require_admin_message(message):
            return
        terms = sorted(_get_custom_terms(message.chat.id))
        text = "🧩 <b>عبارت‌های سفارشی</b>\n" + ("\n".join(f"• <code>{html.escape(x)}</code>" for x in terms) if terms else "هنوز عبارتی اضافه نشده است.")
        bot.reply_to(message, text, parse_mode="HTML")

    @bot.message_handler(commands=["clearwords"])
    def command_clear_words(message):
        if not _require_admin_message(message):
            return
        with _settings_lock:
            _custom_terms[int(message.chat.id)].clear()
            _custom_terms_loaded.add(int(message.chat.id))
        if store.enabled:
            try:
                store.clear_custom_terms(message.chat.id)
            except Exception as exc:
                logger.warning("Could not clear persistent custom terms: %s", exc)
        bot.reply_to(message, "✅ همه عبارت‌های سفارشی این گروه پاک شدند.")

    @bot.message_handler(commands=["allowuser", "unallowuser"])
    def command_allow_user(message):
        if not _require_admin_message(message):
            return
        target = getattr(getattr(message, "reply_to_message", None), "from_user", None)
        if target is None:
            bot.reply_to(message, "این دستور را با ریپلای روی پیام کاربر بفرست.")
            return
        command = (message.text or "").split()[0].split("@")[0]
        with _settings_lock:
            users = _whitelisted_users[int(message.chat.id)]
            _allowlist_loaded.add(int(message.chat.id))
            if command == "/allowuser":
                users.add(int(target.id))
                response = f"✅ {_user_mention(target)} از فیلتر خودکار مستثنا شد."
            else:
                users.discard(int(target.id))
                response = f"✅ {_user_mention(target)} از فهرست استثنا حذف شد."
        if store.enabled:
            try:
                if command == "/allowuser":
                    store.set_allowlist(message.chat.id, target.id, message.from_user.id)
                else:
                    store.remove_allowlist(message.chat.id, target.id)
            except Exception as exc:
                logger.warning("Could not persist allowlist: %s", exc)
        bot.reply_to(message, response, parse_mode="HTML")

    @bot.message_handler(commands=["stats"])
    def command_stats(message):
        if not _require_admin_message(message):
            return
        try:
            stats = store.dashboard_stats(message.chat.id) if store.enabled else {"events_24h": 0, "top_users": []}
            bot.reply_to(message, f"📊 رویدادهای ۲۴ ساعت اخیر: <b>{int(stats.get('events_24h', 0))}</b>\n👥 کاربران پرتخلف: <b>{len(stats.get('top_users', []))}</b>", parse_mode="HTML")
        except Exception as exc:
            logger.warning("Stats command failed: %s", exc)
            bot.reply_to(message, "آمار در دسترس نیست؛ اتصال Supabase را بررسی کنید.")

    @bot.message_handler(commands=["myid"])
    def command_my_id(message):
        bot.reply_to(message, f"شناسه عددی تلگرام شما: <code>{int(message.from_user.id)}</code>", parse_mode="HTML")

    @bot.message_handler(commands=["owner"])
    def command_owner(message):
        if message.chat.type != "private":
            bot.reply_to(message, "پنل مالک را در گفتگوی خصوصی ربات باز کن.")
            return
        if not _is_owner(message.from_user.id):
            bot.reply_to(message, "⛔ فقط مالک اصلی ربات اجازه دسترسی دارد.")
            return
        if not store.enabled:
            bot.reply_to(message, "⚠️ Supabase تنظیم نشده است. متغیرهای SUPABASE_URL و SUPABASE_SERVICE_ROLE_KEY را در Render اضافه کن.")
            return
        groups = store.owner_groups()
        rows = [f"• <code>{int(g.get('chat_id',0))}</code> — {html.escape(g.get('title') or 'گروه بدون عنوان')}" for g in groups]
        text = (
            "👑 <b>BORHAN_SK • OWNER CONSOLE</b>\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            f"🆔 مالک: <code>{int(OWNER_ID)}</code>\n"
            f"💾 Supabase: <b>{'متصل' if store.health(force=True) else 'قطع'}</b>\n"
            f"👥 گروه‌های ثبت‌شده: <b>{len(groups)}</b>\n\n"
            + ("\n".join(rows) if rows else "هنوز گروهی ثبت نشده است.")
            + "\n\nمدیریت گروه/کانال: /chats ، /keepchat ID ، /leavechat ID ، /autoleave on|off"
            + "\nمدیریت مدیرکل: /owner_add_admin ID و /owner_del_admin ID"
        )
        bot.send_message(message.chat.id, text, parse_mode="HTML", disable_web_page_preview=True)

    @bot.message_handler(commands=["owner_add_admin", "owner_del_admin"])
    def command_owner_admins(message):
        if message.chat.type != "private" or not _is_owner(message.from_user.id):
            bot.reply_to(message, "⛔ فقط مالک اصلی در گفتگوی خصوصی می‌تواند مدیرکل مدیریت کند.")
            return
        parts = (message.text or "").split()
        if len(parts) != 2 or not parts[1].isdigit():
            bot.reply_to(message, "شناسه عددی تلگرام را وارد کن. مثال: /owner_add_admin 123456789")
            return
        target_id = int(parts[1])
        try:
            if parts[0].split("@")[0] == "/owner_add_admin":
                store.add_global_admin(target_id, message.from_user.id)
                _global_admin_cache[target_id] = (time.monotonic(), True)
                bot.reply_to(message, f"✅ کاربر <code>{target_id}</code> به مدیران کل اضافه شد.", parse_mode="HTML")
            else:
                store.remove_global_admin(target_id)
                _global_admin_cache[target_id] = (time.monotonic(), False)
                bot.reply_to(message, f"✅ دسترسی مدیرکل <code>{target_id}</code> حذف شد.", parse_mode="HTML")
        except Exception as exc:
            logger.exception("Owner admin management failed")
            bot.reply_to(message, f"❌ ذخیره تغییر انجام نشد: {html.escape(str(exc)[:180])}", parse_mode="HTML")

    @bot.message_handler(commands=["chats"])
    def command_owner_chats(message):
        if message.chat.type != "private" or not _is_owner(message.from_user.id):
            bot.reply_to(message, "⛔ فقط مالک اصلی در گفتگوی خصوصی می‌تواند فهرست چت‌ها را ببیند.")
            return
        try:
            bot.send_message(message.chat.id, _owner_chat_summary_text(), parse_mode="HTML", disable_web_page_preview=True)
        except Exception as exc:
            logger.exception("Owner chat list failed")
            bot.reply_to(message, f"❌ فهرست چت‌ها در دسترس نیست: {html.escape(str(exc)[:180])}", parse_mode="HTML")

    @bot.message_handler(commands=["keepchat", "leavechat"])
    def command_owner_chat_action(message):
        if message.chat.type != "private" or not _is_owner(message.from_user.id):
            bot.reply_to(message, "⛔ فقط مالک اصلی در گفتگوی خصوصی می‌تواند این کار را انجام دهد.")
            return
        parts = (message.text or "").split(maxsplit=1)
        if len(parts) != 2:
            bot.reply_to(message, "شناسه عددی یا @username را وارد کن. مثال: /keepchat -1001234567890", parse_mode="HTML")
            return
        try:
            chat_id, chat = _resolve_chat_reference(parts[1])
            chat_type, title = _chat_type_and_title(chat)
            if parts[0].split("@")[0] == "/keepchat":
                if not store.enabled:
                    raise RuntimeError("برای ذخیره فهرست مجاز، Supabase باید تنظیم باشد.")
                store.register_managed_chat(chat_id, title, chat_type, "active")
                store.set_managed_chat_allowed(chat_id, True, title, chat_type)
                bot.reply_to(message, f"✅ این چت در فهرست مجاز ثبت شد و ربات در آن می‌ماند.\n{html.escape(title or 'بدون عنوان')}\n<code>{chat_id}</code>", parse_mode="HTML")
            else:
                if bot is None:
                    raise RuntimeError("ربات راه‌اندازی نشده است.")
                left = bot.leave_chat(chat_id)
                if store.enabled:
                    store.register_managed_chat(chat_id, title, chat_type, "left")
                    store.set_managed_chat_allowed(chat_id, False, title, chat_type)
                    store.set_managed_chat_status(chat_id, "left_by_owner")
                bot.reply_to(message, "✅ ربات از چت خارج شد." if left else "⚠️ تلگرام خروج را تأیید نکرد.")
        except Exception as exc:
            logger.exception("Owner chat action failed")
            bot.reply_to(message, f"❌ عملیات انجام نشد: {html.escape(str(exc)[:220])}", parse_mode="HTML")

    @bot.message_handler(commands=["autoleave"])
    def command_owner_auto_leave(message):
        if message.chat.type != "private" or not _is_owner(message.from_user.id):
            bot.reply_to(message, "⛔ فقط مالک اصلی در گفتگوی خصوصی می‌تواند سیاست خروج خودکار را تغییر دهد.")
            return
        parts = (message.text or "").split(maxsplit=1)
        if len(parts) != 2 or parts[1].strip().lower() not in {"on", "off", "فعال", "خاموش"}:
            bot.reply_to(message, "استفاده: /autoleave on یا /autoleave off")
            return
        enabled = parts[1].strip().lower() in {"on", "فعال"}
        try:
            if not store.enabled:
                raise RuntimeError("برای ذخیره دائمی سیاست، Supabase باید تنظیم باشد.")
            _set_auto_leave_unapproved(enabled)
            left_count = 0
            if enabled:
                for row in store.list_managed_chats(100):
                    if row.get("status") != "active" or bool(row.get("is_allowed")):
                        continue
                    chat_id = int(row.get("chat_id", 0))
                    if not chat_id:
                        continue
                    try:
                        if bot.leave_chat(chat_id):
                            store.set_managed_chat_status(chat_id, "left_auto_unapproved")
                            left_count += 1
                    except Exception as leave_exc:
                        logger.warning("Auto-leave sweep failed for %s: %s", chat_id, leave_exc)
            status_text = "فعال" if enabled else "خاموش"
            extra = f"\n🚪 ربات از {left_count} چت تأییدنشده خارج شد." if enabled else ""
            bot.reply_to(message, f"✅ خروج خودکار {status_text} شد.{extra}\nچت‌هایی که با /keepchat تأیید شده‌اند حفظ می‌شوند.")
        except Exception as exc:
            logger.exception("Auto-leave policy update failed")
            bot.reply_to(message, f"❌ تغییر سیاست انجام نشد: {html.escape(str(exc)[:220])}", parse_mode="HTML")

    @bot.message_handler(commands=["setrequired", "unsetrequired", "setwelcome", "setgoodbye"])
    def command_group_text_settings(message):
        if not _require_admin_message(message):
            return
        parts = (message.text or "").split(maxsplit=1)
        command = parts[0].split("@")[0]
        chat_id = int(message.chat.id)
        if command == "/setrequired":
            if len(parts) < 2 or not parts[1].strip():
                bot.reply_to(message, "مثال: <code>/setrequired @mychannel</code>", parse_mode="HTML")
                return
            channel = parts[1].strip()
            if not (channel.startswith("@") or channel.startswith("https://t.me/") or channel.lstrip("/").replace("_", "").isalnum()):
                bot.reply_to(message, "شناسه کانال باید @username یا لینک t.me باشد.")
                return
            _set_group_setting(chat_id, "required_channel", channel)
            _set_group_setting(chat_id, "required_channel_enabled", True)
            bot.reply_to(message, f"✅ عضویت اجباری برای <code>{html.escape(channel)}</code> فعال شد. ربات باید در کانال ادمین باشد.", parse_mode="HTML")
        elif command == "/unsetrequired":
            _set_group_setting(chat_id, "required_channel_enabled", False)
            _set_group_setting(chat_id, "required_channel", "")
            with _required_member_lock:
                _required_member_cache.clear()
            bot.reply_to(message, "✅ عضویت اجباری غیرفعال شد.")
        elif command in {"/setwelcome", "/setgoodbye"}:
            if len(parts) < 2 or not parts[1].strip():
                bot.reply_to(message, "متن پیام را وارد کن. جای‌نگهدارها: {name}، {id}، {group}")
                return
            key = "welcome_text" if command == "/setwelcome" else "goodbye_text"
            enabled_key = "welcome_enabled" if command == "/setwelcome" else "goodbye_enabled"
            _set_group_setting(chat_id, key, parts[1].strip()[:1000])
            _set_group_setting(chat_id, enabled_key, True)
            bot.reply_to(message, "✅ متن ذخیره شد و قابلیت فعال شد.")

    @bot.message_handler(commands=["warn", "mute", "ban", "unban", "kick"])
    def command_member_actions(message):
        if not _require_admin_message(message):
            return
        command_parts = (message.text or "").split(maxsplit=2)
        command = command_parts[0].split("@")[0]
        replied = getattr(message, "reply_to_message", None)
        target = getattr(getattr(replied, "from_user", None), "id", None)
        extra_parts = command_parts[1:]
        minutes = int(_get_settings(message.chat.id)["mute_minutes"]) if command == "/mute" else 0
        if target is not None:
            if command == "/mute" and extra_parts and extra_parts[0].isdigit():
                minutes = int(extra_parts[0])
        elif extra_parts and extra_parts[0].isdigit():
            target = int(extra_parts[0])
            if command == "/mute" and len(extra_parts) > 1 and extra_parts[1].isdigit():
                minutes = int(extra_parts[1])
        if target is None:
            bot.reply_to(message, "این دستور را با ریپلای روی پیام کاربر یا همراه شناسه عددی بفرست.")
            return
        target = int(target)
        chat_id = int(message.chat.id)
        if target == OWNER_ID or target == int(message.from_user.id):
            bot.reply_to(message, "⛔ این عملیات برای مالک اصلی یا خود مدیر اجرا نمی‌شود.")
            return
        if command == "/warn":
            target_user = getattr(replied, "from_user", None) if replied else None
            if target_user is None:
                bot.reply_to(message, "برای اخطار دستی باید روی پیام کاربر ریپلای کنی.")
                return
            register_violation(
                chat_id=chat_id, user=target_user,
                reason=(" ".join(command_parts[1:]) if len(command_parts) > 1 else "اخطار دستی توسط مدیر"),
                message=replied,
            )
            bot.reply_to(message, "✅ اخطار ثبت شد.")
        elif command == "/mute":
            minutes = max(0, min(525600, int(minutes)))
            ok, detail = _apply_mute(chat_id, target, minutes)
            bot.reply_to(message, "✅ سکوت اعمال شد: " + html.escape(detail) if ok else "❌ سکوت انجام نشد: " + html.escape(detail))
        elif command == "/ban":
            try:
                ok = bot.ban_chat_member(chat_id, target)
                bot.reply_to(message, "✅ کاربر مسدود شد." if ok else "❌ عملیات بن انجام نشد.")
            except Exception as exc:
                bot.reply_to(message, "❌ بن ناموفق بود: " + html.escape(str(exc)[:160]))
        elif command == "/unban":
            try:
                ok = bot.unban_chat_member(chat_id, target, only_if_banned=True)
                bot.reply_to(message, "✅ کاربر از بن خارج شد." if ok else "❌ آنبن انجام نشد.")
            except Exception as exc:
                bot.reply_to(message, "❌ آنبن ناموفق بود: " + html.escape(str(exc)[:160]))
        elif command == "/kick":
            try:
                bot.ban_chat_member(chat_id, target)
                bot.unban_chat_member(chat_id, target, only_if_banned=True)
                bot.reply_to(message, "✅ کاربر از گروه اخراج شد.")
            except Exception as exc:
                bot.reply_to(message, "❌ اخراج انجام نشد: " + html.escape(str(exc)[:160]))

    @bot.callback_query_handler(func=lambda call: bool(call.data and call.data.startswith("gg:")))
    def panel_callback(call):
        if call.message is None:
            bot.answer_callback_query(call.id)
            return
        chat_id = int(call.message.chat.id)
        if not _can_manage(chat_id, int(call.from_user.id)):
            bot.answer_callback_query(call.id, "فقط مالک یا مدیران گروه اجازه تغییر تنظیمات را دارند.", show_alert=True)
            return

        parts = call.data.split(":")
        action = parts[1] if len(parts) > 1 else "refresh"
        key = parts[2] if len(parts) > 2 else ""
        page = "main"

        if action == "page" and key in {"main", "security", "media", "limits", "tools", "stats", "community"}:
            page = key
        elif action == "toggle" and key in _default_group_settings:
            current = _get_settings(chat_id)[key]
            _set_group_setting(chat_id, key, not bool(current))
            if key.startswith("lock_") or key == "media_ocr":
                page = "media"
            elif key in {"welcome_enabled", "goodbye_enabled", "required_channel_enabled"}:
                page = "community"
            else:
                page = "security"
        elif action == "cycle" and key == "warn_limit":
            choices = [3, 5, 7, 10]
            current = _get_settings(chat_id)[key]
            _set_group_setting(chat_id, key, choices[(choices.index(current) + 1) % len(choices)] if current in choices else 5)
            page = "limits"
        elif action == "cycle" and key == "warning_delete_seconds":
            choices = [0, 10, 30, 60]
            current = _get_settings(chat_id)[key]
            _set_group_setting(chat_id, key, choices[(choices.index(current) + 1) % len(choices)] if current in choices else 30)
            page = "limits"
        elif action == "cycle" and key == "mute_minutes":
            choices = [10, 30, 60, 360, 1440, 0]
            current = _get_settings(chat_id)[key]
            _set_group_setting(chat_id, key, choices[(choices.index(current) + 1) % len(choices)] if current in choices else 60)
            page = "limits"
        elif action == "cycle" and key == "flood_limit":
            choices = [4, 6, 8, 10]
            current = _get_settings(chat_id)[key]
            _set_group_setting(chat_id, key, choices[(choices.index(current) + 1) % len(choices)] if current in choices else 6)
            page = "limits"
        elif action == "cycle" and key == "duplicate_limit":
            choices = [2, 3, 4, 5]
            current = _get_settings(chat_id)[key]
            _set_group_setting(chat_id, key, choices[(choices.index(current) + 1) % len(choices)] if current in choices else 3)
            page = "limits"
        elif action == "cycle" and key == "mute_mode":
            choices = ["digi", "local", "both"]
            current = _get_settings(chat_id).get(key, "digi")
            _set_group_setting(chat_id, key, choices[(choices.index(current) + 1) % len(choices)] if current in choices else "digi")
            page = "limits"
        elif action == "terms":
            _send_terms_help(chat_id)
            page = "tools"
        elif action == "allowlist":
            _send_allowlist_help(chat_id)
            page = "tools"
        elif action == "close":
            try:
                bot.delete_message(chat_id, call.message.message_id)
            except Exception:
                pass
            bot.answer_callback_query(call.id, "پنل بسته شد.")
            return

        try:
            bot.edit_message_text(
                _panel_text(chat_id, page), chat_id=chat_id,
                message_id=call.message.message_id, parse_mode="HTML",
                reply_markup=_panel_markup(chat_id, page), disable_web_page_preview=True,
            )
        except Exception as exc:
            logger.debug("Could not refresh panel message: %s", exc)
        bot.answer_callback_query(call.id, "تنظیمات ذخیره شد.")

    @bot.callback_query_handler(func=lambda call: bool(call.data and call.data.startswith("startmenu:")))
    def start_menu_callback(call):
        if call.message is None or getattr(call.message.chat, "type", "") != "private":
            bot.answer_callback_query(call.id, "این منو فقط در گفتگوی خصوصی قابل استفاده است.", show_alert=True)
            return
        action = call.data.split(":", 1)[1]
        if action == "close":
            try:
                bot.delete_message(call.message.chat.id, call.message.message_id)
            except Exception:
                pass
            bot.answer_callback_query(call.id, "منو بسته شد.")
            return
        if action == "home":
            user = call.from_user
            markup = types.InlineKeyboardMarkup(row_width=2)
            markup.add(
                types.InlineKeyboardButton("🛡 امکانات ربات", callback_data="startmenu:features"),
                types.InlineKeyboardButton("📚 راهنما و دستورها", callback_data="startmenu:help"),
            )
            markup.add(
                types.InlineKeyboardButton("🆔 شناسه من", callback_data="startmenu:id"),
                types.InlineKeyboardButton("📊 وضعیت ربات", callback_data="startmenu:status"),
            )
            if _is_owner(user.id):
                markup.add(types.InlineKeyboardButton("👑 کنسول مالک", callback_data="startmenu:owner"))
            markup.add(types.InlineKeyboardButton("✖ بستن منو", callback_data="startmenu:close"))
            text = (
                f"سلام {_get_user_name(user)}! 👋\n\n"
                "به <b>Borhan_SK Group Guard</b> خوش آمدی.\n"
                "از منوی زیر برای مشاهده امکانات، راهنما و وضعیت ربات استفاده کن.\n"
                f"⏳ بسته‌شدن خودکار پس از {START_MENU_TTL_SECONDS // 60 or 1} دقیقه."
            )
        else:
            if action == "owner" and not _is_owner(call.from_user.id):
                bot.answer_callback_query(call.id, "فقط مالک اصلی اجازه دسترسی دارد.", show_alert=True)
                return
            text, markup = _start_menu_page(action, int(call.from_user.id))
        try:
            bot.edit_message_text(
                text, call.message.chat.id, call.message.message_id,
                parse_mode="HTML", reply_markup=markup, disable_web_page_preview=True,
            )
        except Exception as exc:
            logger.debug("Start menu update failed: %s", exc)
        bot.answer_callback_query(call.id)

    @bot.my_chat_member_handler()
    def bot_membership_changed(update):
        _handle_bot_membership_update(update)

    @bot.message_handler(content_types=[
        "text", "animation", "audio", "document", "photo", "sticker", "video",
        "video_note", "voice", "contact", "location", "venue", "poll", "dice",
        "new_chat_members", "left_chat_member"
    ])
    def handle_group_message(message):
        if getattr(message, "new_chat_members", None):
            handle_new_members(message)
        elif getattr(message, "left_chat_member", None):
            handle_left_member(message)
        else:
            moderate_message(message)

    @bot.edited_message_handler(content_types=[
        "text", "animation", "audio", "document", "photo", "sticker", "video",
        "video_note", "voice", "contact", "location", "venue", "poll", "dice"
    ])
    def handle_edited_group_message(message):
        moderate_message(message)

    @bot.chat_join_request_handler()
    def handle_join_request(join_request):
        """Use Telegram's join-request bio field when available."""
        user = join_request.from_user
        chat_id = int(join_request.chat.id)
        settings = _get_settings(chat_id)
        bio = getattr(join_request, "bio", None) or ""
        if settings.get("required_channel_enabled") and settings.get("required_channel"):
            membership = _required_channel_member(chat_id, int(user.id), settings["required_channel"])
            if membership is False:
                try:
                    bot.decline_chat_join_request(chat_id, int(user.id))
                except Exception as exc:
                    logger.warning("Could not decline join request for required channel: %s", exc)
                if join_request.user_chat_id:
                    _send_ephemeral_notice(join_request.user_chat_id, "برای عضویت در گروه ابتدا در کانال الزامی عضو شو.", delete_after=45)
                return
        if settings["bio_link_check"] and contains_link(bio):
            register_violation(
                chat_id=chat_id,
                user=user,
                reason="وجود لینک در بیو",
                private_chat_id=join_request.user_chat_id,
                member_is_present=False,
                reject_join_request=True,
            )
            return
        try:
            bot.approve_chat_join_request(chat_id, int(user.id))
        except Exception as exc:
            logger.warning("Could not approve clean join request for %s: %s", user.id, exc)

# -----------------------------------------------------------------------------
# Inline panel and API endpoints
# -----------------------------------------------------------------------------


@app.get("/")
def home():
    return jsonify({"service": "Telegram Group Guard", "status": "online"})


@app.get("/health")
def health():
    return jsonify({"status": "ok", "bot_configured": bot is not None, "supabase_configured": store.enabled, "supabase_healthy": store.health()})


@app.route("/ping", methods=["GET", "HEAD"])
def keepalive_ping():
    # Use an external monitor (not an internal self-ping) to keep Render Free
    # receiving inbound traffic. This route deliberately avoids Supabase calls.
    return jsonify({"status": "alive", "service": "borhan-sk-group-guard"}), 200


@app.get("/settings")
def settings_info():
    return jsonify({
        "status": "ok",
        "default_warning_limit": DEFAULT_WARN_LIMIT,
        "warning_notice_delete_seconds": WARNING_DELETE_SECONDS_DEFAULT,
        "default_mute_minutes": MUTE_MINUTES_DEFAULT,
        "storage": "supabase" if store.enabled else "memory_fallback",
        "supabase_configured": store.enabled,
        "owner_configured": OWNER_ID > 0,
        "risk_engine": "sliding_window_flood_and_duplicate_detection",
        "ocr_background_workers": OCR_WORKERS,
        "ocr_queue_limit": OCR_QUEUE_LIMIT,
        "ocr_max_frames": OCR_MAX_FRAMES,
        "note": "Use /panel inside a group; /owner in a private chat is owner-only.",
    })


@app.post("/webhook/<path_secret>")
def telegram_webhook(path_secret: str):
    if bot is None:
        return jsonify({"error": "BOT_TOKEN is not configured"}), 503
    if not WEBHOOK_SECRET or not hmac.compare_digest(path_secret, WEBHOOK_SECRET):
        return jsonify({"error": "not found"}), 404
    header_secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not hmac.compare_digest(header_secret, WEBHOOK_SECRET):
        return jsonify({"error": "unauthorized"}), 403
    update_data = request.get_json(silent=True)
    if not isinstance(update_data, dict):
        return jsonify({"error": "invalid update"}), 400
    try:
        update = types.Update.de_json(update_data)
        bot.process_new_updates([update])
    except Exception:
        logger.exception("Could not process Telegram update")
    return jsonify({"ok": True})


def configure_webhook() -> None:
    if bot is None:
        logger.error("BOT_TOKEN is missing. Add BOT_TOKEN to this standalone service environment.")
        return
    if not WEBHOOK_BASE_URL:
        logger.warning("WEBHOOK_URL/RENDER_EXTERNAL_URL is missing; webhook was not configured.")
        return
    if not WEBHOOK_SECRET:
        logger.error("WEBHOOK_SECRET could not be created; webhook was not configured.")
        return

    webhook_url = f"{WEBHOOK_BASE_URL}/webhook/{WEBHOOK_SECRET}"
    try:
        bot.remove_webhook()
        time.sleep(0.5)
        result = bot.set_webhook(
            url=webhook_url,
            secret_token=WEBHOOK_SECRET,
            allowed_updates=["message", "edited_message", "callback_query", "chat_join_request", "my_chat_member"],
            drop_pending_updates=False,
        )
        logger.info("Guard webhook configured: %s", result)
    except Exception as exc:
        logger.exception("Guard webhook setup failed: %s", exc)


configure_webhook()


def keepalive() -> None:
    """Ping the service's lightweight public endpoint every 9 minutes, like NimaBot."""
    while True:
        time.sleep(540)
        try:
            requests.get(f"{WEBHOOK_BASE_URL}/ping", timeout=20)
        except Exception as exc:
            logger.warning("Keep-alive ping failed: %s", exc)


# Render Free services can spin down after 15 minutes without inbound traffic.
# This optional self-ping follows NimaBot's 540-second keep-alive interval.
if WEBHOOK_BASE_URL and os.getenv("KEEPALIVE", "1").strip().lower() not in {"0", "false", "no", "off"}:
    threading.Thread(target=keepalive, name="render-keepalive", daemon=True).start()


if bot is not None:
    try:
        bot.set_my_commands([
            types.BotCommand("start", "شروع و منوی اصلی"),
            types.BotCommand("help", "راهنما و امکانات"),
            types.BotCommand("panel", "پنل مدیریت گروه"),
            types.BotCommand("stats", "آمار گروه"),
            types.BotCommand("warns", "اخطارهای من"),
            types.BotCommand("myid", "شناسه عددی من"),
            types.BotCommand("owner", "کنسول مالک"),
            types.BotCommand("chats", "مدیریت گروه‌ها و کانال‌ها"),
            types.BotCommand("keepchat", "تأیید گروه/کانال (مالک)"),
            types.BotCommand("leavechat", "خروج از گروه/کانال (مالک)"),
            types.BotCommand("autoleave", "سیاست خروج خودکار (مالک)"),
        ])
    except Exception as exc:
        logger.warning("Could not set Telegram command menu: %s", exc)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT)
