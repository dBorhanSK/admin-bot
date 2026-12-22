# -*- coding: utf-8 -*-
"""Persian-aware moderation focused on بی‌غیرتی/بی‌ناموسی and family abuse.

This is a deterministic rules engine, not an external AI model. It normalizes
Persian spelling, Arabic character variants, ZWNJ, punctuation, spacing and
repeated characters before matching phrases.
"""

from __future__ import annotations

import re
from typing import Iterable, Optional

_ARABIC_TRANSLATION = str.maketrans({
    "ي": "ی", "ى": "ی", "ك": "ک", "ۀ": "ه", "ة": "ه", "ھ": "ه",
    "ؤ": "و", "أ": "ا", "إ": "ا", "ٱ": "ا",
})
_DIACRITICS_RE = re.compile(r"[\u064B-\u065F\u0670\u06D6-\u06ED]")

# This list is intentionally narrow. General insults such as بی‌حیا، بی‌ادب،
# بی‌شرف and بی‌شخصیت are NOT violations under the requested group policy.
_DIRECT_BE_ABUSE = (
    "بیغیرت", "بیغیرتی", "بیغیرتیت", "بیغیرته", "بیغیرتین", "بیغیرتید",
    "بیغیرتا", "بیغیرتتون", "بیناموس", "بیناموسی", "بیناموست",
    "بیناموسه", "بیناموسین", "غیرتنداری", "غیرتندارین",
    "غیرتتنداری", "غیرتتنیست", "غیرتنیست",
    # Common OCR / informal typing substitutions (ق/غ, missing ی, Latin transliteration).
    "بیقیرت", "بیقیرتی", "بیقیرته", "بغیرت", "بغیرتی", "بغیرته",
    "بیغرت", "بیغرتی", "بینامس", "بینامسه",
    "bigheyrat", "bigheirat", "bigeyrat", "binamoos", "binamos", "binamous",
)

_FAMILY_COMPOUND_ABUSE = (
    "مادرجنده", "مادرتجنده", "خواهرجنده", "خواهرتجنده",
    "مادرقحبه", "مادرتقحبه", "خواهرقحبه", "خواهرتقحبه",
    "مادرکونی", "خواهرکونی", "ننهجنده", "ننتجنده",
    "motherfucker", "yourmom", "yoursister",
)

# Family terms are compacted before matching, so forms with spaces/ZWNJ are
# normalized. Broad family words are only actionable when combined with a
# sexual/abusive context; ordinary family conversation remains allowed.
_FAMILY_TARGETS = (
    "مادرت", "مامانت", "ننت", "خواهرت", "آبجیت", "آبجیتو", "مادرتو",
    "خواهرتو", "مامانتو", "ننتو", "مادرته", "خواهرته", "مامانته",
    "مادرش", "مامانش", "خواهرش", "آبجیش", "ننش", "پدرت", "بابات",
    "باباتو", "پدرتو", "باباته", "برادرت", "داداشت", "داداشتو",
    "برادرتو", "همسرت", "زنته", "زنتو", "عمت", "خالهات", "خالهتو",
    "دخترت", "پسرت", "خانوادت", "خانوادهات",
)
_FAMILY_REFERENCES = (
    "مادر", "مامان", "ننه", "خواهر", "آبجی", "پدر", "بابا", "برادر",
    "داداش", "همسر", "زن", "عمه", "خاله", "دختر", "پسر", "خانواده",
)
_DISCUSSION_WORDS = (
    "بیا", "بیای", "بیاین", "راجب", "راجع", "درباره", "درمورد", "صحبت",
    "حرف", "بحث", "گپ", "بگو", "بگیم", "حرفبزن", "صحبتکن", "حرفبزنیم",
    "صحبتبکنیم", "میخوام", "میخوای", "میخای", "میخواید", "میخواد",
    "میخوایم", "پیشنهاد", "قرار", "دوستداری", "دوستدارم", "بپردازیم",
)
_SEXUAL_OR_FAMILY_ABUSE_WORDS = (
    "سکس", "سکسی", "جنسی", "رابطهجنسی", "زناشویی", "همبستر", "همخواب",
    "میخوابم", "خوابیدم", "نزدیکی", "نزدیکیش", "جنده", "فاحشه", "قحبه",
    "کیر", "کص", "کس", "کون", "کونی", "کسکش", "کصکش", "گایید", "گاییدی",
    "گاییدن", "گاییدم", "بگام", "بکنمت", "بکنم", "بکن", "لمس", "دستبزن",
    "fuck", "sex", "rape", "molest",
)
_EXPLICIT_FAMILY_SLURS = (
    "جنده", "فاحشه", "قحبه", "کیر", "کص", "کون", "کونی", "کسکش",
    "کصکش", "گایید", "گاییدی", "گاییدن", "گاییدم", "motherfucker",
)
_FAMILY_RELATION_RE = re.compile(
    r"\b(?:با|به|روی|کنار|نزدیک|واسه|برای)\s+"
    r"(?:مادر|مامان|ننه|خواهر|آبجی|پدر|بابا|برادر|داداش|همسر|زن|عمه|خاله|دختر|پسر)"
)


def normalize_text(value: str) -> tuple[str, str]:
    """Return readable and compact forms, tolerant of common Persian evasion."""
    value = (value or "").translate(_ARABIC_TRANSLATION).lower()
    value = _DIACRITICS_RE.sub("", value).replace("ـ", "")
    # Collapse long character runs: بیییغییررت -> بیغیرت.
    value = re.sub(r"(.)\1{1,}", r"\1", value, flags=re.DOTALL)
    readable = re.sub(r"[^\w]+", " ", value, flags=re.UNICODE)
    readable = re.sub(r"_+", " ", readable)
    readable = re.sub(r"\s+", " ", readable).strip()
    # Compaction also catches punctuation and spaces inserted between letters.
    compact = re.sub(r"[^0-9a-z\u0600-\u06ff]+", "", value, flags=re.UNICODE)
    return readable, compact


def _contains_any(compact: str, terms: Iterable[str]) -> bool:
    return any(term in compact for term in terms)


def detect_prohibited(
    value: str,
    *,
    enable_be_filter: bool = True,
    enable_family_filter: bool = True,
    extra_terms: Iterable[str] = (),
) -> Optional[str]:
    """Return a short violation category, or None when content is allowed.

    A lone «بی» is deliberately NOT flagged: it is a common Persian prefix
    (بی‌دلیل، بی‌نظیر، بی‌تو). Only targeted phrases such as بی‌غیرت and
    بی‌ناموس are treated as violations.
    """
    if not value:
        return None

    readable, compact = normalize_text(value)

    normalized_extra = []
    for term in extra_terms:
        _r, normalized = normalize_text(str(term))
        if len(normalized) >= 3:
            normalized_extra.append(normalized)
    if _contains_any(compact, normalized_extra):
        return "عبارت ممنوعه تعریف‌شده توسط مدیر"

    if enable_be_filter:
        if _contains_any(compact, _DIRECT_BE_ABUSE):
            return "توهین درباره بی‌غیرتی/بی‌ناموسی"

    if enable_family_filter:
        if _contains_any(compact, _FAMILY_COMPOUND_ABUSE):
            return "توهین جنسی درباره خانواده"

        has_family_reference = _contains_any(compact, _FAMILY_REFERENCES)
        if has_family_reference:
            has_family_target = _contains_any(compact, _FAMILY_TARGETS)
            has_relation_to_family = bool(_FAMILY_RELATION_RE.search(readable))
            has_discussion_context = _contains_any(compact, _DISCUSSION_WORDS)
            has_sexual_or_abuse_context = _contains_any(
                compact, _SEXUAL_OR_FAMILY_ABUSE_WORDS
            )
            has_explicit_slur = _contains_any(compact, _EXPLICIT_FAMILY_SLURS)
            # General sexual vocabulary is flagged only when the text directly
            # targets a relative (e.g. «با خواهرت رابطه...»). Explicit slurs
            # directed at a family reference are always flagged.
            if has_explicit_slur or (
                has_sexual_or_abuse_context and (has_family_target or has_relation_to_family)
            ):
                return "محتوای جنسی/توهین‌آمیز درباره خانواده"
            if has_family_target and has_discussion_context:
                return "صحبت نامناسب درباره خانواده"

    return None


_LINK_RE = re.compile(
    r"(?i)(?:https?://|www\.|t\.me/|telegram\.me/|telegram\.dog/|tg://|joinchat/|"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?:\b|/))"
)
_TELEGRAM_USERNAME_RE = re.compile(r"(?<![\w@])@[A-Za-z0-9_]{5,}")


def contains_link(value: str) -> bool:
    """Detect URLs, domains, Telegram invite paths and @usernames."""
    if not value:
        return False
    return bool(_LINK_RE.search(value) or _TELEGRAM_USERNAME_RE.search(value))
