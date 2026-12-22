# -*- coding: utf-8 -*-
import unittest

from moderation import contains_link, detect_prohibited, normalize_text


class ModerationTests(unittest.TestCase):
    def test_be_gheyrati_and_namoosi_terms_are_flagged(self):
        phrases = (
            "تو بی غیرتی", "بی‌غیرت", "بیغیرتی", "بی ناموس", "بی‌ناموسی",
            "غیرت نداری", "غیرتت نیست", "بیییغییررت", "بی غیرتا",
            "بی.غیرت", "ب ی غ ی ر ت", "بی‌غیرته",
            "بی قیرت", "بغیرت", "بیغرت", "بینامس", "BIGHEY RAT", "binamoos",
        )
        for phrase in phrases:
            with self.subTest(phrase=phrase):
                self.assertIsNotNone(detect_prohibited(phrase))

    def test_other_generic_insults_are_not_flagged(self):
        for phrase in (
            "بی حیا", "بی ادبی", "بی شخصیت", "بی شرف", "بی وجدان",
            "بی فرهنگ", "بی عرضه", "بی عفت", "بی آبرو", "بی تربیت",
        ):
            with self.subTest(phrase=phrase):
                self.assertIsNone(detect_prohibited(phrase))

    def test_lone_be_prefix_is_not_flagged(self):
        for phrase in ("بی", "بی تو", "بی نظیر", "بی دلیل", "بدون مشکل", "بیرون خانه", "بی‌قیمت"):
            with self.subTest(phrase=phrase):
                self.assertIsNone(detect_prohibited(phrase))

    def test_family_discussion_examples_are_flagged(self):
        phrases = (
            "بیا راجب مادرت یا خواهرت صحبت کنیم",
            "می‌خوام درباره خواهرت حرف بزنم",
            "بیا در مورد مادرت گپ بزنیم",
        )
        for phrase in phrases:
            with self.subTest(phrase=phrase):
                self.assertIsNotNone(detect_prohibited(phrase))

    def test_sexual_content_without_family_is_allowed(self):
        self.assertIsNone(detect_prohibited("این فقط یک گیف سکسی است"))
        self.assertIsNone(detect_prohibited("استیکر محتوای جنسی دارد"))
        self.assertIsNone(detect_prohibited("بحث رابطه جنسی عمومی"))

    def test_family_sexual_or_slur_content_is_flagged(self):
        phrases = (
            "رابطه جنسی با خواهرت", "رابطه جنسی با مادرم",
            "با خواهرش سکس کنم", "با مادرت سکس کنم",
            "مامانت سکسیه", "مادرجنده", "خواهرجنده", "مادر جنده",
        )
        for phrase in phrases:
            with self.subTest(phrase=phrase):
                self.assertIsNotNone(detect_prohibited(phrase))

    def test_ordinary_family_discussion_about_sex_is_not_automatically_flagged(self):
        self.assertIsNone(detect_prohibited("مادرم امروز درباره رابطه جنسی در کلاس تحقیق کرد"))
        self.assertIsNone(detect_prohibited("خواهرم کتاب آموزشی درباره سلامت جنسی خرید"))

    def test_normal_family_references_are_not_flagged(self):
        self.assertIsNone(detect_prohibited("مادرم امروز به مدرسه رفت"))
        self.assertIsNone(detect_prohibited("برای درس درباره خانواده تحقیق دارم"))
        self.assertIsNone(detect_prohibited("خواهرم کتاب خرید"))

    def test_custom_terms(self):
        self.assertIsNotNone(detect_prohibited("این عبارت خاص", extra_terms={"عبارت خاص"}))
        self.assertIsNone(detect_prohibited("این عبارت خاص", extra_terms=set()))

    def test_links(self):
        self.assertTrue(contains_link("لینک من https://example.com"))
        self.assertTrue(contains_link("t.me/mychannel"))
        self.assertTrue(contains_link("پروفایل @my_channel"))
        self.assertTrue(contains_link("my-site.example"))
        self.assertFalse(contains_link("این فقط یک متن معمولی است"))

    def test_normalization(self):
        _readable, compact = normalize_text("بـی‌غیــرت")
        self.assertIn("بیغیرت", compact)


class RiskEngineTests(unittest.TestCase):
    def test_flood_detected_once_per_cooldown(self):
        from risk_engine import RiskEngine
        engine = RiskEngine()
        settings = {
            "anti_flood": True, "flood_limit": 4, "flood_window_seconds": 5,
            "anti_duplicate": False,
        }
        self.assertIsNone(engine.inspect(-100, 10, "a", settings, now=1.0))
        self.assertIsNone(engine.inspect(-100, 10, "b", settings, now=1.5))
        self.assertIsNone(engine.inspect(-100, 10, "c", settings, now=2.0))
        self.assertEqual(engine.inspect(-100, 10, "d", settings, now=2.5)[0], "ارسال بیش از حد پیام (Flood)")
        self.assertIsNone(engine.inspect(-100, 10, "e", settings, now=3.0))

    def test_duplicate_messages_detected(self):
        from risk_engine import RiskEngine
        engine = RiskEngine()
        settings = {
            "anti_flood": False,
            "anti_duplicate": True, "duplicate_limit": 3, "duplicate_window_seconds": 30,
        }
        self.assertIsNone(engine.inspect(-100, 20, "سلام به همه", settings, now=1.0))
        self.assertIsNone(engine.inspect(-100, 20, "سلام به همه", settings, now=2.0))
        result = engine.inspect(-100, 20, "سلام  به همه", settings, now=3.0)
        self.assertIsNotNone(result)
        self.assertEqual(result[0], "ارسال پیام تکراری")

    def test_flood_isolated_per_user_and_group(self):
        from risk_engine import RiskEngine
        engine = RiskEngine()
        settings = {"anti_flood": True, "flood_limit": 3, "flood_window_seconds": 5, "anti_duplicate": False}
        engine.inspect(-100, 1, "a", settings, now=1.0)
        engine.inspect(-100, 1, "b", settings, now=1.1)
        self.assertIsNone(engine.inspect(-100, 2, "c", settings, now=1.2))
        self.assertIsNone(engine.inspect(-200, 1, "d", settings, now=1.3))


if __name__ == "__main__":
    unittest.main(verbosity=2)
