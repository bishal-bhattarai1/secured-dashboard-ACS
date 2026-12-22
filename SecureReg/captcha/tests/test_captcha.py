import base64
import json
import re
from datetime import timedelta
from unittest import mock

from django.conf import settings
from django.contrib.sessions.backends.db import SessionStore
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from captcha import generator, service
from captcha.models import CaptchaChallenge

HUMAN = json.dumps({"input": "pointer", "duration": 900, "moves": 24, "y_var": 1.7})
KEYBOARD = json.dumps({"input": "keyboard", "duration": 4000, "moves": 30, "y_var": 0})


def png_ok(data):
    return data.startswith(b"\x89PNG")


class GeneratorTests(TestCase):
    def test_text(self):
        answer, p = generator.generate("text")
        self.assertEqual(len(answer), 5)
        self.assertTrue(set(answer) <= set(generator.ALPHABET))
        self.assertFalse(set(answer) & set("0O1lI"))
        self.assertTrue(png_ok(p["image"]))

    def test_text_hard_is_longer(self):
        answer, _ = generator.generate("text", hard=True)
        self.assertEqual(len(answer), settings.CAPTCHA_HARD_LENGTH)

    def test_math_precedence(self):
        self.assertEqual(generator._evaluate([7, 4, 2], ["+", "x"]), 15)
        self.assertEqual(generator._evaluate([7, 4, 2], ["x", "-"]), 26)
        for _ in range(100):
            question, answer = generator.math_question()
            expr = question.replace(" = ?", "").replace("x", "*")
            self.assertEqual(int(answer), eval(expr))   # noqa: S307 - test only, generated digits/operators
            self.assertTrue(0 <= int(answer) <= 99)
            self.assertRegex(question, r"^\d+ [+\-x] \d+ [+\-x] \d+ = \?$")

    def test_grid(self):
        for _ in range(30):
            target, layout, positions = generator.grid_challenge()
            self.assertEqual(len(layout), 9)
            self.assertTrue(2 <= len(positions) <= 4)
            self.assertEqual([i for i, s in enumerate(layout) if s == target], positions)
        answer, p = generator.generate("grid")
        self.assertRegex(p["prompt"], r"^Select all (CIRCLE|SQUARE|TRIANGLE|STAR)S$")
        self.assertRegex(answer, r"^\d(,\d)+$")
        self.assertTrue(png_ok(p["image"]))

    def test_slider(self):
        answer, p = generator.generate("slider", hard=True)
        x = int(answer)
        self.assertTrue(0 < x <= generator.SLIDER_W - generator.PIECE)
        self.assertTrue(png_ok(p["image"]) and png_ok(p["piece"]))
        self.assertNotIn("x", p)

    def test_text_is_random(self):
        self.assertEqual(len({generator.random_text() for _ in range(50)}), 50)


class ServiceTests(TestCase):
    def setUp(self):
        self.session = SessionStore()

    def make(self, kind="text", answer="ABC23", session=None):
        with mock.patch("captcha.service.generator.generate",
                        return_value=(answer, {"prompt": "", "alt": "", "image": b"x", "piece": None})):
            return service.create_challenge(kind, session=self.session if session is None else session)

    def check(self, key, answer, telemetry=None, session=None):
        return service.validate(self.session if session is None else session, key, answer, telemetry)

    def test_id_is_128_bit_urlsafe(self):
        key = self.make().key
        self.assertEqual(len(key), 22)
        self.assertRegex(key, r"^[A-Za-z0-9_-]+$")

    def test_answer_stored_only_as_hmac(self):
        c = self.make()
        self.assertNotIn("ABC23", c.answer_hash)
        self.assertEqual(len(c.answer_hash), 64)
        self.assertNotIn("ABC23", json.dumps(c.payload))

    def test_expiry_two_minutes(self):
        c = self.make()
        self.assertAlmostEqual((c.expires_at - c.created_at).total_seconds(), 120, delta=2)

    def test_correct_answer_case_insensitive_and_single_use(self):
        c = self.make()
        self.assertEqual(self.check(c.key, " abc23 "), (True, "ok"))
        self.assertEqual(self.check(c.key, "ABC23")[0], False)   # used / no longer in session

    def test_max_three_attempts(self):
        c = self.make()
        self.assertFalse(self.check(c.key, "WRONG")[0])
        self.assertFalse(self.check(c.key, "WRONG")[0])
        self.assertTrue(self.check(c.key, "ABC23")[0])            # 3rd attempt still allowed
        c2 = self.make()
        for _ in range(3):
            self.check(c2.key, "WRONG")
        self.assertEqual(self.check(c2.key, "ABC23"), (False, "used"))

    def test_session_must_match(self):
        c = self.make()
        other = SessionStore()
        self.assertEqual(self.check(c.key, "ABC23", session=other), (False, "session_mismatch"))
        self.assertTrue(self.check(c.key, "ABC23")[0])            # still fine for its own session

    def test_expired_rejected(self):
        c = self.make()
        CaptchaChallenge.objects.filter(pk=c.pk).update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self.check(c.key, "ABC23"), (False, "expired"))

    def test_unknown_key_and_oversized_answer(self):
        self.assertFalse(self.check("nope", "ABC23")[0])
        self.assertFalse(self.check(self.make().key, "A" * 500)[0])

    def test_math_and_grid_normalisation(self):
        self.assertTrue(self.check(self.make("math", "15").key, " 15 ")[0])
        self.assertTrue(self.check(self.make("grid", "1,4,7").key, "7, 1,4")[0])
        self.assertFalse(self.check(self.make("grid", "1,4,7").key, "1,4")[0])

    def test_slider_tolerance_6px(self):
        for offset, ok in ((0, True), (6, True), (-6, True), (7, False), (-9, False)):
            c = self.make("slider", "150")
            self.assertEqual(self.check(c.key, str(150 + offset), HUMAN)[0], ok, offset)

    def test_slider_rejects_bot_like_drags(self):
        bots = [None, "not json",
                json.dumps({"input": "pointer", "duration": 40, "moves": 30, "y_var": 2}),    # too fast
                json.dumps({"input": "pointer", "duration": 900, "moves": 1, "y_var": 2}),    # one jump
                json.dumps({"input": "pointer", "duration": 900, "moves": 30, "y_var": 0})]   # ruler-straight
        for telemetry in bots:
            c = self.make("slider", "150")
            ok, reason = self.check(c.key, "150", telemetry)
            self.assertFalse(ok, telemetry)
            self.assertEqual(self.check(c.key, "150", HUMAN)[0], False)   # burned, no second try

    def test_slider_keyboard_allowed(self):
        c = self.make("slider", "150")
        self.assertTrue(self.check(c.key, "152", KEYBOARD)[0])

    def test_adaptive_difficulty_after_two_failures(self):
        self.assertFalse(self.make().hard)
        self.check(self.make().key, "WRONG")
        self.assertFalse(self.make().hard)
        self.check(self.make().key, "WRONG")
        hard = self.make()
        self.assertTrue(hard.hard and hard.payload["hard"])
        self.check(hard.key, "ABC23")                              # success resets
        self.assertFalse(self.make().hard)


class EndpointTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_all_types_return_base64_json_without_answer(self):
        for kind in ("text", "math", "grid", "slider"):
            resp = self.client.get(reverse("captcha:new") + "?type=" + kind)
            data = resp.json()
            self.assertEqual(data["type"], kind)
            self.assertEqual(resp["Cache-Control"], "no-store")
            self.assertTrue(data["image"].startswith("data:image/png;base64,"))
            self.assertTrue(base64.b64decode(data["image"].split(",", 1)[1]).startswith(b"\x89PNG"))
            self.assertNotIn("answer", data)
            if kind == "slider":
                self.assertTrue(data["piece"].startswith("data:image/png;base64,"))
            self.assertIn(data["key"], self.client.session[service.SESSION_IDS])

    def test_answer_never_in_response(self):
        with mock.patch("captcha.service.generator.generate",
                        return_value=("SECRET", {"prompt": "p", "alt": "a", "image": b"x", "piece": None})):
            resp = self.client.get(reverse("captcha:new") + "?type=math")
        self.assertNotIn(b"SECRET", resp.content)

    def test_unknown_type_falls_back(self):
        self.assertEqual(self.client.get(reverse("captcha:new") + "?type=evil").json()["type"], "text")

    def test_new_challenge_rate_limited(self):
        with mock.patch("captcha.service.generator.generate",
                        return_value=("A", {"prompt": "", "alt": "", "image": b"x", "piece": None})):
            for _ in range(30):
                self.client.get(reverse("captcha:new"))
            self.assertEqual(self.client.get(reverse("captcha:new")).status_code, 429)


class WidgetTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_register_page_accessible_markup(self):
        html = self.client.get(reverse("accounts:register")).content.decode()
        self.assertIn('role="tablist"', html)
        self.assertEqual(html.count('role="tab"'), 4)
        self.assertIn('role="slider"', html)
        self.assertEqual(len(re.findall(r'class="captcha-tile"[^>]*aria-pressed="false"', html)), 9)
        self.assertRegex(html, r'<img id="captcha-image" src="data:image/png;base64,[^"]+" alt="[^"]+"')
        self.assertIn('name="website"', html)
        self.assertIn('name="form_ts"', html)
        self.assertNotIn("<script>", html)

    def test_selected_type_kept(self):
        html = self.client.get(reverse("accounts:register") + "?captcha_type=grid").content.decode()
        self.assertIn('data-type="grid"', html)
        self.assertRegex(html, r"Select all (CIRCLE|SQUARE|TRIANGLE|STAR)S")
