import base64
import json
import re
import time
from datetime import timedelta
from unittest import mock

from django.conf import settings
from django.contrib.sessions.backends.db import SessionStore
from django.core import signing
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from captcha import generator, service
from captcha.forms import TIMESTAMP_SALT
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
        library = generator.photo_library()
        self.assertGreaterEqual(len(library), 5)
        for subject, photos in library.items():
            self.assertGreaterEqual(len(photos), 5, subject)       # 4 matching tiles + the example, no repeats
        for _ in range(30):
            target, layout, positions = generator.grid_challenge()
            self.assertEqual(len(layout), 9)
            self.assertTrue(3 <= len(positions) <= 4)
            self.assertEqual([i for i, s in enumerate(layout) if s == target], positions)
        answer, p = generator.generate("grid")
        self.assertIn(p["prompt"], library)
        self.assertRegex(answer, r"^\d(,\d)+$")
        self.assertTrue(p["image"].startswith(b"\xff\xd8") and p["example"].startswith(b"\xff\xd8"))   # JPEG
        layout = [p["prompt"]] * 9
        self.assertNotEqual(*(generator.render_grid(p["prompt"], layout)[0] for _ in range(2)))          # never the same pixels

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

    def test_same_challenge_can_be_retried_until_tries_run_out(self):
        c = self.make()
        self.assertTrue(service.can_retry(self.session, c.key))
        self.assertFalse(service.can_retry(SessionStore(), c.key))   # another visitor
        for left in (True, True, False):
            self.check(c.key, "WRONG")
            self.assertEqual(service.can_retry(self.session, c.key), left)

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
            with mock.patch("captcha.service.random_kind", return_value=kind):
                resp = self.client.get(reverse("captcha:new"))
            data = resp.json()
            self.assertEqual(data["type"], kind)
            self.assertEqual(resp["Cache-Control"], "no-store")
            mime, magic = ("jpeg", b"\xff\xd8") if kind == "grid" else ("png", b"\x89PNG")
            self.assertTrue(data["image"].startswith(f"data:image/{mime};base64,"))
            self.assertTrue(base64.b64decode(data["image"].split(",", 1)[1]).startswith(magic))
            self.assertNotIn("answer", data)
            if kind == "slider":
                self.assertTrue(data["piece"].startswith("data:image/png;base64,"))
            self.assertIn(data["key"], self.client.session[service.SESSION_IDS])

    def test_answer_never_in_response(self):
        with mock.patch("captcha.service.generator.generate",
                        return_value=("SECRET", {"prompt": "p", "alt": "a", "image": b"x", "piece": None})):
            resp = self.client.get(reverse("captcha:new"))
        self.assertNotIn(b"SECRET", resp.content)

    def test_type_is_random_and_cannot_be_requested(self):
        kinds = [self.client.get(reverse("captcha:new") + "?type=text").json()["type"] for _ in range(20)]
        self.assertGreater(len(set(kinds)), 1)
        self.assertTrue(all(a != b for a, b in zip(kinds, kinds[1:])))   # always a different type
        with mock.patch("captcha.service.secrets.choice", side_effect=lambda options: options[-1]) as choice:
            self.client.cookies.clear()                               # a new visitor: all four can come first
            self.client.get(reverse("captcha:new"))
        self.assertEqual(choice.call_args_list[0].args[0], list(service.KINDS))

    def test_new_challenge_rate_limited(self):
        with mock.patch("captcha.service.generator.generate",
                        return_value=("A", {"prompt": "", "alt": "", "image": b"x", "piece": None})):
            for _ in range(30):
                self.client.get(reverse("captcha:new"))
            self.assertEqual(self.client.get(reverse("captcha:new")).status_code, 429)


class WidgetTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_hidden_on_first_visit(self):
        html = self.client.get(reverse("accounts:login")).content.decode()
        self.assertRegex(html, r'<dialog class="captcha" id="captcha-box" aria')   # closed: no "open"
        page = re.sub(r"(?s)<dialog.*</dialog>", "", html)
        self.assertNotRegex(page, r"(?i)(security|human) check\b")   # not announced
        self.assertFalse(CaptchaChallenge.objects.exists())        # nothing drawn until it is needed

    def test_shown_in_page_without_javascript_with_accessible_markup(self):
        html = self.client.post(reverse("accounts:login"), {
            "username": "a", "password": "b", "form_ts": signing.dumps(time.time() - 10, salt=TIMESTAMP_SALT)}).content.decode()
        self.assertRegex(html, r'id="captcha-box" open')
        self.assertRegex(html, r'id="login-error" role="alert" hidden')    # the first submit is not an error
        self.assertRegex(html, r'id="captcha-error" role="alert" hidden')
        self.assertRegex(html, r'name="captcha_type" id="captcha-type" value="(text|math)"')   # solvable without scripts
        self.assertIn('id="captcha-refresh" hidden', html)          # captcha.js shows it after wrong answers
        self.assertNotIn('role="tab"', html)                       # no choice of type
        self.assertIn('role="slider"', html)
        self.assertEqual(len(re.findall(r'class="captcha-tile"[^>]*aria-pressed="false"', html)), 9)
        self.assertRegex(html, r'<img id="captcha-image" src="data:image/png;base64,[^"]+" alt="[^"]+"')
        self.assertIn('name="website"', html)
        self.assertIn('name="form_ts"', html)
        self.assertNotIn("<script>", html)
