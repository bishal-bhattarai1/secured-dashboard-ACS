from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from captcha import generator, service
from captcha.models import CaptchaChallenge


class GeneratorTests(TestCase):
    def test_image_is_png(self):
        answer, png = generator.generate("image")
        self.assertEqual(len(answer), 6)
        self.assertTrue(png.startswith(b"\x89PNG"))
        self.assertTrue(set(answer) <= set(generator.ALPHABET))

    def test_math_answer_is_correct(self):
        for _ in range(50):
            question, answer = generator.math_question()
            a, op, b = question.replace(" = ?", "").split()
            expected = {"+": int(a) + int(b), "-": int(a) - int(b), "x": int(a) * int(b)}[op]
            self.assertEqual(int(answer), expected)

    def test_text_is_random(self):
        self.assertEqual(len({generator.random_text() for _ in range(50)}), 50)


class ServiceTests(TestCase):
    def make(self, answer="ABC234"):
        with mock.patch("captcha.service.generator.generate", return_value=(answer, b"png")):
            return service.create_challenge("image")

    def test_answer_not_stored_in_plaintext(self):
        c = self.make()
        self.assertNotIn("ABC234", c.answer_hash)

    def test_correct_answer_case_insensitive(self):
        self.assertTrue(service.validate(self.make().key, " abc234 "))

    def test_single_use(self):
        c = self.make()
        self.assertTrue(service.validate(c.key, "ABC234"))
        self.assertFalse(service.validate(c.key, "ABC234"))

    def test_wrong_guess_burns_challenge(self):
        c = self.make()
        self.assertFalse(service.validate(c.key, "XXXXXX"))
        self.assertFalse(service.validate(c.key, "ABC234"))

    def test_expired_rejected(self):
        c = self.make()
        CaptchaChallenge.objects.filter(pk=c.pk).update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertFalse(service.validate(c.key, "ABC234"))

    def test_unknown_key_and_oversized_answer(self):
        self.assertFalse(service.validate("nope", "ABC234"))
        self.assertFalse(service.validate(self.make().key, "A" * 500))


class EndpointTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_new_challenge_does_not_leak_answer(self):
        with mock.patch("captcha.service.generator.generate", return_value=("SECRET", b"png")):
            resp = self.client.get(reverse("captcha:new") + "?type=math")
        self.assertNotIn(b"SECRET", resp.content)
        self.assertEqual(resp.json()["kind"], "math")
        self.assertEqual(resp["Cache-Control"], "no-store")

    def test_image_served_without_cache(self):
        c = service.create_challenge("image")
        resp = self.client.get(reverse("captcha:image", args=[c.key]))
        self.assertEqual(resp["Content-Type"], "image/png")
        self.assertIn("no-store", resp["Cache-Control"])
        self.assertEqual(self.client.get(reverse("captcha:image", args=["missing"])).status_code, 404)

    def test_new_challenge_rate_limited(self):
        for _ in range(30):
            self.client.get(reverse("captcha:new"))
        self.assertEqual(self.client.get(reverse("captcha:new")).status_code, 429)
