"""Light / dark mode: the button is on every kind of page and the two dark colour lists agree."""
import re

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase
from django.urls import reverse

from .helpers import STRONG_PASSWORD


class ThemeButtonTests(TestCase):
    def test_button_on_every_layout(self):
        cache.clear()
        pages = ["accounts:login", "accounts:register", "accounts:dashboard", "accounts:setup_2fa", "monitoring:dashboard"]
        admin = get_user_model().objects.create_user("boss", "boss@example.com", STRONG_PASSWORD, role="admin")
        for name in pages:
            if name == "accounts:dashboard":
                self.client.force_login(admin, backend="accounts.backends.LockoutModelBackend")
            html = self.client.get(reverse(name)).content.decode()
            self.assertEqual(html.count('class="theme-toggle"'), 1, name)
            self.assertLess(html.index("js/theme.js"), html.index("</head>"), name)   # before the first paint


class DarkColoursTests(SimpleTestCase):
    def test_both_dark_lists_are_the_same(self):
        css = (settings.BASE_DIR / "static" / "css" / "style.css").read_text(encoding="utf-8")
        lists = [re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css).group(1).split()
                 for selector in (':root[data-theme="dark"]', ":root:not([data-theme])")]
        self.assertIn("--page:", lists[0])
        self.assertEqual(*lists)
