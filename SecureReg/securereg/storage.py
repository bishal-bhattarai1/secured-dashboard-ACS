"""
securereg/storage.py - cache-busting for static files.

{% static "js/strength.js" %} becomes /static/js/strength.js?v=<mtime>, so
when a file changes its URL changes too and browsers fetch the new copy
instead of running a stale cached script against a newer server API.
Works without `collectstatic` (WhiteNoise serves via finders and ignores the
query string).
"""
import os

from django.contrib.staticfiles import finders
from django.contrib.staticfiles.storage import StaticFilesStorage


class VersionedStaticFilesStorage(StaticFilesStorage):
    def url(self, name):
        url = super().url(name)
        path = finders.find(name)
        if path:
            try:
                url += ("&" if "?" in url else "?") + f"v={int(os.stat(path).st_mtime)}"
            except OSError:
                pass
        return url
