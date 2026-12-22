"""
monitoring/logging_utils.py - JSON log formatter for logs/security.log.

SECURITY: structured JSON lines (one event per line) cannot be broken by
newlines in user input, and can be shipped straight into a SIEM (Splunk,
ELK, Sentinel) for alerting and correlation.
"""
import json
import logging
from datetime import datetime, timezone


class JsonFormatter(logging.Formatter):
    def format(self, record):
        entry = {
            "time": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "event", None)
        if isinstance(extra, dict):
            entry.update(extra)
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)
