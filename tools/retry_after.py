"""Parse a single Retry-After at receipt, using UTC even for obsolete asctime dates."""
from datetime import timezone
from email.utils import parsedate_to_datetime
import math
import re


# Gateway precautionary ceiling for both HTTP dates and delta-seconds.
MAX_RETRY_AFTER = 31 * 86400


def retry_seconds(value, now):
    if not isinstance(value, str):
        return 0
    value = value.strip()
    if re.fullmatch('[0-9]+', value):
        digits = value.lstrip('0')
        return MAX_RETRY_AFTER if len(digits) > 7 else min(int(digits or '0'), MAX_RETRY_AFTER)
    if not re.fullmatch(r'[A-Za-z]{3,9},? [A-Za-z0-9 :\-]{13,30}', value):
        return 0
    try:
        until = parsedate_to_datetime(value)
        if until.tzinfo is None:
            until = until.replace(tzinfo=timezone.utc)
        return min(MAX_RETRY_AFTER, max(0, math.ceil(until.timestamp() - now)))
    except (ValueError, TypeError, OSError, OverflowError):
        return 0
