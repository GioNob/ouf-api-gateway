"""Parse a single Retry-After at receipt, using UTC even for obsolete asctime dates."""
from datetime import timezone
from email.utils import parsedate_to_datetime
import math
import re


def retry_seconds(value, now):
    if not isinstance(value, str):
        return 0
    value = value.strip()
    if re.fullmatch('[0-9]+', value):
        digits = value.lstrip('0')
        return min(int(digits or '0'), 2**31 - 1) if len(digits) <= 10 else 2**31 - 1
    if not re.fullmatch(r'[A-Za-z]{3,9},? [A-Za-z0-9 :\-]{13,30}', value):
        return 0
    try:
        until = parsedate_to_datetime(value)
        if until.tzinfo is None:
            until = until.replace(tzinfo=timezone.utc)
        return max(0, math.ceil(until.timestamp() - now))
    except (ValueError, TypeError, OSError, OverflowError):
        return 0
