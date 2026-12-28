"""Admission for one container. No background retries or stored request data."""
from contextlib import contextmanager, closing
from email.utils import parsedate_to_datetime
import math
import random
import re
import sqlite3

BACKOFF = (5, 15, 60, 300, 900)


def retry_seconds(value, now):
    if not value:
        return 0
    try:
        if re.fullmatch('[0-9]+', value):
            return min(int(value), 2**31 - 1)
        return max(0, math.ceil(parsedate_to_datetime(value).timestamp() - now))
    except (ValueError, TypeError, OSError, OverflowError):
        return 0


class Gate:
    def __init__(self, path, clock):
        self.path, self.clock = path, clock
        with self.transaction() as db:
            db.execute('CREATE TABLE IF NOT EXISTS calls (id INTEGER PRIMARY KEY AUTOINCREMENT, '
                       'catalog TEXT, started REAL, active_until REAL)')
            db.execute('CREATE TABLE IF NOT EXISTS pause (catalog TEXT PRIMARY KEY, '
                       'level INTEGER, until REAL, status INTEGER)')

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute('BEGIN IMMEDIATE')
            yield db

    def enter(self, catalog):
        try:
            return self._reserve(catalog)
        except sqlite3.OperationalError as error:
            if error.sqlite_errorcode != sqlite3.SQLITE_BUSY:
                raise
            return None, 429, 1

    def _reserve(self, catalog):
        key = catalog.id
        with self.transaction() as db:
            now = self.clock()
            db.execute('DELETE FROM calls WHERE started<=?', (now - 60,))
            pause = db.execute('SELECT until,status FROM pause WHERE catalog=?', (key,)).fetchone()
            if pause and pause[0] > now:
                return None, pause[1], math.ceil(pause[0] - now)
            count, oldest, active, first = db.execute(
                'SELECT count(*), min(started), count(*) FILTER (WHERE active_until>?), '
                'min(active_until) FILTER (WHERE active_until>?) FROM calls WHERE catalog=?',
                (now, now, key)).fetchone()
            if count >= catalog.quota:
                return None, 429, max(1, math.ceil(oldest + 60 - now))
            # Only one request tests recovery after the shared delay.
            if active >= (1 if pause else catalog.concurrency):
                return None, 429, max(1, math.ceil(first - now))
            token = db.execute('INSERT INTO calls(catalog,started,active_until) VALUES(?,?,?)',
                               (key, now, now + catalog.binding.timeout_seconds + 2)).lastrowid
            return token, 0, 0

    def finish(self, catalog, token, status, retry_after=None):
        with self.transaction() as db:
            now = self.clock()
            changed = db.execute('UPDATE calls SET active_until=NULL WHERE id=? AND catalog=? AND active_until>?',
                                 (token, catalog.id, now)).rowcount
            if not changed:
                return None
            if status not in (429, 503):
                # An earlier in-flight success cannot undo a later failure.
                if status == 200:
                    db.execute('DELETE FROM pause WHERE catalog=? AND until<=?', (catalog.id, now))
                return 0
            row = db.execute('SELECT level,until FROM pause WHERE catalog=?', (catalog.id,)).fetchone()
            level, until = row or (0, 0)
            if until <= now:
                delay = BACKOFF[level]
                until = now + delay * random.uniform(1, 1.2)
                level = min(level + 1, len(BACKOFF) - 1)
            until = max(until, now + retry_seconds(retry_after, now))
            db.execute('INSERT OR REPLACE INTO pause VALUES(?,?,?,?)', (catalog.id, level, until, status))
            return math.ceil(until - now)
