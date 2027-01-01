"""Catalog directory and request dispatch. Only configured profiles can send."""
from dataclasses import dataclass
import hashlib
import json
import re
import sqlite3
import time
from urllib.parse import urlsplit

from tools import live_sparql, semantic_provider_relay as relay
from tools.live_cache import Reads
from tools.live_gate import Gate
from tools.semantic_provider_boundary import ProviderRequestDenied
from tools.southbound_security import SouthboundDenied

PROFILES = {'sparql-v1': live_sparql.Profile}
FIELDS = set('id name authority order baseUrl queryPath profile graph namespaces metadataPrefixes '
             'ca credentialFile timeoutSeconds maxRequestBytes maxResponseBytes concurrency quotaPerMinute'.split())
LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
PATH = r'(?:/[A-Za-z0-9_-][A-Za-z0-9_.~-]*)+'


def check(condition):
    if not condition:
        raise ValueError('INVALID_CATALOG')


def number(value, maximum):
    check(type(value) is int and 1 <= value <= maximum)
    return value


def mounted(path, directory):
    check(isinstance(path, str) and re.fullmatch(directory + r'/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,100}', path))
    return path


def endpoint(base, path):
    parsed = urlsplit(base)
    host = parsed.hostname
    check(host and len(host) <= 253 and re.fullmatch(rf'(?:{LABEL}\.)+[a-z]{{2,63}}', host))
    check(base == 'https://' + host + parsed.path and (not parsed.path or re.fullmatch(PATH, parsed.path)))
    check(re.fullmatch(PATH, path) and len(base + path) <= 2048)
    return base + path


class Catalog:
    def __init__(self, entry):
        check(set(entry) == FIELDS and entry['profile'] in PROFILES)
        self.id = entry['id']
        check(re.fullmatch('[a-z][a-z0-9-]{0,31}', self.id))
        check(isinstance(entry['name'], str) and entry['name'].strip() and
              len(entry['name']) <= 100 and entry['name'].isprintable())
        check(entry['authority'] in ('HIGH', 'MEDIUM', 'LOW'))
        number(entry['order'], 65535)
        self.public = {k: entry[k] for k in ('id', 'name', 'authority', 'order', 'profile')}
        self.profile = PROFILES[entry['profile']](entry)
        self.concurrency = number(entry['concurrency'], 16)
        self.quota = number(entry['quotaPerMinute'], 600)
        ca, credential = entry['ca'], entry['credentialFile']
        self.binding = relay.ProviderBinding(
            endpoint(entry['baseUrl'], entry['queryPath']), tuple(entry['namespaces']),
            max_request_bytes=number(entry['maxRequestBytes'], 65536),
            max_response_bytes=number(entry['maxResponseBytes'], 8388608),
            max_intent_chars=48, timeout_seconds=number(entry['timeoutSeconds'], 30),
            ca_file=None if ca == 'system' else mounted(ca, '/ca'),
            credential_file=None if credential is None else mounted(credential, '/run/secrets'))
        self.binding.validate()


@dataclass(frozen=True)
class Reply:
    status: int
    body: bytes
    headers: dict


def reply(status, data, **headers):
    return Reply(status, json.dumps(data).encode(), {'Content-Type': 'application/json', **headers})


def paused(status, seconds):
    return reply(status, {'error': 'RETRY_LATER', 'retryAfterSeconds': seconds,
                          'message': f'Riprova tra {seconds} secondi'}, **{'Retry-After': str(seconds)})


class Service:
    def __init__(self, entries, db, clock=time.time, *, reads=None):
        check(isinstance(entries, list) and 1 <= len(entries) <= 16)
        catalogs = [Catalog(entry) for entry in entries]
        self.catalogs = {c.id: c for c in catalogs}
        check(len(self.catalogs) == len(entries) and sum(c.concurrency for c in catalogs) <= 24)
        self.gate = Gate(db, clock)
        self.reads = reads if reads is not None else Reads()

    def handle(self, method, target, body):
        if method == 'GET' and target == '/catalogs' and not body:
            return reply(200, sorted((c.public for c in self.catalogs.values()),
                                     key=lambda info: (info['order'], info['id'])))
        path, separator, query = target.partition('?')
        match = re.fullmatch(r'/catalogs/([a-z0-9-]+)/(search|fetch)', path)
        if not match or match[1] not in self.catalogs:
            return reply(404, {'error': 'UNKNOWN_ROUTE'})
        catalog, operation = self.catalogs[match[1]], match[2]
        if operation == 'fetch' and method == 'GET' and not body and query and query.isascii():
            body = query.encode('ascii')
        elif operation != 'search' or method != 'POST' or separator:
            return reply(400, {'error': 'INVALID_REQUEST'})
        try:
            send = catalog.profile.prepare(operation, catalog.binding, body)
        except ProviderRequestDenied as exc:
            if operation == 'search' and str(exc) == 'INTENT_INVALID':
                return reply(422, {'error': 'INTENT_INVALID'})
            return reply(403, {'error': 'REQUEST_REJECTED'})
        key = (catalog.id, operation, hashlib.sha256(body).digest())
        owner, shared = self.reads.acquire(key, catalog.binding.timeout_seconds + 4)
        if owner is None:
            return shared or paused(503, 1)
        result = None
        try:
            try:
                result = self._send(catalog, send)
            except sqlite3.OperationalError as exc:
                if getattr(exc, 'sqlite_errorcode', 0) & 255 not in (
                        sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_IOERR):
                    raise
                result = paused(503, 5)
            result = Reply(result.status, result.body, {
                **result.headers, 'X-OUF-Catalog': catalog.id,
                'X-OUF-Authority': catalog.public['authority']})
        finally:
            published = self.reads.finish(key, owner, result)
        return result if published else reply(424, {'error': 'EXPIRED_REQUEST'})

    def _send(self, catalog, send):
        token, status, wait = self.gate.enter(catalog)
        if not token:
            return paused(status, wait)
        status, hint = 424, None
        error = 'PROVIDER_REJECTED'
        try:
            result = send()
            status = 200
        except relay.ProviderHTTPError as exc:
            if exc.status in (408, 425, 429) or 500 <= exc.status < 600:
                status, hint = (429 if exc.status == 429 else 503), exc.retry_after
            elif exc.status in (400, 404, 406, 409, 410, 414, 422, 451):
                status = exc.status
        except relay.ProviderTransient:
            status = 503
        except SouthboundDenied as exc:
            if str(exc) in ('DNS_RESOLUTION_EMPTY', 'DNS_RESOLUTION_FAILED'):
                status = 503
            else:
                error = 'PROVIDER_DESTINATION_REJECTED'
        except relay.RelayDenied as exc:
            if str(exc) in ('PROVIDER_TIMEOUT', 'PROVIDER_RESPONSE_INCOMPLETE'):
                status = 503
            elif str(exc) == 'PROVIDER_TLS_REJECTED':
                error = 'PROVIDER_TLS_REJECTED'
            elif str(exc) == 'PROVIDER_REDIRECT_FORBIDDEN':
                error = 'PROVIDER_DESTINATION_REJECTED'
            elif str(exc) in ('PROVIDER_MEDIA_TYPE_REJECTED', 'PROVIDER_FRAMING_REJECTED',
                              'PROVIDER_ENCODING_REJECTED', 'PROVIDER_RESPONSE_TOO_LARGE',
                              'PROVIDER_SEARCH_RESULT_INVALID'):
                error = 'PROVIDER_CONTENT_REJECTED'
        finally:
            wait = self.gate.finish(catalog, token, status, hint)
        if wait is None:
            return reply(424, {'error': 'EXPIRED_REQUEST'})
        if wait:
            return paused(status, wait)
        if status != 200:
            return reply(status, {'error': error})
        headers = {'Content-Type': result.media_type}
        if result.rdf_scope:
            headers['X-OUF-RDF-Scope'] = result.rdf_scope
        return Reply(200, result.body, headers)
