"""Gateway-owned southbound `fetch` adapter for `ouf.vertical-source.v1` (task-61f-a).

Invoked as `python -B -m tools.source_api_adapter --configuration <file>` behind APISIX,
on the model of the Semantic provider transport (`tools/semantic_provider_adapter.py`).
`OUF_SOURCE_API_CONVERSATION_CONFIGURATION` optionally names a private JSON file
with `mcpWorkload`, `bindingsReceiptKeyFile` and `registrationEndpoints` (binding ref
to HTTPS alias). The shared listener configuration and registry keep their previous format.

Boundaries:
- APISIX performs OIDC admission (issuer, audience, technical scope, SERVICE actor,
  workload client) and mints a short receipt bound to tenant, workload, method, target
  and body hash. This process re-verifies the receipt over the exact received bytes and
  never trusts caller identity headers or bearer tokens.
- The binding registry, the credentials (`secret://<name>`) and the trust anchors
  (`trust://<name>`) are private installation files referenced by name, never by path.
- The call towards the vertical is built only from fixed templates (closed grammar):
  no free path, no caller header, no `/admin`. DNS answers are verified against the
  binding networks, the connection goes to the verified address with SNI and TLS name
  verification, redirects are refused, one attempt only, one deadline for DNS, TLS and
  body. Retry and budget belong to the caller (ouf.source-api.v1 section 2.2).
- Logs carry only code, duration, bytes and the validated correlation identifier.
"""
import argparse
import contextlib
from dataclasses import dataclass, field, replace
from functools import partial
import base64
import errno
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import stat
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote, urlencode

from tools.semantic_provider_admission import AdmissionDenied, no_duplicates, receipt_key, request_hash
from tools.semantic_provider_relay import PinnedHTTPSConnection, RelayDenied, request_deadline
from tools.southbound_security import RegisteredEndpoint, SouthboundDenied, validate_destination
from tools.release_family_source_api import BINDINGS_PATH, CONTROL_PATHS, FETCH_PATH, MAX_REQUEST_BYTES

REGISTRY_SCHEMA = 'ouf.source-api-binding-registry.v1'
CONTRACT = 'ouf.vertical-source.v1'
PURPOSE = 'ouf-source-api-fetch-v1'
HEADER = 'X-OUF-Source-Fetch-Receipt'
RECEIPT_FIELDS = {'purpose', 'installation', 'issuer', 'audience', 'workload', 'tenant',
                  'subject', 'actor', 'scope', 'requestHash', 'iat', 'exp'}
ROLES = ('INGESTION', 'ONBOARDING')
# ouf.source-api.v1 section 2.2: Onboarding reads only COLLECTIONS and SCHEMA; ITEMS is Ingestion only.
RESOURCE_ROLES = {'COLLECTIONS': frozenset(ROLES), 'SCHEMA': frozenset(ROLES), 'ITEMS': frozenset({'INGESTION'})}

NAME = r'[a-z0-9][a-z0-9-]{0,62}'
BINDING_REF = re.compile(r'gateway://sources/' + NAME)
BINDINGS_CAPABILITY = 'ouf.source.api.bindings.read'
OWNER_RECEIPT_HEADER = 'X-OUF-Source-Api-Receipt'
COLLECTION = re.compile(r'[a-z][a-z0-9_-]{0,62}')
LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
ORIGIN = re.compile(r'https://(' + LABEL + r'(?:\.' + LABEL + r')*)(?::([1-9][0-9]{0,4}))?')
TENANT = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}')
# Opaque source tokens are always percent-encoded query values; this alphabet covers
# base64, base64url, hex and UUID tokens and excludes every URL delimiter but '/'.
TOKEN = re.compile(r'[A-Za-z0-9._~+/=-]{1,4096}')
MOCK_POSITION = re.compile(r'([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]{43}')
BEARER = re.compile(r'[A-Za-z0-9._~+/-]{16,4096}=*')
CORRELATION = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}')
OPAQUE = re.compile(r'[A-Za-z0-9._:-]{1,128}')
SOURCE_CODE = re.compile(r'[A-Z][A-Z0-9_]{0,63}')
RFC3339 = re.compile(r'[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                     r'(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])')
TIMEOUT = re.compile(r'PT([1-9]|[1-5][0-9]|60)S')
CONTROL = re.compile('[\u0000-\u001f\u007f-\u009f]')
MAX_REGISTRY_BYTES = 1048576
MAX_CREDENTIAL_BYTES = 8192
MAX_ERROR_BYTES = 65536
MAX_RETRY_AFTER = 86400
PUBLICATIONS_SCHEMA = 'ouf.source-api-active-publications.v1'
MAX_PUBLICATION_LEASE_SECONDS = 30
ITEM_MODES = {
    None: frozenset(),
    'CURSOR': frozenset({'cursor'}),
    'WATERMARK': frozenset({'cursor', 'changedSince', 'afterId'}),
    'SNAPSHOT': frozenset({'page'}),
}
QUERY_ORDER = ('mode', 'limit', 'cursor', 'changedSince', 'afterId', 'page')
ITEM_KEYS = frozenset({'id', 'revision', 'op', 'changedAt', 'properties'})


class ConfigurationDenied(ValueError):
    pass


class SourceFailure(Exception):
    """Typed error returned to the caller (ouf.source-api.v1 section 2.2).

    The body is closed: code, plus reason, schemaVersion, epoch and retryAfter when known.
    `log` is a safe internal cause for the log line; it never reaches the caller.
    """
    STATUS = {
        'SOURCE_CURSOR_EXPIRED': 410,
        'SOURCE_RATE_LIMITED': 429,
        'SOURCE_UNAVAILABLE': 503,
        'SOURCE_CREDENTIAL_REJECTED': 502,
        'SOURCE_RESPONSE_TOO_LARGE': 502,
        'SOURCE_RESPONSE_INVALID': 502,
        'SOURCE_REQUEST_REJECTED': 422,
        'SOURCE_BINDING_NOT_ALLOWED': 403,
        'SOURCE_ADMISSION_DENIED': 403,
        'SOURCE_REQUEST_INVALID': 400,
        'ONB_API_PLAINTEXT_FORBIDDEN': 422,
    }

    def __init__(self, code, *, reason=None, schema_version=None, epoch=None, retry_after=None, log=None):
        if code not in self.STATUS:
            raise ValueError('SOURCE_CODE_UNKNOWN')
        super().__init__(code)
        self.code, self.reason, self.schema_version, self.epoch = code, reason, schema_version, epoch
        self.retry_after, self.log = retry_after, log or code

    @property
    def status(self):
        return self.STATUS[self.code]

    def body(self):
        value = {'code': self.code}
        for key, item in (('reason', self.reason), ('schemaVersion', self.schema_version),
                          ('epoch', self.epoch), ('retryAfter', self.retry_after)):
            if item is not None:
                value[key] = item
        return json.dumps(value, separators=(',', ':'), sort_keys=True).encode('ascii')

    def headers(self):
        return {'Retry-After': str(self.retry_after)} if self.retry_after is not None else {}


def not_allowed(cause):
    # Identical answer for unknown, inactive, foreign-tenant, out-of-scope binding or resource.
    return SourceFailure('SOURCE_BINDING_NOT_ALLOWED', log='SOURCE_BINDING_NOT_ALLOWED_' + cause)


def invalid(cause):
    return SourceFailure('SOURCE_REQUEST_INVALID', log='REQUEST_' + cause)


def _reject_constant(value):
    raise ValueError('JSON_CONSTANT_FORBIDDEN')


def _strict_pairs(pairs):
    try:
        return no_duplicates(pairs)
    except AdmissionDenied:
        raise ValueError('JSON_DUPLICATE_KEY') from None


def strict_json(raw, *, floats=True):
    kwargs = {'object_pairs_hook': _strict_pairs, 'parse_constant': _reject_constant}
    if not floats:
        kwargs['parse_float'] = _reject_constant
    try:
        return json.loads(raw.decode('utf-8'), **kwargs)
    except RecursionError:
        # A deeply nested document is malformed input, never an adapter failure (review 61f-a).
        raise ValueError('JSON_TOO_DEEP') from None


def _text(value, limit):
    return isinstance(value, str) and 0 < len(value) <= limit and not CONTROL.search(value)


def _utf8_length(value):
    # JSON admits lone surrogates; they cannot be percent-encoded, so they are a grammar error.
    try:
        return len(value.encode('utf-8'))
    except UnicodeEncodeError:
        return None


@contextlib.contextmanager
def open_private_file(path, max_bytes):
    """Open a custodian-mapped file and verify its metadata on the open descriptor."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() \
                or stat.S_IMODE(info.st_mode) & 0o077 or info.st_size > max_bytes:
            raise ConfigurationDenied('PRIVATE_FILE_REQUIRED')
        yield fd, info
    finally:
        os.close(fd)


def private_file(path, max_bytes):
    with open_private_file(path, max_bytes) as (fd, _):
        raw = os.read(fd, max_bytes + 1)
        if len(raw) > max_bytes:
            raise ConfigurationDenied('PRIVATE_FILE_REQUIRED')
        return raw


# --- binding registry -------------------------------------------------------------------

@dataclass(frozen=True)
class Limits:
    max_page_bytes: int
    timeout_seconds: int
    max_requests_per_minute: int
    max_concurrency: int


@dataclass(frozen=True)
class Binding:
    ref: str
    title: str
    host: str
    port: int
    allowed_networks: tuple
    credential_name: str
    trust_name: str | None
    tenants: frozenset
    collections: frozenset | None  # None means every collection of the source ("*")
    limits: Limits
    active: bool
    registration_endpoint: str | None = None

    def allows(self, collection):
        return self.collections is None or collection in self.collections


BINDING_REQUIRED = {'bindingRef', 'title', 'contract', 'origin', 'allowedNetworks', 'credentialRef',
                    'tenants', 'collections', 'limits', 'status'}
BINDING_OPTIONAL = {'trustRef'}
LIMIT_KEYS = {'maxPageBytes', 'timeout', 'maxRequestsPerMinute', 'maxConcurrency'}


def _int(value, low, high):
    return type(value) is int and low <= value <= high


def _unique_list(value, low, high):
    return isinstance(value, list) and low <= len(value) <= high and len(set(map(json.dumps, value))) == len(value)


def public_endpoint(value):
    """Canonical HTTPS root used only as a lookup key for a provisioned origin."""
    if not isinstance(value, str) or not value.isascii() or len(value) > 271:
        return None
    match = ORIGIN.fullmatch(value.removesuffix('/').lower())
    if not match:
        return None
    host, port = match.groups()
    if '.' not in host or len(host) > 253 or host.rsplit('.', 1)[-1].isdigit() or (port and int(port) > 65535):
        return None
    return 'https://' + host + (':' + port if port and port != '443' else '')


def parse_binding(entry):
    if not isinstance(entry, dict) or not BINDING_REQUIRED <= set(entry) \
            or set(entry) - BINDING_REQUIRED - BINDING_OPTIONAL:
        raise ConfigurationDenied('BINDING_INVALID')
    ref = entry['bindingRef']
    if not isinstance(ref, str) or not BINDING_REF.fullmatch(ref) or not _text(entry['title'], 200) \
            or entry['contract'] != CONTRACT or entry['status'] not in ('ACTIVE', 'INACTIVE'):
        raise ConfigurationDenied('BINDING_INVALID')
    origin = entry['origin']
    match = ORIGIN.fullmatch(origin) if isinstance(origin, str) and len(origin) <= 270 else None
    port = int(match.group(2)) if match and match.group(2) else 443
    if not match or len(match.group(1)) > 253 or not 1 <= port <= 65535:
        raise ConfigurationDenied('BINDING_ORIGIN_INVALID')
    if match.group(1).rsplit('.', 1)[-1].isdigit():
        raise ConfigurationDenied('BINDING_ORIGIN_INVALID')
    networks = entry['allowedNetworks']
    if not _unique_list(networks, 1, 16) or any(not isinstance(n, str) or len(n) > 49 for n in networks):
        raise ConfigurationDenied('BINDING_NETWORKS_INVALID')
    try:
        parsed_networks = tuple(ipaddress.ip_network(n, strict=True) for n in networks)
    except ValueError:
        raise ConfigurationDenied('BINDING_NETWORKS_INVALID') from None
    if any(network.version != 4 or network.prefixlen < 24 for network in parsed_networks):
        raise ConfigurationDenied('BINDING_NETWORKS_INVALID')
    credential = entry['credentialRef']
    if isinstance(credential, str) and re.fullmatch('workload://' + NAME, credential):
        # ouf.source-api.v1 section 2.1: refused until a workload identity provider is configured.
        raise ConfigurationDenied('CREDENTIAL_PROVIDER_UNAVAILABLE')
    if not isinstance(credential, str) or not re.fullmatch('secret://' + NAME, credential):
        raise ConfigurationDenied('BINDING_CREDENTIAL_INVALID')
    trust = entry.get('trustRef')
    if trust is not None and (not isinstance(trust, str) or not re.fullmatch('trust://' + NAME, trust)):
        raise ConfigurationDenied('BINDING_TRUST_INVALID')
    tenants = entry['tenants']
    if not _unique_list(tenants, 1, 64) or any(not isinstance(t, str) or not TENANT.fullmatch(t) for t in tenants):
        raise ConfigurationDenied('BINDING_TENANTS_INVALID')
    collections = entry['collections']
    if collections == ['*']:
        allowed = None
    elif _unique_list(collections, 1, 256) and all(isinstance(c, str) and COLLECTION.fullmatch(c) for c in collections):
        allowed = frozenset(collections)
    else:
        raise ConfigurationDenied('BINDING_COLLECTIONS_INVALID')
    limits = entry['limits']
    if not isinstance(limits, dict) or set(limits) != LIMIT_KEYS \
            or not _int(limits['maxPageBytes'], 1024, 50000000) \
            or not isinstance(limits['timeout'], str) or not TIMEOUT.fullmatch(limits['timeout']) \
            or not _int(limits['maxRequestsPerMinute'], 1, 6000) or not _int(limits['maxConcurrency'], 1, 16):
        raise ConfigurationDenied('BINDING_LIMITS_INVALID')
    return Binding(ref, entry['title'], match.group(1), port, tuple(map(str, parsed_networks)), credential[len('secret://'):],
                   trust[len('trust://'):] if trust else None, frozenset(tenants), allowed,
                   Limits(limits['maxPageBytes'], int(TIMEOUT.fullmatch(limits['timeout']).group(1)),
                          limits['maxRequestsPerMinute'], limits['maxConcurrency']),
                   entry['status'] == 'ACTIVE')


def load_registry(raw, registration_endpoints=None):
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_REGISTRY_BYTES:
        raise ConfigurationDenied('REGISTRY_TOO_LARGE')
    try:
        document = strict_json(bytes(raw))
    except (ValueError, UnicodeError):
        raise ConfigurationDenied('REGISTRY_INVALID') from None
    if not isinstance(document, dict) or set(document) != {'schema', 'revision', 'bindings'} \
            or document['schema'] != REGISTRY_SCHEMA or not _int(document['revision'], 1, 2 ** 63 - 1) \
            or not isinstance(document['bindings'], list) or len(document['bindings']) > 256:
        raise ConfigurationDenied('REGISTRY_INVALID')
    bindings = {}
    registration_endpoints = registration_endpoints or {}
    for entry in document['bindings']:
        binding = parse_binding(entry)
        if binding.ref in registration_endpoints:
            endpoint = public_endpoint(registration_endpoints[binding.ref])
            if endpoint is None or len(binding.tenants) != 1:
                raise ConfigurationDenied('REGISTRATION_ENDPOINT_INVALID')
            binding = replace(binding, registration_endpoint=endpoint)
        if binding.ref in bindings:
            raise ConfigurationDenied('REGISTRY_DUPLICATE_BINDING')
        bindings[binding.ref] = binding
    registrations = set()
    for binding in bindings.values():
        if binding.registration_endpoint is None:
            continue
        slot = (next(iter(binding.tenants)), binding.registration_endpoint)
        if slot in registrations or any(other is not binding and other.credential_name == binding.credential_name
                                         for other in bindings.values()):
            raise ConfigurationDenied('REGISTRATION_SLOT_AMBIGUOUS')
        registrations.add(slot)
    return document['revision'], bindings


@dataclass(frozen=True)
class ActivePublication:
    source_id: str
    publication_id: str
    fields: tuple[str, ...]
    status: tuple[str, ...]


def _selection(row, name):
    if name not in row:
        return ()
    values = row[name]
    if not isinstance(values, list) or not values or any(
        not isinstance(value, str) or not value or ',' in value or CONTROL.search(value)
        or any(char.isspace() for char in value) or _utf8_length(value) is None
        for value in values
    ):
        raise ConfigurationDenied('PUBLICATIONS_INVALID')
    return tuple(sorted(set(values)))


def active_publication(raw, installation, revision, request, tenant, now):
    """Read the short-lived publication and extraction selection from the private owner mount."""
    document = strict_json(raw, floats=False)
    if not isinstance(document, dict) or set(document) != {
        'schema', 'installation', 'registryRevision', 'issuedAt', 'expiresAt', 'publications'
    } or document['schema'] != PUBLICATIONS_SCHEMA or document['installation'] != installation \
            or not _int(document['registryRevision'], 1, 2 ** 63 - 1) or document['registryRevision'] != revision:
        raise ConfigurationDenied('PUBLICATIONS_INVALID')
    issued, expires, rows = document['issuedAt'], document['expiresAt'], document['publications']
    if type(issued) is not int or type(expires) is not int or not issued <= now < expires \
            or not 0 < expires - issued <= MAX_PUBLICATION_LEASE_SECONDS:
        raise ConfigurationDenied('PUBLICATIONS_EXPIRED')
    if not isinstance(rows, list) or len(rows) > 4096:
        raise ConfigurationDenied('PUBLICATIONS_INVALID')
    publications = {}
    required = {'tenant', 'bindingRef', 'collection', 'sourceId', 'publicationId'}
    allowed = required | {'fields', 'status'}
    for row in rows:
        if not isinstance(row, dict) or not required <= row.keys() <= allowed \
                or not all(isinstance(row[key], str) and pattern.fullmatch(row[key]) for key, pattern in (
                    ('tenant', TENANT), ('bindingRef', BINDING_REF), ('collection', COLLECTION),
                    ('sourceId', OPAQUE), ('publicationId', OPAQUE))):
            raise ConfigurationDenied('PUBLICATIONS_INVALID')
        key = row['tenant'], row['bindingRef'], row['collection']
        if key in publications:
            raise ConfigurationDenied('PUBLICATIONS_AMBIGUOUS')
        publications[key] = row
    row = publications.get((tenant, request.binding_ref, request.collection))
    if row is None:
        return None
    return ActivePublication(row['sourceId'], row['publicationId'], _selection(row, 'fields'), _selection(row, 'status'))


# --- admission receipt ------------------------------------------------------------------

@dataclass(frozen=True)
class Admission:
    installation: str
    issuer: str
    audience: str
    scope: str
    workloads: dict = field(hash=False)  # role -> workload client identifier, from the installation projection

    def validate(self):
        values = [self.installation, self.issuer, self.audience, self.scope]
        if not isinstance(self.workloads, dict) or set(self.workloads) != set(ROLES):
            raise AdmissionDenied('ADMISSION_BINDING_INVALID')
        values += list(self.workloads.values())
        if any(not isinstance(v, str) or not v or len(v) > 512 or not v.isascii()
               or re.search(r'[\x00-\x20\x7f]', v) for v in values):
            raise AdmissionDenied('ADMISSION_BINDING_INVALID')
        if not self.issuer.startswith('https://') or len(set(self.workloads.values())) != len(ROLES):
            raise AdmissionDenied('ADMISSION_BINDING_INVALID')

    def role(self, workload):
        return next((role for role, client in self.workloads.items() if client == workload), None)


def sign_receipt(key, claims):
    """Reference signer, used by tests and by the APISIX parity gate of 61f-b."""
    encoded = base64.urlsafe_b64encode(json.dumps(claims, separators=(',', ':'), sort_keys=True).encode()).decode().rstrip('=')
    return encoded + '.' + hmac.new(receipt_key(key), (PURPOSE + '.' + encoded).encode('ascii'), hashlib.sha256).hexdigest()


def verify_receipt(admission, key, receipt, method, target, body, *, now=None):
    admission.validate()
    key_bytes = receipt_key(key)
    if not isinstance(receipt, str) or len(receipt) > 4096:
        raise AdmissionDenied('RECEIPT_INVALID')
    match = re.fullmatch(r'([A-Za-z0-9_-]+)\.([0-9a-f]{64})', receipt)
    if not match:
        raise AdmissionDenied('RECEIPT_INVALID')
    encoded, signature = match.groups()
    expected = hmac.new(key_bytes, (PURPOSE + '.' + encoded).encode('ascii'), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise AdmissionDenied('RECEIPT_INVALID')
    try:
        raw = base64.b64decode(encoded + '=' * (-len(encoded) % 4), altchars=b'-_', validate=True)
        if base64.urlsafe_b64encode(raw).decode().rstrip('=') != encoded:
            raise ValueError()
        claims = json.loads(raw, object_pairs_hook=no_duplicates)
    except (ValueError, UnicodeError):
        raise AdmissionDenied('RECEIPT_INVALID') from None
    if not isinstance(claims, dict) or set(claims) != RECEIPT_FIELDS:
        raise AdmissionDenied('RECEIPT_INVALID')
    required = {'purpose': PURPOSE, 'installation': admission.installation, 'issuer': admission.issuer,
                'audience': admission.audience, 'actor': 'SERVICE', 'scope': admission.scope,
                'requestHash': request_hash(method, target, body)}
    if any(claims[k] != value for k, value in required.items()):
        raise AdmissionDenied('RECEIPT_CONTEXT_REJECTED')
    role = admission.role(claims['workload']) if isinstance(claims['workload'], str) else None
    if role is None or not isinstance(claims['tenant'], str) or not TENANT.fullmatch(claims['tenant']) \
            or not isinstance(claims['subject'], str) or not claims['subject'] or len(claims['subject']) > 512 \
            or re.search(r'[\x00-\x20\x7f]', claims['subject']):
        raise AdmissionDenied('RECEIPT_CONTEXT_REJECTED')
    instant = time.time() if now is None else now
    if type(claims['iat']) is not int or type(claims['exp']) is not int \
            or not claims['iat'] <= instant < claims['exp'] or not 0 < claims['exp'] - claims['iat'] <= 30:
        raise AdmissionDenied('RECEIPT_EXPIRED')
    # READ-only transport: a receipt can be replayed until its short expiry, like the provider receipts.
    return claims['tenant'], role


def verify_bindings_receipt(config, receipt, body, now):
    if config.bindings_receipt_key is None or not isinstance(receipt, str) or len(receipt) > 16384:
        raise AdmissionDenied('RECEIPT_INVALID')
    match = re.fullmatch(r'([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})', receipt)
    if not match:
        raise AdmissionDenied('RECEIPT_INVALID')
    encoded, signature = match.groups()
    mac = hmac.new(receipt_key(config.bindings_receipt_key),
                   ('ouf-source-api-bindings-v1.' + encoded).encode('ascii'), hashlib.sha256).digest()
    if not hmac.compare_digest(base64.urlsafe_b64encode(mac).decode('ascii').rstrip('='), signature):
        raise AdmissionDenied('RECEIPT_INVALID')
    try:
        claims = strict_json(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
    except (ValueError, UnicodeError):
        raise AdmissionDenied('RECEIPT_INVALID') from None
    required = {'v': 1, 'purpose': 'source-api-bindings', 'method': 'POST', 'path': BINDINGS_PATH,
                'bodyHash': hashlib.sha256(body).hexdigest(), 'capability': BINDINGS_CAPABILITY,
                'issuer': config.admission.issuer, 'audience': config.admission.audience,
                'workload': config.mcp_workload, 'actor': 'HUMAN', 'installation': config.admission.installation}
    if not isinstance(claims, dict) or any(claims.get(k) != value for k, value in required.items()):
        raise AdmissionDenied('RECEIPT_CONTEXT_REJECTED')
    tenant, scope = claims.get('tenant'), claims.get('scope')
    if not isinstance(tenant, str) or not TENANT.fullmatch(tenant) or not isinstance(scope, str) \
            or not _text(claims.get('subject'), 4096) or not _text(claims.get('acr'), 4096) \
            or BINDINGS_CAPABILITY not in scope.split():
        raise AdmissionDenied('RECEIPT_CONTEXT_REJECTED')
    issued, expires = claims.get('iat'), claims.get('exp')
    if type(issued) is not int or type(expires) is not int or not issued <= now < expires or expires - issued > 30:
        raise AdmissionDenied('RECEIPT_EXPIRED')
    return tenant


# --- request grammar --------------------------------------------------------------------

@dataclass(frozen=True)
class FetchRequest:
    binding_ref: str
    resource: str
    collection: str | None
    path: str
    query: tuple
    correlation: str


def _timestamp(value):
    return isinstance(value, str) and len(value) <= 40 and RFC3339.fullmatch(value) is not None


def parse_request(body):
    """Closed grammar of ouf.source-api.v1 section 2.2; the vertical path comes only from fixed templates."""
    if len(body) > MAX_REQUEST_BYTES:
        raise invalid('TOO_LARGE')
    try:
        document = strict_json(body, floats=False)
    except (ValueError, UnicodeError):
        raise invalid('JSON') from None
    if not isinstance(document, dict) or set(document) != {'bindingRef', 'parameters', 'correlationId'}:
        raise invalid('SHAPE')
    ref, parameters, correlation = document['bindingRef'], document['parameters'], document['correlationId']
    if not isinstance(ref, str) or not BINDING_REF.fullmatch(ref):
        raise invalid('BINDING_REF')
    if not isinstance(correlation, str) or not CORRELATION.fullmatch(correlation):
        raise invalid('CORRELATION')
    if not isinstance(parameters, dict) or not isinstance(parameters.get('resource'), str) \
            or parameters['resource'] not in RESOURCE_ROLES:
        raise invalid('RESOURCE')
    resource = parameters['resource']
    if resource == 'COLLECTIONS':
        if set(parameters) != {'resource'}:
            raise invalid('PARAMETERS')
        return FetchRequest(ref, resource, None, '/collections', (), correlation)
    collection = parameters.get('collection')
    if not isinstance(collection, str) or not COLLECTION.fullmatch(collection):
        raise invalid('COLLECTION')
    if resource == 'SCHEMA':
        if set(parameters) != {'resource', 'collection'}:
            raise invalid('PARAMETERS')
        return FetchRequest(ref, resource, collection, '/collections/' + collection + '/schema', (), correlation)
    mode = parameters.get('mode')
    if 'mode' in parameters and mode not in ('CURSOR', 'WATERMARK', 'SNAPSHOT'):
        raise invalid('MODE')
    allowed = {'resource', 'collection', 'limit'} | ({'mode'} if 'mode' in parameters else set()) | ITEM_MODES[mode]
    if set(parameters) - allowed:
        raise invalid('PARAMETERS')
    if 'limit' in parameters and not _int(parameters['limit'], 1, 1000):
        raise invalid('LIMIT')
    for name in ('cursor', 'page'):
        if name in parameters and (not isinstance(parameters[name], str) or not TOKEN.fullmatch(parameters[name])):
            raise invalid('TOKEN')
    if mode == 'WATERMARK':
        # First page: changedSince (+ afterId); continuation: cursor only.
        if ('cursor' in parameters) == ('changedSince' in parameters):
            raise invalid('POSITION')
        if 'changedSince' in parameters and not _timestamp(parameters['changedSince']):
            raise invalid('CHANGED_SINCE')
        if 'afterId' in parameters and ('changedSince' not in parameters
                                        or not _text(parameters['afterId'], 256)
                                        or not 0 < (_utf8_length(parameters['afterId']) or 0) <= 1024):
            raise invalid('AFTER_ID')
    query = tuple((name, str(parameters[name])) for name in QUERY_ORDER if name in parameters)
    return FetchRequest(ref, resource, collection, '/collections/' + collection + '/items', query, correlation)


def _position_selection_removed(request, publication):
    if publication.fields and publication.status:
        return False
    query = dict(request.query)
    position = query.get('cursor') or query.get('page')
    match = MOCK_POSITION.fullmatch(position) if position else None
    if match is None:
        return False
    # The mock has no explicit empty selection. Its position payload can only veto an
    # omission. The source still owns signature verification and acceptance of all tokens.
    payload = match[1]
    try:
        claims = strict_json(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)), floats=False)
    except ValueError:
        return False
    if not isinstance(claims, dict) or not {'Epoch', 'Low', 'High', 'FirstUnread'} <= claims.keys() \
            or claims.get('Collection') != request.collection or claims.get('Mode') != query['mode']:
        return False
    return (not publication.status and isinstance(claims.get('Status'), str) and bool(claims['Status'])) or (
        not publication.fields and isinstance(claims.get('Fields'), list) and bool(claims['Fields']))


def target_of(request, publication=None):
    query = request.query
    if publication is not None:
        if _position_selection_removed(request, publication):
            raise SourceFailure('SOURCE_REQUEST_REJECTED', reason='INVALID_POSITION', log='POSITION_SELECTION_REMOVED')
        # Repeat the approved sets even on continuations, where omission would inherit the token's sets.
        query += tuple((name, ','.join(values))
                       for name, values in (('fields', publication.fields), ('status', publication.status)) if values)
    if not query:
        return request.path
    # Every value is percent-encoded with no safe character: a token can never alter path or host.
    return request.path + '?' + urlencode(query, quote_via=quote, safe='')


# --- limits -----------------------------------------------------------------------------

class PostgresBindingRates:
    """Charge the shared sliding window before a worker can contact the source."""

    def __init__(self, installation, connect):
        self.installation, self.connect = installation, connect

    def charge(self, binding):
        from psycopg import Error, OperationalError

        key = quota_key(self.installation, binding)
        try:
            with self.connect(autocommit=True, connect_timeout=2, target_session_attrs='primary',
                              options='-c statement_timeout=1500 -c lock_timeout=1000 -c synchronous_commit=on') as conn:
                result = conn.execute('select ouf_source_api.charge(%s, %s)',
                                      (key, binding.limits.max_requests_per_minute)).fetchone()
        except OperationalError as error:
            diagnostic = error.diag
            sqlstate = error.sqlstate or diagnostic.sqlstate
            # auth_failed is the PostgreSQL routine reported in the ErrorResponse's R field.
            if sqlstate in ('28000', '28P01') or (sqlstate is None and diagnostic.source_function == 'auth_failed'):
                raise ConfigurationDenied('BINDING_RATE_STORE_CONFIGURATION_INVALID') from None
            # A lost reply may have charged the request. Never replay it or contact the source.
            raise SourceFailure('SOURCE_UNAVAILABLE', log='BINDING_RATE_STORE_UNAVAILABLE') from None
        except Error:
            raise ConfigurationDenied('BINDING_RATE_STORE_CONFIGURATION_INVALID') from None
        if result is None or not _int(result[0], 0, 60):
            raise ConfigurationDenied('BINDING_RATE_STORE_RESULT_INVALID')
        retry_after, = result
        if retry_after:
            raise SourceFailure('SOURCE_RATE_LIMITED', retry_after=retry_after, log='BINDING_RATE_LIMIT')


def quota_key(installation, binding):
    return hashlib.sha256(f'{installation}\n{binding.ref}'.encode('utf-8')).hexdigest()


class BindingLimiter:
    """Local concurrency slots coupled to a shared rate authority.

    Locks are released by the kernel when a worker exits, so a crash never leaks a slot.
    """

    def __init__(self, directory, charge):
        self.directory, self.charge = directory, charge

    def _open(self, name):
        return os.open(os.path.join(self.directory, name),
                       os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0), 0o600)

    @contextlib.contextmanager
    def admit(self, binding):
        import fcntl
        key = hashlib.sha256(binding.ref.encode('ascii')).hexdigest()[:32]
        slot = None
        for index in range(binding.limits.max_concurrency):
            fd = self._open(key + '.slot' + str(index))
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                slot = fd
                break
            except BlockingIOError:
                os.close(fd)
        if slot is None:
            raise SourceFailure('SOURCE_UNAVAILABLE', retry_after=1, log='BINDING_CONCURRENCY_LIMIT')
        try:
            self.charge(binding)
            yield
        finally:
            os.close(slot)


# --- transport and interpretation -------------------------------------------------------

@dataclass(frozen=True)
class Upstream:
    status: int
    headers: dict
    body: bytes


@dataclass(frozen=True)
class Result:
    status: int
    body: bytes
    headers: dict


def exchange(binding, target, token, *, trust_file, resolver, connection_factory):
    """One GET towards the verified address of the registered origin, inside one deadline."""
    registered = RegisteredEndpoint('https', binding.host, binding.port, binding.allowed_networks)
    origin = 'https://' + binding.host + ('' if binding.port == 443 else ':' + str(binding.port))
    limit_ok = binding.limits.max_page_bytes
    try:
        with request_deadline(binding.limits.timeout_seconds):
            addresses = validate_destination(origin + target, registered, resolver)
            context = ssl.create_default_context(cafile=trust_file)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            connection = connection_factory(binding.host, binding.port, addresses[0],
                                            binding.limits.timeout_seconds, context)
            try:
                # Only technical headers: the caller's headers and bearer never reach the vertical.
                connection.request('GET', target, headers={
                    'Accept': 'application/json', 'Accept-Encoding': 'identity',
                    'Authorization': 'Bearer ' + token, 'User-Agent': 'ouf-gateway-source-api/1',
                })
                with connection.getresponse() as response:
                    status = response.status
                    if 300 <= status < 400:
                        raise SourceFailure('SOURCE_RESPONSE_INVALID', log='REDIRECT_FORBIDDEN')
                    encoding = response.headers.get_all('Content-Encoding', []) or []
                    if any(value.strip().lower() != 'identity' for value in encoding):
                        raise SourceFailure('SOURCE_RESPONSE_INVALID', log='ENCODING_REJECTED')
                    lengths = response.headers.get_all('Content-Length', []) or []
                    transfer = response.headers.get_all('Transfer-Encoding', []) or []
                    if len(lengths) > 1 or (lengths and not lengths[0].strip().isdigit()) \
                            or (lengths and transfer) or any(v.strip().lower() != 'chunked' for v in transfer):
                        raise SourceFailure('SOURCE_RESPONSE_INVALID', log='FRAMING_REJECTED')
                    limit = limit_ok if status == 200 else MAX_ERROR_BYTES
                    declared = int(lengths[0]) if lengths else None
                    if declared is not None and declared > limit:
                        if status == 200:
                            raise SourceFailure('SOURCE_RESPONSE_TOO_LARGE')
                        # An oversized error body is not interpreted; the status mapping still applies.
                        body = b''
                    else:
                        body = response.read(limit + 1)
                        if len(body) > limit:
                            if status == 200:
                                raise SourceFailure('SOURCE_RESPONSE_TOO_LARGE')
                            body = b''
                        elif declared is not None and len(body) != declared:
                            raise SourceFailure('SOURCE_UNAVAILABLE', log='RESPONSE_INCOMPLETE')
                    headers = {name: response.headers.get_all(name, []) or []
                               for name in ('Content-Type', 'X-Schema-Version', 'Retry-After')}
                    return Upstream(status, headers, body)
            finally:
                connection.close()
    except SourceFailure:
        raise
    except SouthboundDenied as denied:
        raise SourceFailure('SOURCE_UNAVAILABLE', log='EGRESS_' + str(denied)) from None
    except RelayDenied as denied:
        if str(denied) == 'PROVIDER_TIMEOUT':
            raise SourceFailure('SOURCE_UNAVAILABLE', log='DEADLINE_EXCEEDED') from None
        raise SourceFailure('SOURCE_ADMISSION_DENIED', log='BOUNDED_TRANSPORT_REQUIRED') from None
    except ssl.SSLError:
        raise SourceFailure('SOURCE_UNAVAILABLE', log='TLS_REJECTED') from None
    except (http.client.HTTPException, OSError):
        raise SourceFailure('SOURCE_UNAVAILABLE', log='TRANSPORT_FAILED') from None
    except Exception:
        # No URL, query, token or source response appears in an exception.
        raise SourceFailure('SOURCE_UNAVAILABLE', log='TRANSPORT_FAILED') from None


def _retry_after(headers):
    values = headers.get('Retry-After', [])
    if len(values) == 1 and re.fullmatch(r'[0-9]{1,9}', values[0].strip()):
        seconds = int(values[0].strip())
        if seconds > 0:
            return min(seconds, MAX_RETRY_AFTER)
    return None


def _opaque(value):
    return value if isinstance(value, str) and OPAQUE.fullmatch(value) else None


def _error_document(body):
    try:
        document = strict_json(body) if body else None
    except (ValueError, UnicodeError):
        return {}
    return document if isinstance(document, dict) else {}


def _error_version(headers, document):
    values = headers.get('X-Schema-Version', [])
    header = _opaque(values[0].strip()) if len(values) == 1 else None
    return header or _opaque(document.get('schemaVersion'))


def _projection_matches(items, fields):
    if not isinstance(items, list):
        return False
    allowed = set(fields)
    for item in items:
        if not isinstance(item, dict) or not item.keys() <= ITEM_KEYS:
            return False
        # Technical keys carry only scalars: no source field may travel inside them.
        if any(type(value) not in (str, int) for key, value in item.items() if key != 'properties'):
            return False
        if item.get('op') == 'DELETE':
            if 'properties' in item:
                return False
            continue
        properties = item.get('properties')
        if item.get('op') != 'UPSERT' or not isinstance(properties, dict) or not properties.keys() <= allowed:
            return False
    return True


def interpret(request, binding, upstream, publication=None):
    status, headers, body = upstream.status, upstream.headers, upstream.body
    if status != 200:
        document = _error_document(body)
        version = _error_version(headers, document)
        if status == 410:
            reason = document.get('reason') if document.get('reason') in ('RETENTION', 'EPOCH_CHANGED') else None
            return SourceFailure('SOURCE_CURSOR_EXPIRED', reason=reason, schema_version=version,
                                 epoch=_opaque(document.get('epoch')))
        if status == 429:
            return SourceFailure('SOURCE_RATE_LIMITED', schema_version=version, retry_after=_retry_after(headers))
        if status == 503:
            return SourceFailure('SOURCE_UNAVAILABLE', schema_version=version, retry_after=_retry_after(headers))
        if status in (401, 403):
            return SourceFailure('SOURCE_CREDENTIAL_REJECTED')
        if status in (400, 404, 409):
            code = document.get('code')
            return SourceFailure('SOURCE_REQUEST_REJECTED', schema_version=version,
                                 reason=code if isinstance(code, str) and SOURCE_CODE.fullmatch(code) else None)
        return SourceFailure('SOURCE_UNAVAILABLE', log='SOURCE_STATUS_' + str(status))
    media = headers.get('Content-Type', [])
    if len(media) != 1 or media[0].split(';', 1)[0].strip().lower() != 'application/json':
        return SourceFailure('SOURCE_RESPONSE_INVALID', log='MEDIA_REJECTED')
    try:
        document = strict_json(body)
    except (ValueError, UnicodeError):
        return SourceFailure('SOURCE_RESPONSE_INVALID', log='JSON_REJECTED')
    if not isinstance(document, dict):
        return SourceFailure('SOURCE_RESPONSE_INVALID', log='JSON_REJECTED')
    header_values = headers.get('X-Schema-Version', [])
    header_version = header_values[0].strip() if len(header_values) == 1 else None
    body_version = document.get('schemaVersion')
    # D-076: every authenticated response declares its schema version; header and body must agree.
    if (header_version is None and body_version is None) or len(header_values) > 1 \
            or (header_version is not None and not _opaque(header_version)) \
            or (body_version is not None and not _opaque(body_version)) \
            or (header_version is not None and body_version is not None and header_version != body_version):
        return SourceFailure('SOURCE_RESPONSE_INVALID', log='SCHEMA_VERSION_REJECTED')
    epoch = document.get('epoch')
    if epoch is not None and not _opaque(epoch):
        return SourceFailure('SOURCE_RESPONSE_INVALID', log='EPOCH_REJECTED')
    if request.collection is not None and document.get('collection') != request.collection:
        return SourceFailure('SOURCE_RESPONSE_INVALID', log='COLLECTION_MISMATCH')
    if publication is not None and publication.fields and not _projection_matches(document.get('items'), publication.fields):
        return SourceFailure('SOURCE_RESPONSE_INVALID', log='PROJECTION_MISMATCH')
    version = body_version or header_version
    extra = {}
    if request.resource == 'COLLECTIONS' and binding.collections is not None:
        filtered = filter_catalog(document, binding.collections)
        if filtered is None:
            return SourceFailure('SOURCE_RESPONSE_INVALID', log='CATALOG_REJECTED')
        body, version = filtered
        extra['X-Ouf-Catalog-Filtered'] = 'true'
    out = {'Content-Type': 'application/json', 'X-Ouf-Source-Schema-Version': version, **extra}
    if epoch is not None:
        out['X-Ouf-Source-Epoch'] = epoch
    return Result(200, body, out)


def catalog_digest(pairs):
    """ouf.vertical-mock.v1 section 3: SHA-256 of the JCS of [[collection, schemaVersion], ...] sorted."""
    canonical = json.dumps(sorted(pairs), ensure_ascii=False, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def filter_catalog(document, allowed):
    rows = document.get('collections')
    if not isinstance(rows, list) or any(not isinstance(r, dict) or not isinstance(r.get('collection'), str)
                                         or not COLLECTION.fullmatch(r['collection'])
                                         or not _opaque(r.get('schemaVersion')) for r in rows):
        return None
    kept = [row for row in rows if row['collection'] in allowed]
    digest = catalog_digest([[row['collection'], row['schemaVersion']] for row in kept])
    filtered = dict(document)
    filtered['collections'] = kept
    filtered['schemaVersion'] = digest
    return json.dumps(filtered, ensure_ascii=False, separators=(',', ':')).encode('utf-8'), digest


# --- adapter ----------------------------------------------------------------------------

@dataclass
class Trace:
    correlation: str | None = None
    code: str = 'SOURCE_UNAVAILABLE'
    bytes: int = 0


@dataclass(frozen=True)
class AdapterConfiguration:
    fetch_path: str
    admission: Admission
    receipt_key: str = field(repr=False)
    registry_file: str
    secrets_directory: str
    trust_directory: str | None
    state_directory: str
    request_timeout_seconds: int
    active_publications_file: str | None = None
    rate_database: str | None = field(default=None, repr=False)
    mcp_workload: str | None = None
    bindings_receipt_key: str | None = field(default=None, repr=False)
    registration_endpoints: dict = field(default_factory=dict)
    rate_database_file: str | None = None

    def validate(self):
        self.admission.validate()
        receipt_key(self.receipt_key)
        if self.mcp_workload is not None or self.bindings_receipt_key is not None:
            if not isinstance(self.mcp_workload, str) or not re.fullmatch(r'[!-~]{1,512}', self.mcp_workload) \
                    or self.mcp_workload in self.admission.workloads.values():
                raise ConfigurationDenied('BINDINGS_WORKLOAD_INVALID')
            if not isinstance(self.bindings_receipt_key, str) \
                    or hmac.compare_digest(receipt_key(self.bindings_receipt_key), receipt_key(self.receipt_key)):
                raise ConfigurationDenied('BINDINGS_RECEIPT_KEY_INVALID')
        if not isinstance(self.fetch_path, str) or not re.fullmatch(r'/[A-Za-z0-9_/-]{1,200}', self.fetch_path) \
                or '//' in self.fetch_path or self.fetch_path.endswith('/'):
            raise ConfigurationDenied('ADAPTER_PATH_INVALID')
        if not _int(self.request_timeout_seconds, 2, 120):
            raise ConfigurationDenied('ADAPTER_TIMEOUT_INVALID')
        for directory in (self.secrets_directory, self.state_directory) + \
                ((self.trust_directory,) if self.trust_directory is not None else ()):
            if not isinstance(directory, str) or not os.path.isabs(directory):
                raise ConfigurationDenied('ADAPTER_DIRECTORY_INVALID')
        if self.active_publications_file is not None and (not isinstance(self.active_publications_file, str)
                or not os.path.isabs(self.active_publications_file)):
            raise ConfigurationDenied('PUBLICATIONS_FILE_INVALID')

    def registry(self):
        try:
            return load_registry(private_file(self.registry_file, MAX_REGISTRY_BYTES), self.registration_endpoints)
        except (ConfigurationDenied, OSError):
            raise SourceFailure('SOURCE_UNAVAILABLE', log='REGISTRY_UNAVAILABLE') from None

    def publication(self, revision, request, tenant, now):
        if self.active_publications_file is None:
            raise not_allowed('PUBLICATION_UNCONFIGURED')
        try:
            raw = private_file(self.active_publications_file, MAX_REGISTRY_BYTES)
            return active_publication(raw, self.admission.installation, revision, request, tenant, now)
        except (OSError, ValueError):
            raise not_allowed('PUBLICATION_UNVERIFIED') from None

    def _read_credential(self, binding):
        raw = private_file(os.path.join(self.secrets_directory, binding.credential_name), MAX_CREDENTIAL_BYTES)
        token = raw.decode('ascii').strip()
        if not BEARER.fullmatch(token):
            raise ConfigurationDenied('CREDENTIAL_FORMAT')
        return token

    def credential(self, binding):
        try:
            return self._read_credential(binding)
        except (ConfigurationDenied, OSError, UnicodeError):
            raise SourceFailure('SOURCE_UNAVAILABLE', log='CREDENTIAL_UNAVAILABLE') from None

    def credential_present(self, binding):
        try:
            self._read_credential(binding)
            return True
        except (ConfigurationDenied, FileNotFoundError, PermissionError, UnicodeError):
            return False
        except OSError as error:
            if error.errno == errno.ELOOP:
                return False
            raise SourceFailure('SOURCE_UNAVAILABLE', log='CUSTODY_UNAVAILABLE') from None

    def trust(self, binding):
        if binding.trust_name is None:
            return None
        if self.trust_directory is None:
            raise SourceFailure('SOURCE_UNAVAILABLE', log='TRUST_UNAVAILABLE')
        path = os.path.join(self.trust_directory, binding.trust_name)
        try:
            info = os.lstat(path)
        except OSError:
            raise SourceFailure('SOURCE_UNAVAILABLE', log='TRUST_UNAVAILABLE') from None
        if not stat.S_ISREG(info.st_mode):
            raise SourceFailure('SOURCE_UNAVAILABLE', log='TRUST_UNAVAILABLE')
        return path


def dispatch(config, method, target, headers, body, *, trace=None, resolver=socket.getaddrinfo,
             connection_factory=PinnedHTTPSConnection, limiter=None, now=None):
    """Authenticate the exact received bytes, then grammar, binding, limits, secret and transport."""
    trace = trace or Trace()
    if method != 'POST' or target not in {config.fetch_path, BINDINGS_PATH, *CONTROL_PATHS}:
        raise invalid('ROUTE')
    receipts = headers.get_all(OWNER_RECEIPT_HEADER if target == BINDINGS_PATH else HEADER, []) or []
    if len(receipts) != 1 or headers.get_all('Authorization', []):
        # The caller's bearer stops at APISIX; it must never reach the adapter or the vertical.
        raise SourceFailure('SOURCE_ADMISSION_DENIED', log='RECEIPT_MISSING_OR_BEARER_PRESENT')
    media = headers.get_all('Content-Type', []) or []
    if len(media) != 1 or media[0].split(';', 1)[0].strip().lower() != 'application/json':
        raise invalid('MEDIA')
    if target == BINDINGS_PATH:
        try:
            tenant = verify_bindings_receipt(config, receipts[0], body, time.time() if now is None else now)
        except AdmissionDenied as denied:
            raise SourceFailure('SOURCE_ADMISSION_DENIED', log='ADMISSION_' + str(denied)) from None
        return list_bindings(config, tenant, body)
    try:
        tenant, role = verify_receipt(config.admission, config.receipt_key, receipts[0], method, target, body, now=now)
    except AdmissionDenied as denied:
        raise SourceFailure('SOURCE_ADMISSION_DENIED', log='ADMISSION_' + str(denied)) from None
    if target in CONTROL_PATHS:
        if role != 'ONBOARDING':
            raise SourceFailure('SOURCE_ADMISSION_DENIED')
        return control(config, tenant, CONTROL_PATHS[target], body)
    request = parse_request(body)
    trace.correlation = request.correlation
    revision, bindings = config.registry()
    binding = bindings.get(request.binding_ref)
    if binding is None or not binding.active:
        raise not_allowed('UNKNOWN_OR_INACTIVE')
    if tenant not in binding.tenants:
        raise not_allowed('TENANT')
    if role not in RESOURCE_ROLES[request.resource]:
        raise not_allowed('ROLE')
    if request.collection is not None and not binding.allows(request.collection):
        raise not_allowed('COLLECTION')
    publication = None
    if request.resource == 'ITEMS':
        publication = config.publication(revision, request, tenant, time.time() if now is None else now)
        if publication is None:
            raise not_allowed('PUBLICATION_ABSENT')
    if binding.registration_endpoint is not None and not config.credential_present(binding):
        raise not_allowed('CUSTODY_PROOF')
    upstream_target = target_of(request, publication)
    try:
        if limiter is None:
            if config.rate_database is None:
                raise ConfigurationDenied('BINDING_RATE_STORE_REQUIRED')
            from psycopg import connect
            rates = PostgresBindingRates(config.admission.installation,
                                         partial(connect, config.rate_database, sslmode='verify-full', gssencmode='disable'))
            limiter = BindingLimiter(config.state_directory, rates.charge)
        with limiter.admit(binding):
            token = config.credential(binding)
            upstream = exchange(binding, upstream_target, token, trust_file=config.trust(binding),
                                resolver=resolver, connection_factory=connection_factory)
    except ConfigurationDenied:
        raise SourceFailure('SOURCE_ADMISSION_DENIED', log='ADAPTER_CONFIGURATION_INVALID') from None
    if publication is not None and upstream.status == 200:
        current_revision, current_bindings = config.registry()
        if current_revision != revision or current_bindings.get(binding.ref) != binding or \
                config.publication(revision, request, tenant, time.time() if now is None else now) != publication:
            raise not_allowed('PUBLICATION_CHANGED')
    if upstream_contains_credential(upstream, token):
        code = 'SOURCE_CREDENTIAL_REJECTED' if upstream.status in (401, 403) else 'SOURCE_RESPONSE_INVALID'
        raise SourceFailure(code, log='SOURCE_CREDENTIAL_REFLECTED')
    outcome = interpret(request, binding, upstream, publication)
    if isinstance(outcome, SourceFailure):
        raise outcome
    return outcome


def upstream_contains_credential(upstream, token):
    if token.encode('ascii') in upstream.body or any(token in value for values in upstream.headers.values()
                                                     for value in values):
        return True
    if b'\\' not in upstream.body:
        return False
    try:
        pending = [strict_json(upstream.body)]
    except (ValueError, UnicodeError, RecursionError):
        return False  # An invalid JSON response cannot be forwarded.
    while pending:
        value = pending.pop()
        if isinstance(value, str) and token in value:
            return True
        if isinstance(value, dict):
            pending.extend(value)
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return False


def json_result(payload):
    return Result(200, json.dumps(payload, separators=(',', ':')).encode('ascii'),
                  {'Content-Type': 'application/json'})


def body_object(body):
    try:
        args = strict_json(body)
    except (ValueError, UnicodeError, RecursionError):
        raise invalid('JSON') from None
    if not isinstance(args, dict):
        raise invalid('JSON')
    return args


def list_bindings(config, tenant, body):
    args = body_object(body).get('Arguments')
    if not isinstance(args, dict):
        raise invalid('BINDINGS_ARGUMENTS')
    reject_plaintext(args)
    if set(args) - {'limit', 'after'}:
        raise invalid('BINDINGS_ARGUMENTS')
    limit, after = args.get('limit', 50), args.get('after', '')
    if not _int(limit, 1, 50) or not isinstance(after, str) or (after and not BINDING_REF.fullmatch(after)):
        raise invalid('BINDINGS_PAGE')
    _, bindings = config.registry()
    eligible = [binding for ref, binding in sorted(bindings.items()) if ref > after
                and binding.active and tenant in binding.tenants
                and (binding.registration_endpoint is None or config.credential_present(binding))]
    page_size = min(limit, 4)
    more = len(eligible) > page_size
    if more:
        page_size = min(page_size, 3)  # Reserve one alternative for the next page.
    page = eligible[:page_size]
    reason = 'SOURCE_API_BINDING_SELECTION_REQUIRED' if page else 'SOURCE_API_ENDPOINT_REQUIRED'
    next_step = {'contract': 'ouf.next-step.v1', 'action': 'BLOCKED', 'reasonCode': reason, 'actor': 'AGENT',
                 'userMessage': ("Scegli un collegamento." if page else
                                 "Fornisci l'endpoint pubblico. Inserisci la credenziale solo in THS, mai in chat."),
                 'alternatives': [{'action': 'CALL_TOOL', 'tool': 'source.api.collections.read',
                                   'arguments': {'bindingRef': binding.ref}, 'reasonCode': reason,
                                   'userMessage': 'Leggi le collezioni autorizzate.'} for binding in page]}
    if more:
        next_step['alternatives'].append({'action': 'CALL_TOOL', 'tool': 'source.api.bindings.read',
                                          'arguments': {'after': page[-1].ref, 'limit': limit}, 'reasonCode': reason,
                                          'userMessage': 'Leggi gli altri collegamenti autorizzati.'})
    if len(page) == 1 and not more:
        next_step = {'contract': 'ouf.next-step.v1', **next_step['alternatives'][0]}
    return json_result({'bindings': [{'bindingRef': b.ref, 'title': b.title, 'contract': CONTRACT, 'status': 'ACTIVE'}
                                     for b in page], 'hasMore': more, 'nextCursor': page[-1].ref if more else None,
                        'next': next_step})


def control(config, tenant, operation, body):
    args = body_object(body)
    allowed_field = {'resolve': 'endpoint', 'confirm': 'credentialRef'}.get(operation)
    reject_plaintext(args, allowed_field)
    _, bindings = config.registry()
    if operation == 'resolve':
        if args.keys() != {'endpoint'}:
            raise invalid('REGISTRATION_ARGUMENTS')
        endpoint = public_endpoint(args['endpoint'])
        matches = [binding for binding in bindings.values()
                   if endpoint is not None and binding.registration_endpoint == endpoint
                   and binding.active and tenant in binding.tenants]
        if len(matches) != 1:
            raise not_allowed('ORIGIN')
        binding, = matches
        # Only the authenticated owner receives the installation-owned custody slot.
        return json_result({'bindingRef': binding.ref, 'credentialRef': 'secret://' + binding.credential_name})

    if args.keys() != ({'bindingRef', 'credentialRef'} if operation == 'confirm' else {'bindingRef', 'collection'}):
        raise invalid('BINDING_ARGUMENTS')
    ref = args['bindingRef']
    binding = bindings.get(ref) if isinstance(ref, str) else None
    if binding is None or not binding.active or tenant not in binding.tenants:
        raise not_allowed('UNKNOWN_OR_INACTIVE')
    if operation == 'confirm':
        if binding.registration_endpoint is None or args['credentialRef'] != 'secret://' + binding.credential_name:
            raise not_allowed('CUSTODY_SLOT')
        if not config.credential_present(binding):
            raise not_allowed('CUSTODY_PROOF')
        return json_result({'bindingRef': binding.ref, 'status': 'ACTIVE'})
    collection = args['collection']
    if not isinstance(collection, str) or not COLLECTION.fullmatch(collection) or not binding.allows(collection):
        raise not_allowed('COLLECTION')
    if binding.registration_endpoint is not None and not config.credential_present(binding):
        raise not_allowed('CUSTODY_PROOF')
    return json_result({'windows': [{'limitRef': 'source-api-rate:' + quota_key(config.admission.installation, binding),
                                    'windowSeconds': 60, 'maxRequests': binding.limits.max_requests_per_minute}]})


SENSITIVE_NAMES = frozenset({
    'authorization', 'authorizationheader', 'apikey', 'accesstoken', 'refreshtoken', 'clientsecret',
    'credential', 'credentials', 'credentialref', 'headers', 'origin', 'endpoint', 'password',
    'privatekey', 'secret', 'token', 'bearer', 'cookie', 'url',
})
SENSITIVE_VALUE = re.compile(
    r'^\s*(?:(?:bearer|basic)\s+|secret://|eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+$)'
    r'|-----BEGIN |://[^/]*@|[?&](?:[\w-]*token|api[_-]?key)=', re.IGNORECASE)


def reject_plaintext(args, allowed_field=None):
    pending = [(args, allowed_field)]
    while pending:
        value, allowed = pending.pop()
        if isinstance(value, dict):
            for name, child in value.items():
                if name == allowed:
                    if name == 'credentialRef' and isinstance(child, str) and re.fullmatch('secret://' + NAME, child):
                        continue
                    if name == 'endpoint' and isinstance(child, str) and not re.search(r'[?@#%]', child) \
                            and not BEARER.fullmatch(child):
                        pending.append((child, None))
                        continue
                    raise SourceFailure('ONB_API_PLAINTEXT_FORBIDDEN')
                if re.sub('[^a-z0-9]', '', name.lower()) in SENSITIVE_NAMES:
                    raise SourceFailure('ONB_API_PLAINTEXT_FORBIDDEN')
                pending.append((child, None))
        elif isinstance(value, list):
            pending.extend((child, None) for child in value)
        elif isinstance(value, str) and SENSITIVE_VALUE.search(value):
            raise SourceFailure('ONB_API_PLAINTEXT_FORBIDDEN')


def log_line(trace, started, stream=None):
    stream = stream or sys.stderr
    correlation = trace.correlation if trace.correlation and CORRELATION.fullmatch(trace.correlation) else '-'
    stream.write('SOURCE_API_FETCH code=%s durationMs=%d bytes=%d correlationId=%s\n' % (
        trace.code, int((time.monotonic() - started) * 1000), trace.bytes, correlation))
    stream.flush()


def handler_for(config, options, log_stream=None):
    class Handler(BaseHTTPRequestHandler):
        server_version = 'OUF'; sys_version = ''; protocol_version = 'HTTP/1.0'

        def log_message(self, *args):
            pass  # Request line, query, receipts and credentials are never logged by the HTTP server.

        def handle_request(self):
            self.close_connection = True
            started, trace = time.monotonic(), Trace()
            extra = {}
            try:
                if len(self.path) > 2048 or self.headers.get_all('Transfer-Encoding', []) \
                        or self.headers.get_all('Content-Encoding', []) or self.headers.get_all('Expect', []):
                    raise invalid('FRAMING')
                lengths = self.headers.get_all('Content-Length', []) or []
                if len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,6}', lengths[0]):
                    raise invalid('FRAMING')
                size = int(lengths[0])
                if size > MAX_REQUEST_BYTES:
                    raise invalid('TOO_LARGE')
                body = self.rfile.read(size)
                if len(body) != size:
                    raise invalid('INCOMPLETE')
                result = dispatch(config, self.command, self.path, self.headers, body, trace=trace, **options)
                status, payload, extra = result.status, result.body, result.headers
                trace.code = 'OK'
            except SourceFailure as failure:
                status, payload, extra = failure.status, failure.body(), failure.headers()
                if self.path == BINDINGS_PATH:
                    sensitive = failure.code == 'ONB_API_PLAINTEXT_FORBIDDEN'
                    payload = json_result({'code': failure.code, 'next': {
                        'contract': 'ouf.next-step.v1', 'action': 'BLOCKED',
                        'actor': 'HUMAN_THS' if sensitive else 'OPERATOR',
                        'reasonCode': failure.code, 'alternatives': [],
                        'userMessage': ('Inserisci la credenziale solo nel modulo THS della pratica, mai in chat.'
                                        if sensitive else 'Verifica il collegamento prima di proseguire.')}}).body
                extra['Content-Type'] = 'application/json'
                trace.code = failure.log
            except Exception:
                failure = SourceFailure('SOURCE_UNAVAILABLE')
                status, payload, extra = failure.status, failure.body(), {'Content-Type': 'application/json'}
                trace.code = 'ADAPTER_FAILURE'
            trace.bytes = len(payload)
            self.send_response(status)
            for name, value in extra.items():
                self.send_header(name, value)
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(payload)
            log_line(trace, started, log_stream)

        def do_GET(self):
            # BaseHTTPRequestHandler normalizes a leading double slash in self.path.
            if self.requestline.split()[1] != '/health/ready':
                return self.handle_request()
            self.close_connection = True
            try:
                config.registry()
                validate_state_directory(config.state_directory)
                load_rate_database(config.rate_database_file)
            except (OSError, ValueError, SourceFailure, RelayDenied):
                self.send_response(503)
                self.send_header('Content-Length', '0')
            else:
                self.send_response(204)
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.end_headers()

        do_POST = handle_request
        do_PUT = handle_request
        do_DELETE = handle_request

        def send_error(self, code, message=None, explain=None):
            self.close_connection = True
            raw = SourceFailure('SOURCE_REQUEST_INVALID').body()
            self.send_response(400); self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw))); self.send_header('Connection', 'close')
            self.end_headers(); self.wfile.write(raw)

    return Handler


class BoundedTLSServer(getattr(socketserver, 'ForkingMixIn', socketserver.ThreadingMixIn), HTTPServer):
    """One forked worker per request: SIGALRM deadlines stay in a main thread, limits shared by flock."""
    block_on_close = True
    request_queue_size = 16

    def __init__(self, address, config, context, max_children, *, log_stream=None, **dispatch_options):
        if not hasattr(os, 'fork'):
            raise ConfigurationDenied('BOUNDED_WORKER_PROCESS_REQUIRED')
        if not _int(max_children, 1, 64):
            raise ConfigurationDenied('WORKER_LIMIT_INVALID')
        config.validate()
        self.config, self.context, self.max_children = config, context, max_children
        if ':' in address[0]:
            self.address_family = socket.AF_INET6
        super().__init__(address, handler_for(config, dispatch_options, log_stream))

    def finish_request(self, request, client_address):
        request.settimeout(self.config.request_timeout_seconds)
        with request_deadline(self.config.request_timeout_seconds):
            with self.context.wrap_socket(request, server_side=True) as protected:
                self.RequestHandlerClass(protected, client_address, self)

    def handle_error(self, request, client_address):
        pass  # No traceback may disclose query, registry, credential or TLS data.


CONFIG_KEYS = {'listenAddress', 'listenPort', 'maxWorkers', 'requestTimeoutSeconds', 'fetchPath', 'admission',
               'receiptKeyFile', 'registryFile', 'secretsDirectory', 'trustDirectory', 'stateDirectory',
               'tlsCertificateFile', 'tlsPrivateKeyFile', 'rateDatabaseFile'}


def load_conversation_configuration():
    path = os.environ.get('OUF_SOURCE_API_CONVERSATION_CONFIGURATION')
    if path is None:
        return None, None, {}
    if not os.path.isabs(path):
        raise ConfigurationDenied('CONVERSATION_CONFIGURATION_INVALID')
    options = strict_json(private_file(path, 262144))
    if not isinstance(options, dict) or options.keys() != {
        'mcpWorkload', 'bindingsReceiptKeyFile', 'registrationEndpoints'
    }:
        raise ConfigurationDenied('CONVERSATION_CONFIGURATION_INVALID')
    endpoints = options['registrationEndpoints']
    key_file = options['bindingsReceiptKeyFile']
    if not isinstance(endpoints, dict) or len(endpoints) > 256 or any(
        not BINDING_REF.fullmatch(ref) or public_endpoint(endpoint) is None for ref, endpoint in endpoints.items()
    ) or not isinstance(key_file, str) or not os.path.isabs(key_file):
        raise ConfigurationDenied('CONVERSATION_CONFIGURATION_INVALID')
    bindings_key = private_file(key_file, 256).decode('ascii').strip()
    return options['mcpWorkload'], bindings_key, endpoints


def validate_state_directory(path):
    state = os.lstat(path)
    if not stat.S_ISDIR(state.st_mode) or state.st_uid != os.geteuid() or stat.S_IMODE(state.st_mode) & 0o077:
        raise ConfigurationDenied('STATE_DIRECTORY_PRIVATE_REQUIRED')


def load_rate_database(path):
    from psycopg import ProgrammingError
    from psycopg.conninfo import conninfo_to_dict

    if not isinstance(path, str) or not os.path.isabs(path):
        raise ConfigurationDenied('BINDING_RATE_STORE_FILE_INVALID')
    try:
        rate_database = private_file(path, 8192).decode('utf-8').strip()
        rate = conninfo_to_dict(rate_database)
    except (ProgrammingError, UnicodeError):
        raise ConfigurationDenied('BINDING_RATE_STORE_CONFIGURATION_INVALID') from None
    if not rate.get('host') or ',' in rate['host'] or rate['host'].startswith(('/', '@')) or not rate.get('dbname') \
            or {'service', 'hostaddr'} & rate.keys():
        raise ConfigurationDenied('BINDING_RATE_STORE_CONFIGURATION_INVALID')
    return rate_database


def load_configuration(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(32769)
    if len(raw) > 32768:
        raise ConfigurationDenied('CONFIGURATION_TOO_LARGE')
    cfg = strict_json(raw)
    if not isinstance(cfg, dict) or set(cfg) - {'activePublicationsFile'} != CONFIG_KEYS:
        raise ConfigurationDenied('CONFIGURATION_INVALID')
    if not isinstance(cfg['listenAddress'], str) or not cfg['listenAddress'] or not _int(cfg['listenPort'], 1, 65535):
        raise ConfigurationDenied('LISTENER_BINDING_INVALID')
    admission = cfg['admission']
    if not isinstance(admission, dict) or set(admission) != {'installation', 'issuer', 'audience', 'scope', 'workloads'}:
        raise ConfigurationDenied('ADMISSION_INVALID')
    key = private_file(cfg['receiptKeyFile'], 256).decode('ascii').strip()
    if cfg['fetchPath'] != FETCH_PATH:
        raise ConfigurationDenied('ADAPTER_PATH_INVALID')
    rate_file = cfg['rateDatabaseFile']
    rate_database = load_rate_database(rate_file)
    mcp_workload, bindings_key, endpoints = load_conversation_configuration()
    config = AdapterConfiguration(cfg['fetchPath'], Admission(**admission), key, cfg['registryFile'],
                                  cfg['secretsDirectory'], cfg['trustDirectory'], cfg['stateDirectory'],
                                  cfg['requestTimeoutSeconds'], cfg.get('activePublicationsFile'), rate_database,
                                  mcp_workload, bindings_key, endpoints, rate_database_file=rate_file)
    config.validate()
    validate_state_directory(config.state_directory)
    # Fail closed at start: an invalid registry never serves.
    load_registry(private_file(config.registry_file, MAX_REGISTRY_BYTES), config.registration_endpoints)
    private_file(cfg['tlsPrivateKeyFile'], 32768)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cfg['tlsCertificateFile'], cfg['tlsPrivateKeyFile'])
    return cfg, config, context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--configuration', required=True)
    args = parser.parse_args()
    try:
        if os.geteuid() == 0:
            raise ConfigurationDenied('NON_ROOT_REQUIRED')
        cfg, config, context = load_configuration(args.configuration)
        with BoundedTLSServer((cfg['listenAddress'], cfg['listenPort']), config, context, cfg['maxWorkers']) as server:
            server.serve_forever()
    except Exception:
        print('SOURCE_API_ADAPTER=BLOCKED NO_SECRETS_PRINTED=true')
        raise SystemExit(1) from None


if __name__ == '__main__':
    main()
