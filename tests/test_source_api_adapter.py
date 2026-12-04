"""Task-61f-a: Gateway southbound `fetch` adapter for ouf.vertical-source.v1.

Real TLS (ephemeral CA, SNI and name verification) towards a fictitious vertical on loopback,
with DNS answers and the approved address injected. Every SSRF vector is refused before any
connection; the error table of ouf.source-api.v1 section 2.2 is exercised row by row.
"""
import base64
import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import replace
from functools import partial
import hashlib
import hmac
import http.client
import io
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
import time
from types import ModuleType, SimpleNamespace
from urllib.parse import parse_qs, urlsplit
import uuid

import jsonschema
import pytest

from tests import source_api_vertical_fixture as fx
from tools import source_api_adapter as sa

try:
    import fcntl
except ImportError:
    fcntl = None  # Pure grammar and contract tests can also run outside POSIX.

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / 'schemas' / 'source-api-binding-registry-v1.json').read_text(encoding='utf-8'))
EXAMPLE = ROOT / 'tests' / 'fixtures' / 'source-api-binding-registry-example.json'
SENTINEL = 'sentinel-bearer-61fa-0123456789abcdef'
KEY = '0123456789abcdef' * 4
REF = 'gateway://sources/vertical-lab'
RESTRICTED = 'gateway://sources/vertical-restricted'
ADMISSION = sa.Admission('lab-installation', 'https://iam.example.invalid/realms/ouf', 'ouf-gateway',
                         'ouf.source.api.fetch', {'INGESTION': 'ouf-ingestion', 'ONBOARDING': 'ouf-onboarding'})
PATH = '/internal/sources/v1/fetch'


def binding(ref=REF, **changes):
    value = {'bindingRef': ref, 'title': 'Verticale di prova', 'contract': 'ouf.vertical-source.v1',
             'origin': 'https://%s:%d' % (fx.HOST, fx.PORT), 'allowedNetworks': ['192.0.2.0/24'],
             'credentialRef': 'secret://vertical-read', 'trustRef': 'trust://vertical-ca',
             'tenants': ['tenant-a'], 'collections': ['*'],
             'limits': {'maxPageBytes': 65536, 'timeout': 'PT2S', 'maxRequestsPerMinute': 600, 'maxConcurrency': 4},
             'status': 'ACTIVE'}
    value.update(changes)
    return value


def registry(*bindings):
    return {'schema': 'ouf.source-api-binding-registry.v1', 'revision': 1,
            'bindings': list(bindings) or [binding(), binding(RESTRICTED, collections=['edicole'])]}


def private(path, data):
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    path.chmod(0o600)
    return path


class Env:
    credential_token = SENTINEL

    def __init__(self, tmp_path):
        if fcntl is None:
            pytest.skip('source adapter runtime requires POSIX locks and deadlines')
        self.tmp = tmp_path
        (tmp_path / 'pki').mkdir()
        self.vertical = fx.FakeVertical(tmp_path / 'pki')
        self.network = fx.Network(self.vertical)
        for name in ('secrets', 'trust', 'state'):
            (tmp_path / name).mkdir(mode=0o700)
        private(tmp_path / 'secrets' / 'vertical-read', SENTINEL + '\n')
        (tmp_path / 'trust' / 'vertical-ca').write_bytes(self.vertical.ca_file.read_bytes())
        self.write_registry(registry())
        self.config = sa.AdapterConfiguration(PATH, ADMISSION, KEY, str(tmp_path / 'registry.json'),
                                              str(tmp_path / 'secrets'), str(tmp_path / 'trust'),
                                              str(tmp_path / 'state'), 10, str(tmp_path / 'active.json'))
        self.write_publications()
        self.config.validate()
        self.limiter = sa.BindingLimiter(str(tmp_path / 'state'), lambda binding: None)

    def write_registry(self, document):
        private(self.tmp / 'registry.json', json.dumps(document))

    def write_publications(self, **changes):
        now = int(time.time())
        document = {'schema': sa.PUBLICATIONS_SCHEMA, 'installation': ADMISSION.installation,
                    'registryRevision': 1, 'issuedAt': now, 'expiresAt': now + 30,
                    'publications': [{'tenant': 'tenant-a', 'bindingRef': ref, 'collection': 'edicole',
                                      'sourceId': 'source-' + str(index), 'publicationId': 'publication-1'}
                                     for index, ref in enumerate((REF, RESTRICTED))]}
        document.update(changes)
        private(self.tmp / 'active.json', json.dumps(document))

    @staticmethod
    def body(parameters, ref=REF, correlation='3f2c8a0e-6d2b-4c47-9a51-0a1b2c3d4e5f'):
        return json.dumps({'bindingRef': ref, 'parameters': parameters, 'correlationId': correlation}).encode()

    @staticmethod
    def headers(body, *, role='INGESTION', tenant='tenant-a', claims=None, receipt=None, extra=()):
        message = http.client.HTTPMessage()
        message['Content-Type'] = 'application/json'
        now = int(time.time())
        value = {'purpose': sa.PURPOSE, 'installation': ADMISSION.installation, 'issuer': ADMISSION.issuer,
                 'audience': ADMISSION.audience, 'workload': ADMISSION.workloads[role], 'tenant': tenant,
                 'subject': 'service-account-' + role.lower(), 'actor': 'SERVICE', 'scope': ADMISSION.scope,
                 'requestHash': sa.request_hash('POST', PATH, body), 'iat': now, 'exp': now + 30}
        value.update(claims or {})
        message[sa.HEADER] = receipt if receipt is not None else sa.sign_receipt(KEY, value)
        for name, item in extra:
            message[name] = item
        return message

    def call(self, parameters, ref=REF, *, body=None, **options):
        body = self.body(parameters, ref) if body is None else body
        headers = options.pop('headers', None) or self.headers(body, **options)
        return sa.dispatch(self.config, 'POST', PATH, headers, body, resolver=self.network.resolver,
                           connection_factory=self.network.connection_factory, limiter=self.limiter)

    def failure(self, parameters, ref=REF, **options):
        with pytest.raises(sa.SourceFailure) as caught:
            self.call(parameters, ref, **options)
        return caught.value


@pytest.fixture
def env(tmp_path):
    value = Env(tmp_path)
    yield value
    value.vertical.close()


def items_parameters(**extra):
    return {'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'CURSOR', 'limit': 100, **extra}


# --- registry ---------------------------------------------------------------------------

def test_example_registry_is_valid_and_fictitious():
    raw = EXAMPLE.read_bytes()
    jsonschema.Draft202012Validator(SCHEMA).validate(json.loads(raw))
    revision, bindings = sa.load_registry(raw)
    assert revision == 1 and set(bindings) == {'gateway://sources/vertical-mock'}
    text = raw.decode()
    assert 'example.invalid' in text and '192.0.2.0/24' in text  # D-058: placeholders only


REGISTRY_VARIANTS = [
    ('extra binding key', lambda r: r['bindings'][0].update(endpoint='https://x.example.invalid')),
    ('missing limits', lambda r: r['bindings'][0].pop('limits')),
    ('bad ref', lambda r: r['bindings'][0].update(bindingRef='gateway://sources/../x')),
    ('http origin', lambda r: r['bindings'][0].update(origin='http://vertical.example.invalid')),
    ('origin with path', lambda r: r['bindings'][0].update(origin='https://vertical.example.invalid/api')),
    ('origin with credentials', lambda r: r['bindings'][0].update(origin='https://u:p@vertical.example.invalid')),
    ('uppercase host', lambda r: r['bindings'][0].update(origin='https://Vertical.example.invalid')),
    ('no networks', lambda r: r['bindings'][0].update(allowedNetworks=[])),
    ('file credential path', lambda r: r['bindings'][0].update(credentialRef='secret://../etc/passwd')),
    ('plain credential', lambda r: r['bindings'][0].update(credentialRef='Bearer abc')),
    ('mixed wildcard', lambda r: r['bindings'][0].update(collections=['*', 'edicole'])),
    ('bad collection', lambda r: r['bindings'][0].update(collections=['Edicole'])),
    ('timeout too long', lambda r: r['bindings'][0]['limits'].update(timeout='PT61S')),
    ('page too large', lambda r: r['bindings'][0]['limits'].update(maxPageBytes=50000001)),
    ('concurrency', lambda r: r['bindings'][0]['limits'].update(maxConcurrency=0)),
    ('status', lambda r: r['bindings'][0].update(status='ENABLED')),
    ('contract', lambda r: r['bindings'][0].update(contract='ouf.vertical-source.v2')),
    ('schema', lambda r: r.update(schema='ouf.source-api-binding-registry.v2')),
    ('revision', lambda r: r.update(revision=0)),
    ('tenant control', lambda r: r['bindings'][0].update(tenants=['tenant\na'])),
]


@pytest.mark.parametrize('name,change', REGISTRY_VARIANTS, ids=[v[0] for v in REGISTRY_VARIANTS])
def test_schema_rejection_implies_code_rejection(name, change):
    document = registry(binding())
    change(document)
    assert not jsonschema.Draft202012Validator(SCHEMA).is_valid(document), name
    with pytest.raises(sa.ConfigurationDenied):
        sa.load_registry(json.dumps(document).encode())


@pytest.mark.parametrize('change,code', [
    (lambda r: r['bindings'][0].update(allowedNetworks=['192.0.2.1/24']), 'BINDING_NETWORKS_INVALID'),
    (lambda r: r['bindings'][0].update(allowedNetworks=['300.0.0.0/8']), 'BINDING_NETWORKS_INVALID'),
    (lambda r: r['bindings'][0].update(allowedNetworks=['0.0.0.0/0']), 'BINDING_NETWORKS_INVALID'),
    (lambda r: r['bindings'][0].update(allowedNetworks=['2001:db8::/32']), 'BINDING_NETWORKS_INVALID'),
    (lambda r: r['bindings'][0].update(origin='https://192.0.2.1'), 'BINDING_ORIGIN_INVALID'),
    (lambda r: r['bindings'][0].update(credentialRef='workload://vertical-read'), 'CREDENTIAL_PROVIDER_UNAVAILABLE'),
    (lambda r: r['bindings'].append(copy.deepcopy(r['bindings'][0])), 'REGISTRY_DUPLICATE_BINDING'),
    # JSON Schema 2020-12 treats 60.0 as an integer; the adapter accepts only JSON integers.
    (lambda r: r['bindings'][0]['limits'].update(maxRequestsPerMinute=60.0), 'BINDING_LIMITS_INVALID'),
])
def test_code_is_stricter_than_schema_where_json_schema_cannot_express_it(change, code):
    document = registry(binding())
    change(document)
    with pytest.raises(sa.ConfigurationDenied, match=code):
        sa.load_registry(json.dumps(document).encode())


def test_registry_rejects_duplicate_keys_and_non_finite_numbers():
    raw = json.dumps(registry(binding())).encode()
    with pytest.raises(sa.ConfigurationDenied):
        sa.load_registry(raw.replace(b'"revision": 1', b'"revision": 1, "revision": 2'))
    with pytest.raises(sa.ConfigurationDenied):
        sa.load_registry(raw.replace(b'"revision": 1', b'"revision": NaN'))


# --- happy paths ------------------------------------------------------------------------

def upstream(env):
    assert len(env.vertical.requests) == 1
    return env.vertical.requests[0]


def test_items_cursor_reaches_registered_origin_with_bearer_and_bytes_unchanged(env):
    reply = fx.Reply.json(fx.items())
    env.vertical.plan = lambda path: reply
    result = env.call(items_parameters(cursor='eyJzIjoxfQ.c2ln'))
    assert result.status == 200 and result.body == reply.body
    assert result.headers['X-Ouf-Source-Schema-Version'] == fx.EDICOLE
    assert result.headers['X-Ouf-Source-Epoch'] == fx.EPOCH
    request = upstream(env)
    assert request['path'] == '/collections/edicole/items?mode=CURSOR&limit=100&cursor=eyJzIjoxfQ.c2ln'
    headers = dict(request['headers'])
    assert headers['authorization'] == 'Bearer ' + SENTINEL
    assert headers['host'] == '%s:%d' % (fx.HOST, fx.PORT)
    assert set(headers) == {'host', 'accept', 'accept-encoding', 'authorization', 'user-agent'}
    assert env.network.lookups == [(fx.HOST, fx.PORT)]
    assert env.network.connections == [(fx.HOST, fx.PORT, fx.ADDRESS)]


def test_onboarding_and_ingestion_read_catalog_and_schema(env):
    for role in ('INGESTION', 'ONBOARDING'):
        catalog = env.call({'resource': 'COLLECTIONS'}, role=role)
        assert json.loads(catalog.body) == fx.catalog() and 'X-Ouf-Catalog-Filtered' not in catalog.headers
        schema = env.call({'resource': 'SCHEMA', 'collection': 'musei'}, role=role)
        assert json.loads(schema.body)['schemaVersion'] == fx.MUSEI
        assert schema.headers['X-Ouf-Source-Schema-Version'] == fx.MUSEI
    assert [r['path'] for r in env.vertical.requests] == ['/collections', '/collections/musei/schema'] * 2


@pytest.mark.parametrize('changes', [
    {'publications': []}, {'registryRevision': 2}, {'installation': 'foreign'},
    {'issuedAt': 1, 'expiresAt': 31},
    {'publications': [{'tenant': 'tenant-a', 'bindingRef': REF, 'collection': 'musei',
                       'sourceId': 'source-1', 'publicationId': 'publication-1'}]},
])
def test_items_requires_live_owner_evidence_before_egress(env, changes):
    env.write_publications(**changes)
    assert env.failure(items_parameters()).body() == b'{"code":"SOURCE_BINDING_NOT_ALLOWED"}'
    assert not env.network.lookups and not env.vertical.requests
    assert env.call({'resource': 'SCHEMA', 'collection': 'edicole'}, role='ONBOARDING').status == 200


def test_publication_revoked_during_read_fences_items_response(env):
    def revoked(path):
        env.write_publications(publications=[])
        return fx.default_reply(path)

    env.vertical.plan = revoked
    assert env.failure(items_parameters()).body() == b'{"code":"SOURCE_BINDING_NOT_ALLOWED"}'
    assert len(env.vertical.requests) == 1


def publication_row(collection, **selection):
    return {'tenant': 'tenant-a', 'bindingRef': REF, 'collection': collection,
            'sourceId': 'source-' + collection, 'publicationId': 'publication-1', **selection}


@pytest.fixture
def suap_fetch(monkeypatch):
    # Exercise dispatch and the owner projection without POSIX-only I/O or transport.
    collection = 'scia_vicinato'
    registered = binding()
    registered.pop('trustRef')
    files = {'registry.json': json.dumps(registry(registered)).encode(),
             str(Path('secrets', 'vertical-read')): SENTINEL.encode()}
    monkeypatch.setattr(sa, 'private_file', lambda path, limit: files[str(path)])
    config = sa.AdapterConfiguration(PATH, ADMISSION, KEY, 'registry.json', 'secrets', 'trust',
                                     'state', 10, 'active.json')
    limiter = SimpleNamespace(admit=lambda binding: nullcontext())
    requests = []

    def fetch(plan, selection, **parameters):
        now = int(time.time())
        files['active.json'] = json.dumps({
            'schema': sa.PUBLICATIONS_SCHEMA, 'installation': ADMISSION.installation,
            'registryRevision': 1, 'issuedAt': now, 'expiresAt': now + 30,
            'publications': [publication_row(collection, **selection)],
        }).encode()

        def exchange(binding, target, token, **options):
            requests.append(target)
            reply = plan(parse_qs(urlsplit(target).query, keep_blank_values=True))
            return sa.Upstream(reply.status, {key: [value] for key, value in reply.headers}, reply.body)

        monkeypatch.setattr(sa, 'exchange', exchange)
        body = Env.body(items_parameters(collection=collection, **parameters))
        return sa.dispatch(config, 'POST', PATH, Env.headers(body), body, limiter=limiter, now=now)

    return fetch, requests


@pytest.mark.parametrize('mode', ['SNAPSHOT', 'CURSOR'])
@pytest.mark.parametrize('placement', ['properties', 'item', 'tombstone', 'revision'])
def test_suap_rejects_excluded_cf_impresa_anywhere_in_item(suap_fetch, mode, placement):
    fetch, requests = suap_fetch
    item = {'id': 'SCIA-FITTIZIA-1', 'op': 'UPSERT', 'revision': 1, 'changedAt': '2026-11-24T11:00:00Z',
            'properties': {'stato_pratica': 'EVASA'}}
    if placement == 'tombstone':
        item['op'] = 'DELETE'
        del item['properties']
    if placement == 'revision':
        item['revision'] = {'cf_impresa': 'FITT-CF-123456'}
    else:
        target = item['properties'] if placement == 'properties' else item
        target['cf_impresa'] = 'FITT-CF-123456'
    reply = fx.Reply.json({**fx.items('scia_vicinato', mode=mode), 'items': [item]})

    with pytest.raises(sa.SourceFailure) as caught:
        fetch(lambda query: reply, {'fields': ['stato_pratica']}, mode=mode)

    assert caught.value.status == 502 and caught.value.body() == b'{"code":"SOURCE_RESPONSE_INVALID"}'
    assert caught.value.log == 'PROJECTION_MISMATCH'
    assert len(requests) == 1


def suap_position(mode, **selection):
    # Match the vertical mock's signed position wire format. The fixture owns its signing key.
    payload = json.dumps({'Epoch': fx.EPOCH, 'Collection': 'scia_vicinato', 'Mode': mode,
                          'Low': 0, 'High': 2, 'FirstUnread': 0, 'Last': None, 'Tail': False,
                          'Poll': 0, 'Limit': 100, 'Since': '0001-01-01T00:00:00Z',
                          'At': '2026-11-24T11:00:00Z', 'After': '', 'MaxLateness': 'PT10M',
                          **selection}, separators=(',', ':')).encode()
    signature = hmac.digest(b'fictitious-vertical-key', payload, 'sha256')
    return '.'.join(base64.urlsafe_b64encode(part).rstrip(b'=').decode() for part in (payload, signature))


@pytest.mark.parametrize('mode,position_key', [('CURSOR', 'cursor'), ('WATERMARK', 'cursor'), ('SNAPSHOT', 'page')])
@pytest.mark.parametrize('parameter,token_selection,approved', [
    ('status', {'Status': 'EVASA'}, ['EVASA']),
    ('fields', {'Fields': ['stato_pratica']}, ['stato_pratica']),
])
def test_suap_removed_selection_refuses_old_position_and_allows_restart(
        suap_fetch, mode, position_key, parameter, token_selection, approved):
    fetch, requests = suap_fetch
    old_position = suap_position(mode, **token_selection)
    advanced_position = suap_position(mode, Low=2, High=3, **token_selection)
    restart_position = suap_position(mode)
    items = fx.items('scia_vicinato', mode=mode)['items']
    for item, state in zip(items, ('EVASA', 'RIESAME')):
        item['properties'] = {'stato_pratica': state, 'cf_impresa': 'FITT-CF-123456'}

    def source(query):
        position = query.get(position_key, [None])[0]
        inherited = approved if position == old_position else []
        selection = query.get(parameter, inherited)
        if position and selection != inherited:
            return fx.Reply.json({'code': 'INVALID_POSITION'}, status=400)
        visible = items
        if parameter == 'status' and selection:
            visible = [item for item in visible if item['properties']['stato_pratica'] in selection]
        if parameter == 'fields' and selection:
            visible = [{**item, 'properties': {'stato_pratica': item['properties']['stato_pratica']}}
                       for item in visible]
        next_position = restart_position
        if selection:
            next_position = old_position if position is None else advanced_position
        return fx.Reply.json({**fx.items('scia_vicinato', mode=mode), 'items': visible, 'next': next_position})

    initial = {'changedSince': '2026-11-24T00:00:00Z'} if mode == 'WATERMARK' else {}
    filtered = json.loads(fetch(source, {parameter: approved}, mode=mode, **initial).body)
    assert filtered['items'] != items
    position = {position_key: filtered['next']}
    continued = json.loads(fetch(source, {parameter: approved}, mode=mode, **position).body)
    assert continued['items'] == filtered['items'] and continued['next'] == advanced_position

    with pytest.raises(sa.SourceFailure) as caught:
        fetch(source, {}, mode=mode, **position)
    assert caught.value.status == 422 and caught.value.body() == (
        b'{"code":"SOURCE_REQUEST_REJECTED","reason":"INVALID_POSITION"}')
    assert len(requests) == 2

    restarted = json.loads(fetch(source, {}, mode=mode, **initial).body)
    assert restarted['items'] == items
    continued = fetch(source, {}, mode=mode, **{position_key: restarted['next']})
    assert json.loads(continued.body)['items'] == items
    assert all(parameter not in parse_qs(urlsplit(path).query, keep_blank_values=True) for path in requests[2:])


@pytest.mark.parametrize('selection', [
    {'fields': []}, {'fields': ['stato_pratica', '']}, {'fields': ['id,stato_pratica']},
    {'fields': ['stato pratica']}, {'fields': ['\ud800']}, {'status': None},
    {'status': 'EVASA'}, {'status': ['EVASA', 1]}, {'status': ['EVASA\n']},
])
def test_invalid_approved_selection_denies_items_before_transport(env, selection):
    env.write_publications(publications=[publication_row('scia_vicinato', **selection)])
    assert env.failure(items_parameters(collection='scia_vicinato')).status == 403
    assert env.network.lookups == [] and env.vertical.requests == []


def test_suap_approved_selection_on_snapshot_pages_and_delta(env):
    collection = 'scia_vicinato'
    row = publication_row(collection, fields=['superficie_vendita_mq', 'stato_pratica', 'stato_pratica'],
                          status=['EVASA'])
    env.write_publications(publications=[row])
    closed = {'id': 'SCIA-FITTIZIA-1', 'op': 'UPSERT', 'revision': 1, 'changedAt': '2026-11-24T11:00:00Z',
              'properties': {'stato_pratica': 'EVASA', 'superficie_vendita_mq': 81, 'cf_impresa': 'FITT-CF-123456'}}
    second = {**closed, 'id': 'SCIA-FITTIZIA-2'}
    reopened = {**closed, 'revision': 2, 'changedAt': '2026-11-24T11:10:00Z',
                'properties': {**closed['properties'], 'stato_pratica': 'RIESAME'}}
    deleted = {key: value for key, value in second.items() if key != 'properties'}
    deleted.update(op='DELETE', revision=2, changedAt='2026-11-24T11:15:00Z')
    snapshot = {**fx.items(collection, mode='SNAPSHOT'), 'snapshotId': 'snapshot-1'}
    delta = fx.items(collection)
    pages = [
        {**snapshot, 'items': [closed], 'hasMore': True, 'snapshotComplete': False, 'next': 'page+1/='},
        {**snapshot, 'items': [second], 'snapshotComplete': True, 'next': None, 'resume': {'cursor': 'resume+1/='}},
        {**delta, 'items': [reopened], 'hasMore': True, 'next': 'delta+1/='},
        {**delta, 'items': [deleted], 'next': 'poll+1/='},
    ]
    replies = []

    def source(path):
        page = pages[len(env.vertical.requests) - 1]
        item, = page['items']
        fields = parse_qs(urlsplit(path).query).get('fields')
        if fields and item['op'] == 'UPSERT':
            names = fields[0].split(',')
            item = {**item, 'properties': {key: value for key, value in item['properties'].items() if key in names}}
        reply = fx.Reply.json({**page, 'items': [item]})
        replies.append(reply)
        return reply

    env.vertical.plan = source

    def fetch(mode, **position):
        response = env.call(items_parameters(collection=collection, mode=mode, limit=1, **position))
        assert response.status == 200 and response.body == replies[-1].body
        page = json.loads(response.body)
        item, = page['items']
        if item['op'] == 'UPSERT':
            assert set(item['properties']) == {'stato_pratica', 'superficie_vendita_mq'}
        else:
            assert item == deleted
        return page

    first = fetch('SNAPSHOT')
    # Renew the lease with the same sets, in a different order.
    env.write_publications(publications=[{**row, 'fields': ['stato_pratica', 'superficie_vendita_mq']}])
    last = fetch('SNAPSHOT', page=first['next'])
    changes = fetch('CURSOR', cursor=last['resume']['cursor'])
    fetch('CURSOR', cursor=changes['next'])
    base = '/collections/scia_vicinato/items?mode='
    approved = '&fields=stato_pratica%2Csuperficie_vendita_mq&status=EVASA'
    assert [r['path'] for r in env.vertical.requests] == [
        base + 'SNAPSHOT&limit=1' + approved,
        base + 'SNAPSHOT&limit=1&page=page%2B1%2F%3D' + approved,
        base + 'CURSOR&limit=1&cursor=resume%2B1%2F%3D' + approved,
        base + 'CURSOR&limit=1&cursor=delta%2B1%2F%3D' + approved,
    ]


@pytest.mark.parametrize('selection,expected_query', [
    ({'fields': ['id']}, '&fields=id'),
    ({'status': ['RIESAME', 'EVASA']}, '&status=EVASA%2CRIESAME'),
])
def test_approved_selection_is_repeated_on_every_watermark_poll(env, selection, expected_query):
    collection = 'scia_vicinato'
    env.write_publications(publications=[publication_row(collection, **selection)])
    env.vertical.plan = lambda path: fx.Reply.json(fx.items(collection, mode='WATERMARK', count=0))
    for day in (24, 25):
        env.call(items_parameters(collection=collection, mode='WATERMARK', changedSince=f'2026-11-{day}T00:00:00Z'))
    env.call(items_parameters(collection=collection, mode='WATERMARK', cursor='next'))
    base = '/collections/scia_vicinato/items?mode=WATERMARK&limit=100'
    assert [r['path'] for r in env.vertical.requests] == [
        base + '&changedSince=2026-11-24T00%3A00%3A00Z' + expected_query,
        base + '&changedSince=2026-11-25T00%3A00%3A00Z' + expected_query,
        base + '&cursor=next' + expected_query,
    ]


@pytest.mark.parametrize('reason', ['INVALID_POSITION', 'INVALID_FIELDS'])
def test_selection_error_from_vertical_is_permanent_without_unfiltered_retry(env, reason):
    collection = 'scia_vicinato'
    env.write_publications(publications=[publication_row(collection, fields=['stato_pratica'], status=['EVASA'])])
    env.vertical.plan = lambda path: fx.Reply.json({'code': reason, 'schemaVersion': fx.EDICOLE}, status=400)
    error = env.failure(items_parameters(collection=collection, cursor='prior-selection'))
    assert (error.status, error.code, error.reason, error.retry_after) == (422, 'SOURCE_REQUEST_REJECTED', reason, None)
    assert [r['path'] for r in env.vertical.requests] == [
        '/collections/scia_vicinato/items?mode=CURSOR&limit=100&cursor=prior-selection&fields=stato_pratica&status=EVASA',
    ]


def test_projection_violation_is_not_forwarded(env):
    env.write_publications(publications=[publication_row('edicole', fields=['id'])])
    # The fixture ignores the query and still returns its full set of properties.
    assert env.failure(items_parameters()).body() == b'{"code":"SOURCE_RESPONSE_INVALID"}'


def test_selection_change_with_same_publication_id_fences_response(env):
    env.write_publications(publications=[publication_row('edicole', fields=['id', 'nome'])])

    def change_selection(path):
        env.write_publications(publications=[publication_row('edicole', fields=['id'])])
        return fx.default_reply(path)

    env.vertical.plan = change_selection
    assert env.failure(items_parameters()).log == 'SOURCE_BINDING_NOT_ALLOWED_PUBLICATION_CHANGED'


def test_legacy_publications_without_selection_keep_query_and_bytes(env):
    env.write_publications(publications=[publication_row('edicole'), publication_row('cantieri'),
                                         publication_row('scia_vicinato', fields=['stato_pratica'], status=['EVASA'])])
    for collection in ('edicole', 'cantieri'):
        path = f'/collections/{collection}/items?mode=SNAPSHOT&limit=100'
        assert env.call(items_parameters(collection=collection, mode='SNAPSHOT')).body == fx.default_reply(path).body
        assert env.vertical.requests[-1]['path'] == path


def test_watermark_and_snapshot_queries_follow_the_closed_templates(env):
    env.call({'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'WATERMARK',
              'changedSince': '2026-11-24T22:05:00.123456789Z', 'afterId': 'E 0/1?à'})
    env.call({'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'WATERMARK', 'cursor': 'abc.def'})
    env.call({'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'SNAPSHOT', 'page': 'p-1', 'limit': 1000})
    env.call({'resource': 'ITEMS', 'collection': 'edicole'})
    assert [r['path'] for r in env.vertical.requests] == [
        '/collections/edicole/items?mode=WATERMARK&changedSince=2026-11-24T22%3A05%3A00.123456789Z'
        '&afterId=E%200%2F1%3F%C3%A0',
        '/collections/edicole/items?mode=WATERMARK&cursor=abc.def',
        '/collections/edicole/items?mode=SNAPSHOT&limit=1000&page=p-1',
        '/collections/edicole/items',
    ]


def test_restricted_binding_filters_catalog_and_recomputes_digest(env):
    result = env.call({'resource': 'COLLECTIONS'}, RESTRICTED)
    document = json.loads(result.body)
    assert [c['collection'] for c in document['collections']] == ['edicole']
    expected = hashlib.sha256(b'[["edicole","' + fx.EDICOLE.encode() + b'"]]').hexdigest()
    assert document['schemaVersion'] == expected == result.headers['X-Ouf-Source-Schema-Version']
    assert result.headers['X-Ouf-Catalog-Filtered'] == 'true'
    assert document['epoch'] == fx.EPOCH
    assert env.failure({'resource': 'SCHEMA', 'collection': 'musei'}, RESTRICTED).code == 'SOURCE_BINDING_NOT_ALLOWED'


def test_catalog_digest_matches_the_mock_rule_for_the_full_catalog():
    pairs = [['musei', fx.MUSEI], ['edicole', fx.EDICOLE]]
    assert sa.catalog_digest(pairs) == fx.catalog()['schemaVersion']


# --- SSRF and grammar: refused before any connection -----------------------------------

SSRF_VECTORS = [
    ('dot-dot collection', {'resource': 'SCHEMA', 'collection': '../admin'}),
    ('encoded slash', {'resource': 'SCHEMA', 'collection': 'edicole%2F..%2Fadmin'}),
    ('admin path', {'resource': 'SCHEMA', 'collection': '/admin'}),
    ('admin segment', {'resource': 'ITEMS', 'collection': 'admin/expected'}),
    ('host in collection', {'resource': 'SCHEMA', 'collection': 'evil.example.invalid'}),
    ('uppercase collection', {'resource': 'SCHEMA', 'collection': 'Edicole'}),
    ('unknown resource', {'resource': 'ADMIN'}),
    ('free path', {'resource': 'ITEMS', 'collection': 'edicole', 'path': '/admin/reset'}),
    ('free url', {'resource': 'COLLECTIONS', 'url': 'https://evil.example.invalid/'}),
    ('caller headers', {'resource': 'COLLECTIONS', 'headers': {'Authorization': 'Bearer x'}}),
    ('crlf in token', items_parameters(cursor='abc\r\nX-Injected: 1')),
    ('url in token', items_parameters(cursor='https://evil.example.invalid/x')),
    ('query delimiter in token', items_parameters(cursor='a&admin=1')),
    ('percent in token', items_parameters(cursor='a%2Fadmin')),
    ('fragment in token', items_parameters(cursor='a#b')),
    ('space in token', items_parameters(cursor='a b')),
    ('control in afterId', {'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'WATERMARK',
                            'changedSince': '2026-11-24T22:05:00Z', 'afterId': 'E\u0000'}),
    ('afterId without changedSince', {'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'WATERMARK',
                                      'cursor': 'a', 'afterId': 'E'}),
    ('watermark both positions', {'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'WATERMARK',
                                  'cursor': 'a', 'changedSince': '2026-11-24T22:05:00Z'}),
    ('watermark no position', {'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'WATERMARK'}),
    ('bad changedSince', {'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'WATERMARK',
                          'changedSince': '24/11/2026'}),
    ('cursor in snapshot', {'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'SNAPSHOT', 'cursor': 'a'}),
    ('page in cursor', items_parameters(page='p')),
    ('caller fields', items_parameters(fields=['id'])),
    ('caller status', items_parameters(status=['EVASA'])),
    ('position without mode', {'resource': 'ITEMS', 'collection': 'edicole', 'cursor': 'a'}),
    ('null mode', {'resource': 'ITEMS', 'collection': 'edicole', 'mode': None}),
    ('limit zero', items_parameters(limit=0)),
    ('limit over', items_parameters(limit=1001)),
    ('limit text', items_parameters(limit='100')),
    ('limit bool', items_parameters(limit=True)),
    ('collection on catalog', {'resource': 'COLLECTIONS', 'collection': 'edicole'}),
    ('mode on schema', {'resource': 'SCHEMA', 'collection': 'edicole', 'mode': 'CURSOR'}),
    # Review 61f-a: wrong JSON types are grammar errors (400), never a transient adapter failure.
    ('resource list', {'resource': ['ITEMS']}),
    ('resource object', {'resource': {'ITEMS': True}}),
    ('mode list', {'resource': 'ITEMS', 'collection': 'edicole', 'mode': ['CURSOR']}),
    ('lone surrogate in afterId', {'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'WATERMARK',
                                   'changedSince': '2026-11-24T22:05:00Z', 'afterId': '\ud800'}),
]


@pytest.mark.parametrize('name,parameters', SSRF_VECTORS, ids=[v[0] for v in SSRF_VECTORS])
def test_grammar_vectors_are_refused_before_any_connection(env, name, parameters):
    failure = env.failure(parameters)
    assert failure.code == 'SOURCE_REQUEST_INVALID' and failure.status == 400
    assert env.vertical.requests == [] and env.network.lookups == [] and env.network.connections == []


@pytest.mark.parametrize('ref', ['gateway://sources/../admin', 'https://evil.example.invalid/', 'gateway://sources/',
                                 'gateway://sources/vertical-lab/admin', 'gateway://sources/Vertical'])
def test_binding_reference_vectors_are_refused(env, ref):
    assert env.failure({'resource': 'COLLECTIONS'}, ref).code == 'SOURCE_REQUEST_INVALID'
    assert env.vertical.requests == [] and env.network.lookups == []


@pytest.mark.parametrize('body', [
    b'{"bindingRef":"gateway://sources/vertical-lab","parameters":{"resource":"COLLECTIONS"}}',
    b'{"bindingRef":"gateway://sources/vertical-lab","parameters":{"resource":"COLLECTIONS"},"correlationId":"a",'
    b'"bindingRef":"gateway://sources/other"}',
    b'{"bindingRef":"gateway://sources/vertical-lab","parameters":{"resource":"ITEMS","collection":"edicole",'
    b'"limit":1.0},"correlationId":"a"}',
    b'{"bindingRef":"gateway://sources/vertical-lab","parameters":{"resource":"COLLECTIONS"},"correlationId":"a\\nb"}',
    b'[]', b'not json', b'{"bindingRef":"gateway://sources/vertical-lab","parameters":{"resource":"COLLECTIONS"},'
                       b'"correlationId":"a","target":"https://evil.example.invalid"}',
])
def test_malformed_bodies_are_refused(env, body):
    assert env.failure(None, body=body).code == 'SOURCE_REQUEST_INVALID'
    assert env.vertical.requests == []


def test_deeply_nested_json_is_malformed_input_not_an_adapter_failure():
    with pytest.raises(ValueError, match='JSON_TOO_DEEP'):
        sa.strict_json(b'[' * 100000 + b']' * 100000)


def test_tokens_are_opaque_query_values_that_never_change_path_or_host(env):
    env.call(items_parameters(cursor='../../admin/reset'))
    env.call(items_parameters(cursor='evil.example.invalid'))
    paths = [r['path'] for r in env.vertical.requests]
    assert paths == ['/collections/edicole/items?mode=CURSOR&limit=100&cursor=..%2F..%2Fadmin%2Freset',
                     '/collections/edicole/items?mode=CURSOR&limit=100&cursor=evil.example.invalid']
    assert env.network.lookups == [(fx.HOST, fx.PORT)] * 2


@pytest.mark.parametrize('answers,log', [
    (['203.0.113.7'], 'EGRESS_DNS_REBINDING_OR_CIDR_MISMATCH'),
    (['192.0.2.10', '198.51.100.9'], 'EGRESS_DNS_REBINDING_OR_CIDR_MISMATCH'),
    (['127.0.0.1'], 'EGRESS_FORBIDDEN_ADDRESS_CLASS'),
    (['169.254.169.254'], 'EGRESS_FORBIDDEN_ADDRESS_CLASS'),
    ([], 'EGRESS_DNS_RESOLUTION_EMPTY'),
    (['::1'], 'EGRESS_FORBIDDEN_ADDRESS_CLASS'),
    (['::ffff:127.0.0.1'], 'EGRESS_FORBIDDEN_ADDRESS_CLASS'),
    (['fe80::1'], 'EGRESS_FORBIDDEN_ADDRESS_CLASS'),
])
def test_dns_answers_outside_the_binding_networks_never_connect(env, answers, log):
    env.network.answers = {fx.HOST: answers}
    failure = env.failure({'resource': 'COLLECTIONS'})
    assert failure.code == 'SOURCE_UNAVAILABLE' and failure.log == log
    assert env.network.connections == [] and env.vertical.requests == []


def test_ipv4_mapped_answer_of_an_allowed_address_never_connects(env):
    # An IPv6 form of an approved IPv4 address is outside the IPv4 networks of the binding.
    env.network.answers = {fx.HOST: ['::ffff:' + fx.ADDRESS]}
    failure = env.failure({'resource': 'COLLECTIONS'})
    assert failure.code == 'SOURCE_UNAVAILABLE' and failure.log.startswith('EGRESS_')
    assert env.network.connections == [] and env.vertical.requests == []


def test_tls_name_is_verified_even_with_the_trusted_ca(env):
    # Same trusted CA, but the registered host differs from the certificate name.
    other = 'other.example.invalid'
    env.write_registry(registry(binding(origin='https://%s:%d' % (other, fx.PORT))))
    env.network.answers = {other: [fx.ADDRESS]}
    failure = env.failure({'resource': 'COLLECTIONS'})
    assert failure.code == 'SOURCE_UNAVAILABLE' and failure.log == 'TLS_REJECTED'
    assert env.network.connections == [(other, fx.PORT, fx.ADDRESS)] and env.vertical.requests == []


def test_tls_name_verification_and_trust_anchor_are_enforced(env, tmp_path):
    other = tmp_path / 'other-pki'
    other.mkdir()
    ca, _, _ = fx.make_pki(other, 'other.example.invalid')
    (tmp_path / 'trust' / 'vertical-ca').write_bytes(ca.read_bytes())
    failure = env.failure({'resource': 'COLLECTIONS'})
    assert failure.code == 'SOURCE_UNAVAILABLE' and failure.log == 'TLS_REJECTED'
    assert env.vertical.requests == []


# --- admission ----------------------------------------------------------------------------

def test_not_allowed_is_identical_for_unknown_inactive_foreign_and_out_of_scope(env, monkeypatch):
    env.write_registry(registry(binding(), binding('gateway://sources/vertical-off', status='INACTIVE'),
                                binding(RESTRICTED, collections=['edicole'])))
    reads = []
    original = sa.AdapterConfiguration.credential
    monkeypatch.setattr(sa.AdapterConfiguration, 'credential', lambda self, b: reads.append(b) or original(self, b))
    answers = [
        env.failure({'resource': 'COLLECTIONS'}, 'gateway://sources/vertical-unknown'),
        env.failure({'resource': 'COLLECTIONS'}, 'gateway://sources/vertical-off'),
        env.failure({'resource': 'COLLECTIONS'}, tenant='tenant-b'),
        env.failure({'resource': 'ITEMS', 'collection': 'musei'}, RESTRICTED),
        env.failure(items_parameters(), role='ONBOARDING'),
    ]
    assert {(a.status, a.body()) for a in answers} == {(403, b'{"code":"SOURCE_BINDING_NOT_ALLOWED"}')}
    assert reads == [] and env.vertical.requests == [] and env.network.lookups == []


@pytest.mark.parametrize('case', ['missing', 'double', 'signature', 'expired', 'long', 'purpose', 'body', 'actor',
                                  'workload', 'scope', 'audience', 'installation', 'bearer'])
def test_receipt_failures_stop_before_grammar_and_transport(env, case):
    body = env.body({'resource': 'COLLECTIONS'})
    now = int(time.time())
    if case == 'missing':
        headers = env.headers(body)
        del headers[sa.HEADER]
    elif case == 'double':
        headers = env.headers(body)
        headers[sa.HEADER] = headers[sa.HEADER]
    elif case == 'signature':
        good = env.headers(body)[sa.HEADER]
        headers = env.headers(body, receipt=good[:-1] + ('0' if good[-1] != '0' else '1'))
    elif case == 'bearer':
        headers = env.headers(body, extra=[('Authorization', 'Bearer caller-token')])
    else:
        claims = {'expired': {'iat': now - 60, 'exp': now - 30}, 'long': {'iat': now, 'exp': now + 31},
                  'purpose': {'purpose': 'ouf-semantic-provider-owner-v1'},
                  'body': {'requestHash': sa.request_hash('POST', PATH, body + b' ')},
                  'actor': {'actor': 'HUMAN'}, 'workload': {'workload': 'ouf-mcp-server'},
                  'scope': {'scope': 'ouf.semantic.read'}, 'audience': {'audience': 'other'},
                  'installation': {'installation': 'other-installation'}}[case]
        headers = env.headers(body, claims=claims)
    failure = env.failure(None, body=body, headers=headers)
    assert failure.code == 'SOURCE_ADMISSION_DENIED' and failure.status == 403
    assert env.vertical.requests == [] and env.network.lookups == []


def test_semantic_provider_receipt_cannot_be_replayed_here(env):
    body = env.body({'resource': 'COLLECTIONS'})
    import base64, hmac
    head = env.headers(body)[sa.HEADER].split('.')[0]
    claims = json.loads(base64.urlsafe_b64decode(head + '=' * (-len(head) % 4)))
    encoded = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')
    other = encoded + '.' + hmac.new(KEY.encode(), ('ouf-semantic-provider-owner-v1.' + encoded).encode(),
                                     hashlib.sha256).hexdigest()
    assert env.failure(None, body=body, headers=env.headers(body, receipt=other)).code == 'SOURCE_ADMISSION_DENIED'


# --- error table (ouf.source-api.v1 section 2.2) -----------------------------------------

def error(status, code, version=fx.EDICOLE, headers=(), **fields):
    return fx.Reply.json({'code': code, 'message': 'fixed', 'schemaVersion': version, **fields}, status=status,
                         headers=list(headers))


@pytest.mark.parametrize('reply,expected', [
    (error(410, 'CURSOR_EXPIRED', reason='RETENTION'),
     {'code': 'SOURCE_CURSOR_EXPIRED', 'reason': 'RETENTION', 'schemaVersion': fx.EDICOLE}),
    (error(410, 'CURSOR_EXPIRED', reason='EPOCH_CHANGED', epoch='ffeeddccbbaa99887766554433221100'),
     {'code': 'SOURCE_CURSOR_EXPIRED', 'reason': 'EPOCH_CHANGED', 'schemaVersion': fx.EDICOLE,
      'epoch': 'ffeeddccbbaa99887766554433221100'}),
    (error(429, 'RATE_LIMITED', headers=[('Retry-After', '17')]),
     {'code': 'SOURCE_RATE_LIMITED', 'schemaVersion': fx.EDICOLE, 'retryAfter': 17}),
    (error(429, 'RATE_LIMITED', headers=[('Retry-After', 'Wed, 21 Oct 2026 07:28:00 GMT')]),
     {'code': 'SOURCE_RATE_LIMITED', 'schemaVersion': fx.EDICOLE}),
    (error(503, 'SOURCE_UNAVAILABLE', headers=[('Retry-After', '5')]),
     {'code': 'SOURCE_UNAVAILABLE', 'schemaVersion': fx.EDICOLE, 'retryAfter': 5}),
    (error(503, 'SOURCE_UNAVAILABLE'), {'code': 'SOURCE_UNAVAILABLE', 'schemaVersion': fx.EDICOLE}),
    (fx.Reply.json({'code': 'UNAUTHENTICATED'}, status=401), {'code': 'SOURCE_CREDENTIAL_REJECTED'}),
    (fx.Reply.json({'code': 'FORBIDDEN'}, status=403), {'code': 'SOURCE_CREDENTIAL_REJECTED'}),
    (error(400, 'INVALID_POSITION'),
     {'code': 'SOURCE_REQUEST_REJECTED', 'reason': 'INVALID_POSITION', 'schemaVersion': fx.EDICOLE}),
    (error(404, 'UNKNOWN_COLLECTION'),
     {'code': 'SOURCE_REQUEST_REJECTED', 'reason': 'UNKNOWN_COLLECTION', 'schemaVersion': fx.EDICOLE}),
    # Review 61f-a: an error body over 64 KiB is discarded, the status mapping still applies.
    (error(410, 'CURSOR_EXPIRED', reason='RETENTION', padding='x' * 70000),
     {'code': 'SOURCE_CURSOR_EXPIRED', 'schemaVersion': fx.EDICOLE}),
    (fx.Reply(500, b'boom'), {'code': 'SOURCE_UNAVAILABLE'}),
    (fx.Reply(302, b'', [('Location', 'https://evil.example.invalid/admin')]), {'code': 'SOURCE_RESPONSE_INVALID'}),
])
def test_source_errors_map_to_the_typed_table(env, reply, expected):
    env.vertical.plan = lambda path: reply
    failure = env.failure(items_parameters(cursor='a'))
    assert json.loads(failure.body()) == expected
    assert failure.status == sa.SourceFailure.STATUS[expected['code']]
    assert len(env.vertical.requests) == 1  # one attempt, redirects never followed
    if 'retryAfter' in expected:
        assert failure.headers() == {'Retry-After': str(expected['retryAfter'])}


def test_deadline_bounds_a_slow_source(env):
    env.vertical.plan = lambda path: fx.Reply.json(fx.items(), delay=3.5)
    started = time.monotonic()
    failure = env.failure(items_parameters())
    assert failure.code == 'SOURCE_UNAVAILABLE' and failure.log == 'DEADLINE_EXCEEDED'
    assert time.monotonic() - started < 3.0  # binding timeout PT2S covers DNS, TLS and body


@pytest.mark.parametrize('mode', ['normal', 'chunked'])
def test_page_at_the_limit_passes_and_limit_plus_one_fails_without_partial_body(env, mode):
    envelope = fx.items(count=0)
    base = json.dumps(envelope, separators=(',', ':')).encode()
    limit = 65536
    padded = dict(envelope, padding='x' * (limit - len(base) - len(',"padding":""')))
    body = json.dumps(padded, separators=(',', ':')).encode()
    assert len(body) == limit
    headers = [('Content-Type', 'application/json'), ('X-Schema-Version', fx.EDICOLE)]
    env.vertical.plan = lambda path: fx.Reply(200, body, headers, mode=mode)
    assert env.call(items_parameters()).body == body
    over = json.dumps(dict(padded, padding=padded['padding'] + 'y'), separators=(',', ':')).encode()
    env.vertical.plan = lambda path: fx.Reply(200, over, headers, mode=mode)
    failure = env.failure(items_parameters())
    assert failure.code == 'SOURCE_RESPONSE_TOO_LARGE' and failure.status == 502
    assert failure.body() == b'{"code":"SOURCE_RESPONSE_TOO_LARGE"}'


@pytest.mark.parametrize('mode,log', [('incomplete', 'RESPONSE_INCOMPLETE'), ('chunked-incomplete', 'TRANSPORT_FAILED')])
def test_incomplete_response_is_unavailable(env, mode, log):
    env.vertical.plan = lambda path: fx.Reply.json(fx.items(), mode=mode)
    failure = env.failure(items_parameters())
    assert failure.code == 'SOURCE_UNAVAILABLE' and failure.log == log
    assert failure.body() == b'{"code":"SOURCE_UNAVAILABLE"}'


@pytest.mark.parametrize('reply,log', [
    (fx.Reply(200, json.dumps(fx.items()).encode(), [('Content-Type', 'application/json')]), None),
    (fx.Reply(200, json.dumps({k: v for k, v in fx.items().items() if k != 'schemaVersion'}).encode(),
              [('Content-Type', 'application/json')]), 'SCHEMA_VERSION_REJECTED'),
    (fx.Reply.json(fx.items(), version='d' * 64), 'SCHEMA_VERSION_REJECTED'),
    (fx.Reply(200, json.dumps(fx.items()).encode(), [('Content-Type', 'text/html')]), 'MEDIA_REJECTED'),
    (fx.Reply(200, b'{"schemaVersion":"' + fx.EDICOLE.encode() + b'","schemaVersion":"x"}',
              [('Content-Type', 'application/json')]), 'JSON_REJECTED'),
    (fx.Reply.json(fx.items(collection='musei')), 'COLLECTION_MISMATCH'),
    (fx.Reply.json(dict(fx.items(), epoch='bad epoch')), 'EPOCH_REJECTED'),
    (fx.Reply(200, json.dumps(fx.items()).encode(), [('Content-Type', 'application/json'),
                                                     ('Content-Encoding', 'gzip')]), 'ENCODING_REJECTED'),
])
def test_success_responses_must_declare_a_consistent_schema_version(env, reply, log):
    env.vertical.plan = lambda path: reply
    if log is None:
        assert env.call(items_parameters()).headers['X-Ouf-Source-Schema-Version'] == fx.EDICOLE
        return
    failure = env.failure(items_parameters())
    assert failure.code == 'SOURCE_RESPONSE_INVALID' and failure.log == log


# --- limits -------------------------------------------------------------------------------

def test_rate_store_startup_authentication_with_pinned_psycopg(env):
    import psycopg

    assert psycopg.__version__ == '3.2.13'
    startup_errors = []
    with socket.socket() as listener:
        host = '127.0.0.1'
        listener.bind((host, 0))
        listener.listen()
        listener.settimeout(6)
        port = listener.getsockname()[1]

        def reject():
            client, _ = listener.accept()
            with client, client.makefile('rb') as startup:
                client.settimeout(3)
                size = int.from_bytes(startup.read(4), 'big')
                assert startup.read(size - 4).startswith(b'\x00\x03')
                fields = (b'SFATAL\x00VFATAL\x00C28P01\x00MAutenticazione rifiutata\x00'
                          b'Fauth.c\x00Rauth_failed\x00\x00')
                client.sendall(b'E' + (len(fields) + 4).to_bytes(4, 'big') + fields)

        def connector(**options):
            try:
                return psycopg.connect(host=host, hostaddr=host, port=port, dbname='fixture', user='fixture',
                                       sslmode='disable', gssencmode='disable', **options)
            except psycopg.OperationalError as error:
                startup_errors.append(error)
                raise

        rates = sa.PostgresBindingRates(ADMISSION.installation, connector)
        env.limiter = sa.BindingLimiter(env.config.state_directory, rates.charge)
        with ThreadPoolExecutor(max_workers=1) as pool:
            server = pool.submit(reject)
            failure = env.failure({'resource': 'COLLECTIONS'})
            server.result()
        listener.setblocking(False)
        with pytest.raises(BlockingIOError):
            listener.accept()

    error, = startup_errors
    sqlstate, diagnostic_sqlstate, routine = error.sqlstate, error.diag.sqlstate, error.diag.source_function
    assert sqlstate in (None, '28P01') and diagnostic_sqlstate in (None, '28P01')
    assert routine in (None, 'auth_failed')
    if sqlstate or diagnostic_sqlstate or routine:
        assert failure.status == 403 and failure.code == 'SOURCE_ADMISSION_DENIED'
        classification = 'authentication denial (403 SOURCE_ADMISSION_DENIED)'
    else:
        assert failure.status == 503 and failure.code == 'SOURCE_UNAVAILABLE'
        classification = 'indeterminate (503 SOURCE_UNAVAILABLE)'
    assert failure.headers() == {}
    assert env.network.lookups == [] and env.vertical.requests == []
    print(f'psycopg {psycopg.__version__}, libpq {psycopg.pq.version()}: '
          f'SQLSTATE={sqlstate!r}, diagnostic SQLSTATE={diagnostic_sqlstate!r}, routine={routine!r}, {classification}')


@pytest.mark.parametrize('error_state, diagnostic_state, routine, status, code', [
    ('28P01', None, None, 403, 'SOURCE_ADMISSION_DENIED'),
    (None, b'28000', None, 403, 'SOURCE_ADMISSION_DENIED'),
    (None, None, b'auth_failed', 403, 'SOURCE_ADMISSION_DENIED'),
    (None, None, None, 503, 'SOURCE_UNAVAILABLE'),
    ('53300', b'53300', None, 503, 'SOURCE_UNAVAILABLE'),
])
def test_rate_store_classifies_structured_errors(env, error_state, diagnostic_state, routine, status, code):
    from psycopg import OperationalError
    from psycopg.pq import DiagnosticField

    # An authentication-looking message alone is deliberately insufficient.
    error = OperationalError('FATAL: password authentication failed for user "fixture"', info={
        DiagnosticField.SQLSTATE: diagnostic_state,
        DiagnosticField.SOURCE_FUNCTION: routine,
    })
    error.sqlstate = error_state

    def connector(**options):
        raise error

    rates = sa.PostgresBindingRates(ADMISSION.installation, connector)
    env.limiter = sa.BindingLimiter(env.config.state_directory, rates.charge)

    failure = env.failure({'resource': 'COLLECTIONS'})

    assert failure.status == status
    assert json.loads(failure.body()) == {'code': code}
    assert failure.headers() == {}
    assert env.network.lookups == [] and env.vertical.requests == []


def test_shared_rate_limit_across_replicas_and_restart(env):
    from psycopg import OperationalError, connect

    dsn = os.environ.get('OUF_SOURCE_API_TEST_RATE_DSN')
    if not dsn:
        pytest.skip('requires a disposable PostgreSQL database')
    with connect(dsn, autocommit=True) as conn:
        conn.execute((ROOT / 'ops' / 'source-api-rate-quota.sql').read_text(encoding='utf-8'))
    installation = str(uuid.uuid4())
    env.write_registry(registry(binding(limits={'maxPageBytes': 65536, 'timeout': 'PT2S',
                                                'maxRequestsPerMinute': 1, 'maxConcurrency': 1}), binding(RESTRICTED)))
    _, bindings = env.config.registry()
    first_state = env.config.state_directory
    second_state = env.tmp / 'replica-state'
    second_state.mkdir(mode=0o700)
    charge = partial(connect, dsn)

    def replica(state, connector=charge):
        return sa.BindingLimiter(state, sa.PostgresBindingRates(installation, connector).charge)

    ready = threading.Barrier(2, timeout=5)

    def attempt(state):
        limiter = replica(state)
        ready.wait()
        try:
            with limiter.admit(bindings[REF]):
                return 200
        except sa.SourceFailure as failure:
            assert failure.code == 'SOURCE_RATE_LIMITED' and 1 <= failure.retry_after <= 60
            return failure.status

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, (first_state, second_state))) == [200, 429]

    env.limiter = replica(second_state)
    assert env.failure({'resource': 'COLLECTIONS'}).status == 429
    assert env.vertical.requests == []
    env.call({'resource': 'COLLECTIONS'}, RESTRICTED)

    def unavailable(**options):
        raise OperationalError('fixture outage')

    env.limiter = replica(first_state, unavailable)
    assert env.failure({'resource': 'COLLECTIONS'}).log == 'BINDING_RATE_STORE_UNAVAILABLE'
    assert len(env.vertical.requests) == 1
    key = hashlib.sha256(f'{installation}\n{REF}'.encode()).hexdigest()
    with connect(dsn) as conn:
        conn.execute("UPDATE ouf_source_api.binding_rate SET calls = ARRAY[clock_timestamp() - interval '3 hours'] "
                     "WHERE binding_key = %s", (key,))
    env.limiter = replica(first_state)
    env.call({'resource': 'COLLECTIONS'})
    assert len(env.vertical.requests) == 2


def test_concurrency_limit_is_shared_across_workers(env):
    env.write_registry(registry(binding(limits={'maxPageBytes': 65536, 'timeout': 'PT2S',
                                                'maxRequestsPerMinute': 600, 'maxConcurrency': 2})))
    key = hashlib.sha256(REF.encode()).hexdigest()[:32]
    held = []
    for index in range(2):  # another forked worker holds both slots
        fd = os.open(os.path.join(env.config.state_directory, key + '.slot' + str(index)), os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        held.append(fd)
    failure = env.failure({'resource': 'COLLECTIONS'})
    assert failure.code == 'SOURCE_UNAVAILABLE' and failure.retry_after == 1 and env.vertical.requests == []
    os.close(held.pop())
    env.call({'resource': 'COLLECTIONS'})
    os.close(held.pop())


def test_registry_rotation_and_revocation_apply_to_the_next_request(env):
    env.call({'resource': 'COLLECTIONS'})
    env.write_registry(registry(binding(status='INACTIVE')))
    assert env.failure({'resource': 'COLLECTIONS'}).code == 'SOURCE_BINDING_NOT_ALLOWED'
    private(env.tmp / 'secrets' / 'vertical-read', 'rotated-bearer-61fa-fedcba9876543210')
    env.write_registry(registry(binding()))
    env.call({'resource': 'COLLECTIONS'})
    assert dict(env.vertical.requests[-1]['headers'])['authorization'] == 'Bearer rotated-bearer-61fa-fedcba9876543210'
    env.write_registry({'schema': 'broken'})
    assert env.failure({'resource': 'COLLECTIONS'}).log == 'REGISTRY_UNAVAILABLE'


@pytest.mark.parametrize('damage', ['mode', 'symlink', 'missing', 'malformed'])
def test_credential_must_be_a_private_custodian_file(env, damage):
    path = env.tmp / 'secrets' / 'vertical-read'
    if damage == 'mode':
        path.chmod(0o640)
    elif damage == 'symlink':
        target = private(env.tmp / 'elsewhere', SENTINEL)
        path.unlink()
        path.symlink_to(target)
    elif damage == 'missing':
        path.unlink()
    else:
        private(path, 'short')
    failure = env.failure({'resource': 'COLLECTIONS'})
    assert failure.code == 'SOURCE_UNAVAILABLE' and failure.log == 'CREDENTIAL_UNAVAILABLE'
    assert env.vertical.requests == [] and env.network.lookups == []


def test_registration_confirmation_requires_the_same_credential_as_fetch(env, monkeypatch):
    config = replace(env.config, registration_endpoints={REF: 'https://catalog.example.invalid'})
    env.write_registry(registry(binding(credentialRef='secret://registration-slot')))
    _, bindings = config.registry()
    args = json.dumps({'bindingRef': REF, 'credentialRef': 'secret://registration-slot'}).encode()
    credential = private(env.tmp / 'secrets' / 'registration-slot', SENTINEL)

    def assert_denied():
        with pytest.raises(sa.SourceFailure, match='SOURCE_BINDING_NOT_ALLOWED'):
            sa.control(config, 'tenant-a', 'confirm', args)
        with pytest.raises(sa.SourceFailure, match='SOURCE_UNAVAILABLE'):
            config.credential(bindings[REF])

    with monkeypatch.context() as different_owner:
        different_owner.setattr(os, 'geteuid', lambda: credential.stat().st_uid + 1)
        # Confirm uses registry custody too. Keep the checked registry snapshot fixed here.
        different_owner.setattr(sa.AdapterConfiguration, 'registry', lambda self: (1, bindings))
        assert_denied()

    alias = credential.with_name('hard-link')
    os.link(credential, alias)
    assert_denied()
    alias.unlink()
    for malformed in ('short', 'Bearer ' + SENTINEL, b'\xff'):
        private(credential, malformed)
        assert_denied()
    private(credential, SENTINEL + '\n')
    assert json.loads(sa.control(config, 'tenant-a', 'confirm', args).body)['status'] == 'ACTIVE'
    assert config.credential(bindings[REF]) == SENTINEL


# --- process boundary: server, logs and secrets -------------------------------------------



@pytest.fixture
def adapter(env, tmp_path):
    (tmp_path / 'adapter-pki').mkdir()
    ca, cert, key = fx.make_pki(tmp_path / 'adapter-pki', 'source-adapter.example.invalid')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    log = tmp_path / 'adapter.log'
    stream = open(log, 'a', buffering=1, encoding='utf-8')
    rate_file = private(tmp_path / 'rate-database', 'host=quota.example.invalid dbname=quota')
    config = replace(env.config, rate_database_file=str(rate_file))
    server = sa.BoundedTLSServer(('127.0.0.1', 0), config, context, 4, log_stream=stream,
                                 resolver=env.network.resolver, connection_factory=env.network.connection_factory,
                                 limiter=env.limiter)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = ssl.create_default_context(cafile=str(ca))

    def request(method, path, body=None, headers=None):
        connection = http.client.HTTPSConnection('source-adapter.example.invalid', server.server_address[1],
                                                 context=client, timeout=10)
        connection.sock = client.wrap_socket(socket.create_connection(('127.0.0.1', server.server_address[1])),
                                             server_hostname='source-adapter.example.invalid')
        connection.request(method, path, body=body, headers=dict(headers.items()) if headers is not None else {})
        response = connection.getresponse()
        value = (response.status, dict(response.getheaders()), response.read())
        connection.close()
        return value

    yield request, log
    server.shutdown()
    server.server_close()
    stream.close()


def test_readiness_checks_live_local_files_over_tls(env, adapter, tmp_path, monkeypatch):
    request, log = adapter
    readiness = '/health/ready'
    check = partial(request, 'GET', readiness)
    rate_file = tmp_path / 'rate-database'
    dsn = rate_file.read_bytes()
    state = Path(env.config.state_directory)

    def unexpected_connection(*args, **kwargs):
        pytest.fail('readiness opened a PostgreSQL connection')

    monkeypatch.setattr('psycopg.connect', unexpected_connection)
    (tmp_path / 'secrets' / 'vertical-read').unlink()
    Path(env.config.active_publications_file).unlink()
    status, _, body = check()
    assert (status, body) == (204, b'')

    env.write_registry({'schema': 'invalid-private-marker'})
    status, _, body = check()
    assert (status, body) == (503, b'')
    Path(env.config.registry_file).unlink()
    status, _, body = check()
    assert (status, body) == (503, b'')
    env.write_registry(registry())

    state.chmod(0o750)
    status, _, body = check()
    assert (status, body) == (503, b'')
    state.chmod(0o700)

    rate_file.unlink()
    status, _, body = check()
    assert (status, body) == (503, b'')
    private(rate_file, 'host=quota.example.invalid dbname=')
    status, _, body = check()
    assert (status, body) == (503, b'')
    private(rate_file, dsn)
    status, _, body = check()
    assert (status, body) == (204, b'')

    assert log.read_text() == ''
    assert list(state.iterdir()) == [] and rate_file.read_bytes() == dsn
    assert env.network.lookups == [] and env.vertical.requests == []
    for path in (readiness + '?probe=1', readiness + '?', '/' + readiness):
        assert request('GET', path)[0] == 400
    assert request('POST', readiness, b'')[0] == 400


def test_forked_server_serves_and_logs_only_code_duration_bytes_and_correlation(env, adapter):
    request, log = adapter
    post = partial(request, 'POST', PATH)
    secret_cursor = 'cursor-value-never-logged'
    reply = fx.Reply.json(fx.items())
    env.vertical.plan = lambda path: reply
    body = env.body(items_parameters(cursor=secret_cursor))
    status, headers, payload = post(body, env.headers(body))
    assert status == 200 and payload == reply.body and headers['X-Ouf-Source-Schema-Version'] == fx.EDICOLE
    plans = [error(410, 'CURSOR_EXPIRED', reason='RETENTION'), fx.Reply.json({'code': 'UNAUTHENTICATED'}, status=401),
             error(429, 'RATE_LIMITED', headers=[('Retry-After', '9')])]
    statuses = []
    for plan in plans:
        env.vertical.plan = lambda path, plan=plan: plan
        statuses.append(post(body, env.headers(body))[0])
    statuses.append(post(body, env.headers(body, tenant='tenant-b'))[0])
    statuses.append(post(b'{}', env.headers(b'{}'))[0])
    assert statuses == [410, 502, 429, 403, 400]
    deadline = time.monotonic() + 5
    while len(log.read_text().splitlines()) < 6 and time.monotonic() < deadline:
        time.sleep(0.05)
    lines = log.read_text().splitlines()
    assert len(lines) == 6
    import re
    for line in lines:
        assert re.fullmatch(r'SOURCE_API_FETCH code=[A-Z0-9_]+ durationMs=[0-9]+ bytes=[0-9]+ correlationId=[A-Za-z0-9._:-]+',
                            line), line
    text = log.read_text()
    for forbidden in (SENTINEL, secret_cursor, fx.HOST, '/collections', 'Bearer', REF):
        assert forbidden not in text


def test_sentinel_bearer_never_appears_in_errors(env):
    outcomes = []
    for plan in [error(410, 'CURSOR_EXPIRED', reason='RETENTION'), fx.Reply(500, SENTINEL.encode()),
                 fx.Reply.json({'code': 'UNAUTHENTICATED', 'echo': SENTINEL}, status=401),
                 fx.Reply.json(fx.items(), delay=3.5)]:
        env.vertical.plan = lambda path, plan=plan: plan
        failure = env.failure(items_parameters())
        outcomes.append(failure.body() + str(failure).encode() + failure.log.encode() + repr(failure.__cause__).encode())
    assert all(SENTINEL.encode() not in item for item in outcomes)


def test_workload_credentials_are_refused_until_a_provider_exists(env):
    with pytest.raises(sa.ConfigurationDenied, match='CREDENTIAL_PROVIDER_UNAVAILABLE'):
        sa.load_registry(json.dumps(registry(binding(credentialRef='workload://vertical-read'))).encode())


@pytest.fixture
def adapter_settings(env, tmp_path):
    (tmp_path / 'cfg-pki').mkdir()
    _, cert, key = fx.make_pki(tmp_path / 'cfg-pki', 'source-adapter.example.invalid')
    private(tmp_path / 'receipt.key', KEY)
    rate_file = private(tmp_path / 'rate-database', 'host=quota.example.invalid dbname=quota')
    return {'listenAddress': '127.0.0.1', 'listenPort': 9443, 'maxWorkers': 4, 'requestTimeoutSeconds': 30,
            'fetchPath': PATH, 'admission': {'installation': ADMISSION.installation, 'issuer': ADMISSION.issuer,
                                             'audience': ADMISSION.audience, 'scope': ADMISSION.scope,
                                             'workloads': dict(ADMISSION.workloads)},
            'receiptKeyFile': str(tmp_path / 'receipt.key'), 'registryFile': env.config.registry_file,
            'secretsDirectory': env.config.secrets_directory, 'trustDirectory': env.config.trust_directory,
            'stateDirectory': env.config.state_directory, 'tlsCertificateFile': str(cert),
            'tlsPrivateKeyFile': str(key), 'rateDatabaseFile': str(rate_file)}


def test_configuration_is_closed_and_fails_on_invalid_registry(env, tmp_path, adapter_settings):
    config = adapter_settings
    path = tmp_path / 'adapter.json'
    path.write_text(json.dumps(config))
    _, loaded, _ = sa.load_configuration(path)
    assert loaded.fetch_path == PATH and loaded.admission.role('ouf-onboarding') == 'ONBOARDING'
    path.write_text(json.dumps(dict(config, extra=True)))
    with pytest.raises(sa.ConfigurationDenied):
        sa.load_configuration(path)
    path.write_text(json.dumps(dict(config, admission=dict(config['admission'],
                                                            workloads={'INGESTION': 'same', 'ONBOARDING': 'same'}))))
    with pytest.raises(Exception):
        sa.load_configuration(path)
    path.write_text(json.dumps(config))
    env.write_registry({'schema': 'broken'})
    with pytest.raises(sa.ConfigurationDenied):
        sa.load_configuration(path)


@pytest.mark.parametrize('revision', [
    pytest.param('3c49508fd03827a62704c1c03b5c3c7f15e07a42', id='legacy-61f'),
    pytest.param('29d37296faf72e428a70f2c6b689366b4b83f09d', id='train-v-146'),
])
def test_configuration_and_registry_are_readable_by_exact_predecessor(
        env, tmp_path, adapter_settings, monkeypatch, revision):
    source_path = f'{revision}:tools/source_api_adapter.py'
    source = subprocess.check_output(['git', 'show', source_path], cwd=ROOT)
    predecessor = ModuleType(f'source_api_adapter_{revision}')
    monkeypatch.setitem(sys.modules, predecessor.__name__, predecessor)
    exec(compile(source, source_path, 'exec'), predecessor.__dict__)

    path = tmp_path / 'adapter.json'
    path.write_text(json.dumps({**adapter_settings, 'activePublicationsFile': env.config.active_publications_file}))
    monkeypatch.delenv('OUF_SOURCE_API_CONVERSATION_CONFIGURATION', raising=False)
    _, before, _ = predecessor.load_configuration(path)

    def read_legacy(module, config):
        body = env.body({'resource': 'COLLECTIONS'})
        response = module.dispatch(config, 'POST', PATH, env.headers(body), body, resolver=env.network.resolver,
                                   connection_factory=env.network.connection_factory, limiter=env.limiter)
        assert response.status == 200

    read_legacy(predecessor, before)

    # A registration endpoint requires a credential slot dedicated to its binding.
    env.write_registry(registry(binding(), binding(RESTRICTED, credentialRef='secret://registration-slot',
                                                   collections=['edicole'])))
    env.write_publications(publications=[])
    endpoint = 'https://catalog.example.invalid'
    bindings_key = private(tmp_path / 'bindings-key', '1' * 64)
    conversation = private(tmp_path / 'conversation.json', json.dumps({
        'mcpWorkload': 'ouf-mcp', 'bindingsReceiptKeyFile': str(bindings_key),
        'registrationEndpoints': {RESTRICTED: endpoint},
    }))
    monkeypatch.setenv('OUF_SOURCE_API_CONVERSATION_CONFIGURATION', str(conversation))
    _, candidate, _ = sa.load_configuration(path)
    assert candidate.registry()[1][RESTRICTED].registration_endpoint == endpoint
    assert candidate.bindings_receipt_key == '1' * 64
    read_legacy(sa, candidate)
    _, rolled_back, _ = predecessor.load_configuration(path)
    read_legacy(predecessor, rolled_back)

    # The retained publication gate remains fail-closed for an unapproved source.
    body = env.body(items_parameters(), RESTRICTED)
    with pytest.raises(predecessor.SourceFailure, match='SOURCE_BINDING_NOT_ALLOWED') as failure:
        predecessor.dispatch(rolled_back, 'POST', PATH, env.headers(body), body, limiter=env.limiter)
    assert failure.value.log == 'SOURCE_BINDING_NOT_ALLOWED_PUBLICATION_ABSENT'
