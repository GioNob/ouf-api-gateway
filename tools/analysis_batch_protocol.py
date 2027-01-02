"""D-104 wire validation and the existing Semantic owner receipt format."""
import base64
import hashlib
import hmac
import json
import re
import uuid
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from tools.large_files import MOST, widen
from tools.mcp_dispatch_contract import (
    BATCH_V2, PARTIAL_PROOFS, READER_PROOFS, READER_PROOFS_DEFAULT, READER_TYPES, column_contract,
    search_batch_contract,
)

TTL_MS = 24 * 60 * 60 * 1000
MAX_REQUEST = 65536
ROOT = Path(__file__).resolve().parents[1]
START_DOMAIN = 'ouf-analysis-batch-start-v1'
INSTALLATION_V2 = 'ouf.analysis.batch.installation.v2'
INSTALLATION_V3 = 'ouf.analysis.batch.installation.v3'
INSTALLATIONS = (INSTALLATION_V2, INSTALLATION_V3)


def local_profile(config):
    return getattr(config, 'contract', INSTALLATION_V2) == INSTALLATION_V3


class Denied(Exception):
    def __init__(self, status, code, retry_after=None, *, operation_id=None):
        super().__init__(code)
        self.operation_id = operation_id
        self.status, self.code, self.retry_after = status, code, retry_after


def require(condition, status=400, code='ANALYSIS_MANDATE_INVALID'):
    if not condition:
        raise Denied(status, code)


def exact(value, fields):
    return isinstance(value, dict) and value.keys() == set(fields.split())


def token(value, pattern=r'[A-Za-z0-9._:-]{1,256}'):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def hash_ref(value):
    return token(value, r'[0-9a-f]{64}')


def identity_value(value):
    return token(value, r'[\x21-\x7e]{1,512}')


def uuid_ref(value, v4=False):
    if not token(value, r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'):
        return False
    return not v4 or uuid.UUID(value).version == 4


def wire(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True, ensure_ascii=True, allow_nan=False).encode('ascii')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def parse(raw, *, integers_only=False):
    def closed(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs))
        return result

    def invalid(_):
        raise Denied(400, 'ANALYSIS_MANDATE_INVALID')

    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=closed, parse_constant=invalid,
                          parse_float=invalid if integers_only else float)
    except (ValueError, RecursionError) as exc:
        raise Denied(400, 'ANALYSIS_MANDATE_INVALID') from exc


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


def mac(key, purpose, encoded):
    # Existing Semantic receipt keys are ASCII hex strings, used as-is.
    return b64(hmac.digest(key, (purpose + '.' + encoded).encode('ascii'), 'sha256'))


def signing_key(value):
    if not token(value, r'[0-9a-fA-F]{64}'):
        raise ValueError('a mounted signing key is required')
    return value.encode('ascii')


def sign_binding(key, domain, value):
    payload = b64(wire(value))
    return payload + '.' + mac(key, domain, payload)


def verify_binding(proof, key, domain, code, limit=16384):
    require(isinstance(proof, str) and len(proof) <= limit + 44
            and token(proof, r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}'), 403, code)
    payload, signature = proof.split('.')
    require(len(payload) % 4 != 1 and hmac.compare_digest(mac(key, domain, payload), signature),
            403, code)
    return parse(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))


@cache
def file_unit_plan_validator():
    path = ROOT / 'schemas' / 'analysis-batch-file-unit-plan-v1.json'
    schema = json.loads(path.read_bytes())
    schema['required'] = ['mode', 'commandKey', 'assetId', 'unitProfileRef']
    schema['anyOf'] = [{'required': ['profileId', 'schemaHash']},
                       {'required': ['tableDiscoveryVersion']}]
    schema['properties']['tableDiscoveryVersion'] = {'type': 'integer', 'const': 1}
    return Draft202012Validator(schema)


def api_discovery(value, code):
    """Only historical bindings may omit both discriminators."""
    if 'discoveryKind' not in value and 'discoveryVersion' not in value:
        return {}
    ref = value.get('unitProfileRef')
    require(isinstance(ref, dict) and ref.get('unitRef') == 'collection:0'
            and 'tableDiscoveryVersion' not in value and value.get('discoveryKind') == 'API_SCHEMA'
            and type(value.get('discoveryVersion')) is int and value['discoveryVersion'] == 1, 403, code)
    return dict(discoveryKind=value['discoveryKind'], discoveryVersion=value['discoveryVersion'])


def verify_start(proof, config, now_ms):
    code = 'ANALYSIS_START_PROOF_DENIED'
    local = local_profile(config)
    domain = 'ouf-analysis-batch-start-v2' if local else START_DOMAIN
    p = verify_binding(proof, config.start_key, domain, code, limit=8192)
    fields = 'v installation issuer audience workload tenant subject client actor scope iat exp authTime plan'
    if local:
        fields += ' acr amr'
        methods = p.get('amr') if isinstance(p, dict) else None
        require(isinstance(methods, list) and len(methods) <= 16
                and all(token(m, r'[\x21-\x7e]{1,64}') for m in methods)
                and methods == sorted(set(methods)) and identity_value(p.get('acr')), 403, code)
    if isinstance(p, dict) and p.get('tableMandate') is True:
        fields += ' tableMandate'
    require(exact(p, fields)
            and type(p['v']) is int and p['v'] == (2 if local else 1) and p['installation'] == config.installation
            and p['issuer'] == config.issuer and p['audience'] == config.audience and p['workload'] == config.workload
            and p['actor'] == 'HUMAN' and all(identity_value(p[k]) for k in ('tenant', 'subject', 'client'))
            and type(p['iat']) is int and type(p['exp']) is int
            and type(p['authTime']) is int and 0 < p['authTime'] <= p['iat']
            and 0 < p['exp'] - p['iat'] <= 60 and p['iat'] <= now_ms // 1000 < p['exp'], 403, code)
    p['scope'] = scopes(p['scope'], 403, code)
    plan = p['plan']
    require(isinstance(plan, dict) and plan.get('mode') == 'BATCH_V1'
            and uuid_ref(plan.get('commandKey'), v4=True), 403, code)
    if 'unitProfileRef' in plan:
        ref = plan['unitProfileRef']
        require(exact(ref, 'profileId profileVersion unitRef schemaHash') and type(ref['profileVersion']) is int,
                403, code)
        if ref['unitRef'] == 'collection:0':
            fields = 'mode unitProfileRef commandKey'
            if api_discovery(plan, code):
                require(getattr(config, 'row_model_enabled', False) is True, 403, code)
                fields += ' discoveryKind discoveryVersion'
            require(exact(plan, fields) and uuid_ref(ref['profileId'])
                    and 1 <= ref['profileVersion'] <= 2_147_483_647
                    and token(ref['schemaHash'], r'sha256:[0-9a-f]{64}'), 403, code)
        else:
            require(file_unit_plan_validator().is_valid(plan)
                    and type(plan.get('tableDiscoveryVersion', 1)) is int, 403, code)
            profile, schema = ref['profileId'], ref['schemaHash'].removeprefix('sha256:')
            require(plan.get('profileId', profile) == profile and plan.get('schemaHash', schema) == schema,
                    403, code)
    else:
        require(exact(plan, 'mode assetId profileId schemaHash commandKey') and uuid_ref(plan['assetId'])
                and uuid_ref(plan['profileId']) and hash_ref(plan['schemaHash']), 403, code)
    if p.get('tableMandate'):
        require(table_plan(plan, config) and 'ouf.managed-source.preview' in p['scope'], 403, code)
    return p


def scopes(value, status, code):
    require(token(value, r'[\x20-\x7e]{1,4096}'), status, code)
    values = set(value.split())
    require(values and all(identity_value(scope) for scope in values), status, code)
    return sorted(values)


@dataclass(frozen=True)
class Operation:
    capability: str
    scope: str
    operation_class: str
    family: str
    action: str

    @property
    def path(self):
        channel = 'consultation' if self.family == 'read' else self.family
        return f'/api/internal/v1/semantic/{channel}/{self.action}'

    def receipt(self, key, audience, claims, body, now_ms, expires_ms, *, origin=None):
        if origin is not None:
            require(self.capability == 'ouf.semantic.discovery', 403, 'MEANING_ORIGIN_DENIED')
        issued_at = now_ms // 1000
        exp = min(expires_ms // 1000, issued_at + 30)
        require(exp > issued_at, 403, 'ANALYSIS_EVIDENCE_EXPIRED')
        purpose = f'semantic-{self.family}-owner'
        payload = b64(wire(dict(v=1, purpose=purpose, method='POST', path=self.path,
                                bodyHash=digest(body), capability=self.capability, iat=issued_at, exp=exp,
                                issuer=claims['issuer'], audience=audience, workload=claims['workload'],
                                subject=claims['subject'], tenant=claims['tenant'], acr=claims['acr'],
                                scope=' '.join(claims['scope']), roles=' '.join(claims['roles']), **(origin or {}))))
        if origin is not None:
            require(len(payload) + 44 <= 16384, 403, 'MEANING_ORIGIN_DENIED')
        return (f'X-OUF-Semantic-{self.family.title()}-Receipt',
                payload + '.' + mac(key, f'ouf-{purpose}-v1', payload))


OPERATIONS = {
    'semantic.search.batch': Operation('ouf.semantic.search.batch', 'ouf.semantic.search', 'READ', 'read', 'search-batch'),
    'semantic.discovery.request': Operation('ouf.semantic.discovery', 'ouf.semantic.discovery', 'COMMAND', 'discovery', 'request'),
    'semantic.discovery.status': Operation('ouf.semantic.discovery.status', 'ouf.semantic.discovery', 'READ', 'discovery', 'status'),
    'semantic.discovery.candidates': Operation('ouf.semantic.discovery.candidates', 'ouf.semantic.discovery', 'READ', 'discovery', 'candidates'),
}


ROW_CLASSES = 'semantic.discovery.row-classes'
ASSESS = 'semantic.discovery.assess'
TABLE_OPERATIONS = {
    **OPERATIONS,
    ROW_CLASSES: Operation('ouf.' + ROW_CLASSES, 'ouf.semantic.discovery', 'READ', 'discovery', 'row-classes'),
    ASSESS: Operation('ouf.' + ASSESS, 'ouf.semantic.discovery', 'COMMAND', 'discovery', 'assess'),
}


def table_plan(plan, config):
    return (getattr(config, 'row_model_enabled', False) is True
            and getattr(config, 'row_model_v2_enabled', False) is True
            and plan.get('tableDiscoveryVersion') == 1
            and plan['unitProfileRef']['unitRef'] == 'table:0')


def canonical(value):
    """Table schemas have only fixed ASCII keys. Values retain their UTF-8 bytes."""
    try:
        return json.dumps(value, separators=(',', ':'), sort_keys=True, ensure_ascii=False,
                          allow_nan=False).encode('utf-8')
    except (ValueError, RecursionError) as exc:
        raise Denied(400, 'ANALYSIS_ARGUMENTS_INVALID') from exc


@cache
def table_validator(action, version=1):
    schema = json.loads((ROOT / 'schemas' / f'semantic-table-{action}-v{version}.json').read_bytes())
    return Draft202012Validator(schema, format_checker=FormatChecker())


COMPACT_PAGE_BYTES = 16384


def check_compact_page(raw):
    # Keep the original page and cursor. MCP accounts for discarded candidates
    # when checking completeness against the owner's evidence.
    code = 'SEM_DISCOVERY_PAGE_INVALID'
    require(len(raw) <= COMPACT_PAGE_BYTES, 502, code)
    if len(raw) > 4096:
        try:
            page = parse(raw)
        except Denied as exc:
            raise Denied(502, code) from exc
        require(isinstance(page, dict) and isinstance(page.get('candidates'), list)
                and len(page['candidates']) == 1, 502, code)


def check_external_path(args):
    if 'candidateId' in args['candidate']:
        require(all(len(iri.encode('utf-8')) <= 2048 for iri in args['target']['path']),
                400, 'ANALYSIS_ARGUMENTS_INVALID')


def typed_assess(envelope, transform, binding):
    args, context = envelope['Arguments'], envelope['TableContext']
    proof = transform.get('args')
    require(isinstance(proof, dict) and token(proof.get('proofHash'), r'sha256:[0-9a-f]{64}'),
            400, 'CSV_READER_PROOF_INVALID')
    require(table_validator('assess', 2).is_valid(envelope), 400, 'ANALYSIS_ARGUMENTS_INVALID')
    check_external_path(args)
    target, profile = context['targetProfile'], context['profile']
    require(args['analysisId'] == binding['analysisId'] and profile['schemaHash'] == binding['schemaHash']
            and all(profile[k] == binding['unitProfileRef'][k] for k in ('profileId', 'profileVersion', 'unitRef'))
            and target['dataType'] == READER_TYPES[transform['id']]
            # A partial column has a few invalid values. Only Semantic reads the proof that says so.
            and ('invalidCount' not in target or target['invalidCount'] < target['nonNullCount'])
            and context['targetContextDigest'] == digest(canonical(target))
            and all(target[k] == args['target'][k] for k in ('ordinal', 'subjectRef')),
            400, 'CSV_READER_CONTEXT_MISMATCH')
    return digest(canonical(args))


def table_arguments(name, args, context, binding, *, csv_reader_proofs=False, column_meaning=False):
    code = 'ANALYSIS_ARGUMENTS_INVALID'
    op = TABLE_OPERATIONS[name]
    envelope = {'Arguments': args}
    if name == ASSESS:
        envelope['TableContext'] = context
    # JSON Schema considers 1.0 an integer. The table wire does not.
    parse(canonical(envelope), integers_only=True)
    if name == ASSESS and csv_reader_proofs is True:
        target = args.get('target') if isinstance(args, dict) else None
        transform = target.get('transform') if isinstance(target, dict) else None
        if isinstance(transform, dict) and isinstance(transform.get('id'), str) and transform['id'] in READER_TYPES:
            return typed_assess(envelope, transform, binding)
    if op.action in ('request', 'row-classes', 'assess'):
        require(table_validator(op.action).is_valid(envelope), 400, code)
    else:
        arguments(name, args, csv=True, column_meaning=column_meaning)
    if op.action == 'request':
        require(args['intent'].strip() and len(args['rowClass'].encode('utf-16-le')) <= 1024, 400, code)
    if name in (ROW_CLASSES, ASSESS):
        profile = (args if name == ROW_CLASSES else context)['profile']
        ref = binding['unitProfileRef']
        require(args['analysisId'] == binding['analysisId'] and profile['schemaHash'] == binding['schemaHash']
                and all(profile[k] == ref[k] for k in ('profileId', 'profileVersion', 'unitRef')), 400, code)
    if name == ROW_CLASSES:
        summary = args['profileSummary']
        for i, column in enumerate(summary['columns']):
            require(column['ordinal'] == i and ('rowCount' not in summary
                    or column['nonNullCount'] <= summary['rowCount']), 400, code)
    if name == ASSESS:
        check_external_path(args)
        target = context['targetProfile']
        require(('invalidCount' not in target or target['invalidCount'] <= target['nonNullCount'])
                and context['targetContextDigest'] == digest(canonical(target))
                and all(target[k] == args['target'][k] for k in ('ordinal', 'subjectRef')), 400, code)
    return digest(canonical(args))


@cache
def argument_validator(name, csv=False, column_meaning=False):
    op = OPERATIONS[name]
    if op.family == 'read':
        # Onboarding decides the rows of a file. The published contract keeps its numbers.
        schema = widen(search_batch_contract(csv=csv, column_meaning=column_meaning)['inputSchema'], MOST)
    else:
        path = ROOT / 'schemas' / f'mcp-gateway-semantic-discovery-{op.action}-dispatch-v1.json'
        schema = json.loads(path.read_bytes())['properties']['Arguments']
    return Draft202012Validator(schema, format_checker=FormatChecker())


def arguments(name, args, *, csv=False, column_meaning=False):
    code = 'ANALYSIS_ARGUMENTS_INVALID'
    require(argument_validator(name, csv, column_meaning).is_valid(args), 400, code)
    if name == 'semantic.search.batch':
        intents = args['intents']
        require(len({row['intentId'] for row in intents}) == len(intents), 400, code)
        for row in intents:
            if args['contract'] == BATCH_V2 and 'rowCount' in args:
                require(valid_counts(row['summary'], args['rowCount']), 400, code)
            languages = row['preferredLanguages']
            require(len({lang.lower() for lang in languages}) == len(languages) and row['intent'].strip(), 400, code)
    elif name == 'semantic.discovery.request':
        require(args['intent'].strip(), 400, code)
    else:
        require(uuid_ref(args['requestId']), 400, code)
    # JSON strings with unpaired UTF-16 surrogates are not Unicode scalar input.
    require(not re.search(r'[\ud800-\udfff]', json.dumps(args, ensure_ascii=False)), 400, code)
    return digest(wire(args))


def reader_contract(readers):
    """A search names no contract: its fields do, and they must be exactly those of one contract."""
    if readers is None:
        return READER_PROOFS_DEFAULT
    names = readers.keys() - {'blankCount', 'nonNullCount', 'partial'}
    return next((contract for contract, known in READER_PROOFS.items()
                 if known.keys() == names and (contract in PARTIAL_PROOFS) == ('partial' in readers)), None)


def valid_counts(summary, rows):
    available = rows - summary['nullCount']
    if summary['distinctCount'] > available:
        return False
    readers = summary.get('readers')
    if readers is None:
        return True
    known = READER_PROOFS.get(reader_contract(readers))
    if known is None:
        return False
    n = readers['nonNullCount']
    return (rows <= MOST and readers['blankCount'] + n == available
            and all(readers[name]['validCount'] + readers[name]['invalidCount'] == n
                    and all(readers[name][counter] <= readers[name]['validCount'] for counter in reader['counters'])
                    for name, reader in known.items())
            and sum(readers[name]['validCount'] for name in known) <= n)


INVALID_BATCH = 'SEM_BATCH_RESPONSE_INVALID'

# MCP clients.go, column_search.go and catalogConflict. INVALID_BATCH is local only.
BATCH_DIAGNOSTICS = {
    'SEM_READ_RECEIPT_OR_POLICY_DENIED': 403,
    'SEM_BATCH_RESULT_TOO_LARGE': 422, 'SEM_BATCH_REQUEST_TOO_LARGE': 413,
    'SEM_BATCH_RATE_LIMITED': 429, 'SEM_BATCH_CATALOG_CHANGED': 409,
    'CATALOG_CHANGED': 409, 'SEM_ASSESS_BINDING_STALE': 409,
    'SEMANTIC_REFERENCE_NOT_FOUND': 404,
}


@cache
def response_validator():
    return Draft202012Validator(column_contract()['outputSchema'], format_checker=FormatChecker())


def batch_response(args, raw, limit):
    def check(ok):
        require(ok, 502, INVALID_BATCH)

    check(len(raw) <= min(limit, 262144))
    try:
        doc = parse(raw, integers_only=True)
    except Denied as exc:
        raise Denied(502, INVALID_BATCH) from exc
    check(response_validator().is_valid(doc))
    check(not re.search(r'[\ud800-\udfff]', json.dumps(doc, ensure_ascii=False)))
    check(doc['publicationSetId'] == args['publicationSetId'])
    check(len(doc['results']) == len(args['intents']))
    for intent, result in zip(args['intents'], doc['results']):
        check(result['intentId'] == intent['intentId'])
        hits = result['hits']
        check(len(hits) <= args['limitPerIntent'])
        check(not result['hasMore'] or len(hits) == args['limitPerIntent'])
        readers = intent['summary'].get('readers')
        known = (READER_PROOFS[reader_contract(readers)] if 'rowCount' in args
                 else {readers['reader']} if readers else set())
        seen, previous = set(), None
        for hit in hits:
            check(args.get('includeTermDetails') is True or not {'unit', 'vocabularyRef'}.intersection(hit))
            # The answer reads the column only with a reader of its own contract.
            check(hit['reader'] == 'IDENTITY' or hit['reader'] in known)
            path = hit['path']
            check(path[-1] == hit['semanticId'] and len(path) <= args['maxDepth'] + 1)
            key = tuple(path), hit['revisionId']
            check(key not in seen)
            seen.add(key)
            order = -hit['score'], len(path), path
            check(previous is None or previous <= order)
            previous = order
