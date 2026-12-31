"""Closed D-245 contracts shared by release and batch (no APISIX imports in the worker)."""
import re
import unicodedata
from datetime import date

from jsonschema import Draft202012Validator

from tools.authority_credentials import file_credential

UUID = {'type': 'string', 'format': 'uuid', 'maxLength': 36,
        'pattern': '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'}
HASH = {'type': 'string', 'pattern': '^sha256:[0-9a-f]{64}$', 'maxLength': 71}


def closed(**fields):
    return {'type': 'object', 'additionalProperties': False, 'required': list(fields), 'properties': fields}


ID = dict(UUID, **{'not': {'const': '00000000-0000-0000-0000-000000000000'}})
# The digest of the MCP batch, as the Row Model opening already carries it.
BATCH = {'type': 'string', 'pattern': '^[0-9a-f]{64}$', 'maxLength': 64}
SOURCE = {'type': 'string', 'pattern': '^csv-' + UUID['pattern'][1:]}
TENANT = {'type': 'string', 'minLength': 1, 'maxLength': 256, 'pattern': r'^[^\x00-\x1f\x7f-\x9f]+$'}
COUNTER = {'type': 'integer', 'minimum': 0, 'maximum': 9007199254740991}
POSITIVE = dict(COUNTER, minimum=1)
REVISION = dict(POSITIVE, maximum=2147483647)
ORDINAL = dict(COUNTER, maximum=511)


def array(items, maximum, minimum=0, **extra):
    return {'type': 'array', 'minItems': minimum, 'maxItems': maximum, 'items': items, **extra}


UNIT = closed(profileId=ID, profileVersion=REVISION, unitRef={'const': 'table:0'}, schemaHash=HASH)
SELECTOR = dict(practiceRef=ID, revision=REVISION, ordinal=ORDINAL)
READ = closed(**SELECTOR, contract={'const': 'ouf.row-model.v2'}, view={'const': 'MEANING_METADATA_V1'},
              batchId=BATCH, analysisId=ID, unitProfileRef=UNIT)
# One supplementary letter already costs two UTF-16 units. Check the upper cost again after decoding.
TERM = {'type': 'string', 'maxLength': 32, 'anyOf': [{'minLength': 2}, {'pattern': '^[\U00010000-\U0010ffff]$'}]}
TERMS = dict(meaningTerms=array(TERM, 3, 1, uniqueItems=True), classTerms=array(TERM, 3, uniqueItems=True))
METADATA = closed(**SELECTOR, **TERMS, contract={'const': 'MeaningMetadataV1'}, tenant=TENANT, sourceId=SOURCE,
                  assetId=ID, unitProfileRef=UNIT, evidenceHash=HASH,
                  field={'enum': ['COLUMN_MEANING_LABEL', 'APPROVED_COLUMN_TERM']},
                  classField={'enum': ['ROW_CLASS_LABEL', None]})
LOCAL = closed(contract={'const': 'MeaningMetadataV1'}, state={'const': 'LOCAL_ONLY'},
               reasonCode={'enum': ['COLUMN_RESTRICTED', 'PROFILE_CLASSIFICATION_PENDING',
                                    'UNSAFE_MEANING_TERMS', 'NO_VERIFIED_MEANING']})


READ_V2 = closed(**dict(READ['properties'], view={'const': 'MEANING_METADATA_V2'}))
OPERATION = dict(operationId=ID, classificationGeneration=REVISION, evidenceHash=HASH)
EVIDENCE_V2 = closed(contract={'const': 'MeaningEvidenceV2'}, **SELECTOR, **OPERATION)
V2 = {'const': 'MeaningMetadataV2'}
METADATA_V2 = closed(
    contract=V2, state={'const': 'ALLOWED'}, **SELECTOR, **OPERATION, **TERMS,
    tenant=TENANT, sourceId=dict(SOURCE, maxLength=40), assetId=ID, unitProfileRef=UNIT,
    policyVersion={'const': 'CSV_DISCOVERY_POLICY_V2'},
    lexiconVersion={'type': 'string', 'pattern': '^[0-9]{4}-[0-9]{2}-[0-9]{2}$', 'maxLength': 10},
    field={'enum': ['VERIFIED_PROPERTY_LABEL', 'APPROVED_LEXICON_TERM', 'HUMAN_CONFIRMED_LEXICON_TERM']})
WAIT_OR_LOCAL_V2 = {'oneOf': [
    closed(contract=V2, state={'const': 'WAIT_CLASSIFICATION'},
           reasonCode={'const': 'PROFILE_CLASSIFICATION_PENDING'}, retryAfterSeconds=POSITIVE),
    closed(contract=V2, state={'const': 'WAIT_HUMAN'}, reasonCode={'const': 'NO_APPROVED_MEANING'}),
    closed(contract=V2, state={'const': 'LOCAL_ONLY'},
           reasonCode={'enum': ['COLUMN_RESTRICTED', 'PERSONAL_DATA_RISK', 'UNSAFE_MEANING_TERMS',
                                'TECHNICAL_OR_IDENTITY_COLUMN', 'HUMAN_EXCLUDED', 'DISCOVERY_NOT_AUTHORIZED']}),
]}


def discovery_arguments(local, *, v2=False):
    external = closed(**TERMS, meaningEvidence=closed(**SELECTOR, evidenceHash=HASH),
                      requestedArtifactType={'const': 'PROPERTY'},
                      intent={'type': 'string', 'minLength': 1, 'maxLength': 2000},
                      preferredLanguages=array({'enum': ['it', 'en']}, 2, uniqueItems=True),
                      idempotencyKey={'type': 'string', 'pattern': '^[A-Za-z0-9._:-]{16,128}$'})
    if v2:
        # Select one external protocol per installation. A caller cannot opt back into V1.
        external['properties'].update(meaningEvidence=EVIDENCE_V2,
                                      idempotencyKey={'type': 'string', 'pattern': '^batch:[0-9a-f]{64}$',
                                                      'maxLength': 70})
    return {'oneOf': [local, external]}


ARGUMENTS = Draft202012Validator(discovery_arguments({})['oneOf'][1])
PROOF = Draft202012Validator(METADATA)
ARGUMENTS_V2 = Draft202012Validator(discovery_arguments({}, v2=True)['oneOf'][1])
PROOF_V2 = Draft202012Validator(METADATA_V2)
DENIED = 'MEANING_ORIGIN_DENIED'
WAIT = 'MEANING_VERIFICATION_UNAVAILABLE'
PATH = '/api/internal/v2/onboarding/row-model/meaning-metadata/verify'


def fingerprint(args, *, v2=False):
    from tools.analysis_batch_protocol import canonical, digest, parse, require
    raw = canonical(args)
    parse(raw, integers_only=True)
    schema = ARGUMENTS_V2 if v2 else ARGUMENTS
    require(schema.is_valid(args) and not args['idempotencyKey'].endswith('\n')
            and args['intent'] == ' '.join(args['meaningTerms']), 400,
            'SEM_DISCOVERY_ARGUMENTS_INVALID' if v2 else 'ANALYSIS_ARGUMENTS_INVALID')
    size = 0
    for terms in (args['meaningTerms'], args['classTerms']):
        seen = set()
        words = 0
        for term in terms:
            parts = term.split('_')
            words += len(parts)
            key = unicodedata.normalize('NFKC', term).casefold()
            units = len(term.encode('utf-16-le')) // 2
            size += units
            require(unicodedata.is_normalized('NFC', term) and all(part.isalpha() for part in parts)
                    and words <= 3 and 2 <= units <= 32 and size <= 48 and key not in seen,
                    422, 'UNSAFE_MEANING_TERMS')
            seen.add(key)
    return digest(raw)


def verify(peer, binding, claims, args, audience, now, deadline, guard, *, v2=False):
    from tools.analysis_batch_protocol import Denied, canonical, digest, parse, require, sign_binding
    require('ouf.managed-source.onboarding.read' in claims['scope']
            and len(set(claims['scope'])) == len(claims['scope']) and len(' '.join(claims['scope'])) <= 8192
            and all(re.fullmatch(r'\S+', scope) for scope in claims['scope']), 403, DENIED)
    selector = args['meaningEvidence']
    raw = canonical(selector)
    try:
        token = file_credential(peer.token_file, 'tokenFile')
    except ValueError:
        if v2:
            raise Denied(403, DENIED) from None
        raise Denied(503, WAIT, '5') from None
    require(re.fullmatch(r'[A-Za-z0-9._-]+', token), 403 if v2 else 503, DENIED if v2 else WAIT)
    require(now < deadline, 403, 'ANALYSIS_EVIDENCE_EXPIRED')
    receipt = sign_binding(peer.key, 'ouf-source-api-owner-v1', dict(
        v=1, purpose='source-api-owner', method='POST', path=PATH, bodyHash=digest(raw),
        capability='ouf.onboarding.meaning-metadata.verify', iat=now, exp=deadline, issuer=claims['issuer'],
        audience=audience, workload=claims['workload'], subject=claims['subject'], tenant=claims['tenant'],
        acr=claims['acr'], scope=' '.join(claims['scope']), roles=' '.join(claims['roles']),
        idempotencyKey=args['idempotencyKey']))
    require(len(receipt) <= 16384, 403, DENIED)
    headers = {'Content-Type': 'application/json', 'Accept': 'application/json', 'Authorization': 'Bearer '+token,
               'X-OUF-Source-Api-Receipt': receipt}
    if v2:
        guard = dict(guard, invalid=DENIED, tls_failure=DENIED)
    try:
        status, data, response = peer.client.post(PATH, raw, headers, 65536, WAIT, **guard)
    except Denied as exc:
        if v2 and exc.code == DENIED:
            raise Denied(403, DENIED) from None
        raise
    if status in (408, 425, 429, 502, 503, 504) or (not v2 and 500 <= status < 600):
        if v2 and status != 429:
            status = 503
        raise Denied(status, WAIT, response.get('Retry-After', '5'))
    if v2:
        require(status != 400, 400, 'SEM_DISCOVERY_ARGUMENTS_INVALID')
    if status == 409:
        raise Denied(409, 'MEANING_METADATA_STALE', operation_id=selector.get('operationId'))
    require(status != 422, 422, 'UNSAFE_MEANING_TERMS')
    require(status == 200, 403, DENIED)
    try:
        doc = parse(data, integers_only=True)
        schema = PROOF_V2 if v2 else PROOF
        require(schema.is_valid(doc) and not doc['sourceId'].endswith('\n')
                and all(doc[k] == v for k, v in selector.items() if k != 'contract')
                and all(doc[k] == binding[k] for k in ('tenant', 'assetId', 'unitProfileRef'))
                and all(doc[k] == args[k] for k in TERMS)
                and (v2 or (doc['classField'] is None) == (not doc['classTerms']))
                and doc['evidenceHash'] == 'sha256:'+digest(canonical(
                    {k:v for k,v in doc.items() if k != 'evidenceHash'})), 403, DENIED)
        if v2:
            date.fromisoformat(doc['lexiconVersion'])
            return dict(termsOrigin='MCP_ONBOARDING_METADATA_V2', searchPolicy='CSV_D235_RESIDUAL_V1',
                        **{k: doc[k] for k in OPERATION})
        return dict(termsOrigin='MCP_ONBOARDING_METADATA_V1')
    except (Denied, ValueError):
        raise Denied(403, DENIED) from None
