"""Closed owner contracts for CSV_EXTERNAL_DISCOVERY_V2. No catalogue or grant decisions here."""
from tools.analysis_batch_meaning import BATCH, COUNTER, HASH, ID, OPERATION, ORDINAL, POSITIVE, REVISION, TENANT, array, closed
from tools.d245_contract import guard, nullable
from tools.mcp_dispatch_contract import READER_PROOFS


def text(limit):
    return {'type': 'string', 'minLength': 1, 'maxLength': limit, 'pattern': r'\S'}


def const(value):
    return {'const': value}


def browser_commands():
    from tools.analysis_batch_meaning import METADATA_V2

    common = dict(commandKey=ID, challengeId=ID, expectedVersion=REVISION, configurationHash=HASH, ordinal=ORDINAL)
    meaning = closed(**common, contract=const('ouf.csv.discovery-meaning.v1'), action=const('CONFIRM_MEANING'),
                     lexiconVersion=METADATA_V2['properties']['lexiconVersion'], lexiconEntryId=ID)
    decision = dict(**common, contract=const('ouf.csv.discovery-decision.v1'), expectedDiscoveryVersion=POSITIVE)
    check = guard('screen_csv_version.lua', csv_external_discovery_v2=True, meaning=meaning, decision={'oneOf': [
        closed(**decision, action=const('CANCEL_SEARCH')),
        closed(**decision, action={'enum': ['REQUEST_OFFER', 'DISMISS']}, offerId=ID)]})
    return """return function(conf, ctx)
    if ngx.var.request_method ~= 'POST' or not ngx.var.uri:match(
        '^/trusted%-human/onboarding/api/[^/]+/discovery%-') then return end
    local check = """ + check.removeprefix('return ') + """
    return check(conf, ctx)
end"""


CANDIDATE = 'CANDIDATE_AVAILABLE'
CONTRACT = const('ouf.csv.discovery-update.v1')
PROVIDER = {'type': 'string', 'pattern': '^[a-z][a-z0-9-]{0,31}$', 'maxLength': 32}
IRI = dict(text(2048), maxBytes=2048, pattern=r'^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"]+$')
EXPIRY = dict(text(40), format='date-time', pattern=(
    r'^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
    r'(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$'))
PUBLICATION = closed(semanticId=IRI, semanticVersion=text(128), revisionId=ID, publicationSetId=ID)
ASSESS = dict(assessRef=ID, bindingHash=BATCH)
CANDIDATE_REF = dict(requestId=ID, candidateId=ID, **ASSESS)
OFFER = closed(**CANDIDATE_REF, providerId=PROVIDER, semanticId=IRI, expiresAt=EXPIRY, published=nullable(PUBLICATION))
OUTCOME = dict(contract=CONTRACT, **OPERATION, revision=REVISION, challengeId=ID, configurationHash=HASH,
              publicationSetId=ID, ordinal=ORDINAL, sequence=POSITIVE)
REASONS = {s: s for s in ('QUEUED', 'SEARCHING', 'RETRY_WAIT', 'PARTIAL', 'BLOCKED', 'CANCELLED')}
REASONS['NO_MATCH'] = 'SEARCH_COMPLETE'
DELIVERY = closed(practiceRef=ID, analysisId=ID, batchId=BATCH, expectedVersion=REVISION, commandKey=ID,
                  discoveryUpdate={'oneOf': [
                      closed(**OUTCOME, state=const(CANDIDATE), offer=OFFER),
                      *(closed(**OUTCOME, state=const(state), reasonCode=const(reason))
                        for state, reason in REASONS.items())]})
RECORDED = closed(contract=CONTRACT, state=const('RECORDED'), commandKey=ID, operationId=ID, sequence=POSITIVE,
                  discoveryVersion=POSITIVE, practiceVersion=REVISION, revision=REVISION)
RECORDED['properties']['offerId'] = ID  # Present exactly for candidates, checked against the submitted state.
UNKNOWN = closed(contract=CONTRACT, state=const('UNKNOWN'), commandKey=ID, requestHash=HASH)

SELECTOR = dict(contract=const('CsvDiscoveryProofV1'), tenantId=TENANT, **OPERATION, publicationSetId=ID)
QUERY = {'oneOf': [closed(**SELECTOR, state=const(CANDIDATE), **CANDIDATE_REF),
                   closed(**SELECTOR, state=const('NO_MATCH'))]}
COMPLETE = closed(requestHash=HASH, complete=const(True))
TRIPLE = closed(subject=IRI, predicate=IRI, object=IRI, release=text(2048))
# AssessmentRules emits counts together, and distinguishes reader proofs with and without counts.
DATA_TYPE = {'enum': ['STRING', 'INTEGER', 'DECIMAL', 'BOOLEAN', 'DATE', 'DATETIME', 'TIME', 'URI', 'IRI', 'UNKNOWN']}
COUNTS = dict(nonNullCount=COUNTER, invalidCount=COUNTER)
PROFILE = dict(dataType=DATA_TYPE, targetContextDigest=BATCH)
READER = dict(contract={'enum': list(READER_PROOFS)}, reader={'enum': sorted(set().union(*READER_PROOFS.values()))},
              readerVersion=const(1), physicalType=const('string'), dataType=DATA_TYPE, rangeIri=IRI, proofHash=HASH)
FLAGS = closed(**READER)
FLAGS['properties'].update({k: {'type': 'boolean'} for k in ('partial', 'requiresBigInteger', 'requiresConfirmation')})
COUNTED = closed(**READER, **COUNTS, validCount=COUNTER, columnHash=HASH)
COUNTED['properties']['ambiguousCount'] = COUNTER
EVIDENCE = {'oneOf': [
    closed(code=const('IDENTITY_TRANSFORM'), ordinal=ORDINAL, details=closed(version=const(1))),
    closed(code=const('TYPED_TARGET_PROFILE'), ordinal=ORDINAL,
           details={'oneOf': [closed(**PROFILE), closed(**PROFILE, **COUNTS)]}),
    closed(code=const('CSV_READER_PROVEN'), ordinal=ORDINAL, details={'oneOf': [FLAGS, COUNTED]}),
    closed(code=const('TEXT_IN_ANY_URI'), ordinal=ORDINAL,
           details=closed(rangeIri=IRI, dataType=DATA_TYPE, converted=const(False), addressChecked=const(False))),
    closed(code=const('VERIFIED_OBJECT_VALUE_CLASS'), ordinal=ORDINAL, details=closed(classRef=IRI, range=IRI)),
    closed(code=const('DOMAIN_UNION_MEMBER'), details=closed(classRef=IRI)),
    closed(code={'enum': ['ASSERTED_DOMAIN_UNION', 'ASSERTED_RANGE_UNION']},
           details=closed(subject=IRI, predicate=IRI, unionOf=array(IRI, 512, 1), release=text(2048))),
    closed(code={'enum': ['ASSERTED_DOMAIN', 'ASSERTED_RANGE', 'ASSERTED_PROPERTY_TYPE', 'ASSERTED_SUBCLASS']},
           details=closed(triple=TRIPLE)),
    closed(code=const('EXTERNAL_RELEASE_VERIFIED'), ordinal=ORDINAL, details=closed(providerId=PROVIDER)),
]}
TERMS = {'oneOf': [
    closed(semanticId=IRI, artifactType=const('CLASS'), role=const('ROW_CLASS'), published=PUBLICATION, **ASSESS),
    closed(semanticId=IRI, artifactType=const('PROPERTY'), role=const('COLUMN'), published=nullable(PUBLICATION), **ASSESS),
]}
FIT = closed(verdict=const('FIT'), **ASSESS, expiresAt=EXPIRY, evidence=array(EVIDENCE, 512, 1),
             gaps=array({}, 0), reasonCodes=array({}, 0), terms=array(TERMS, 2, 2), published=nullable(PUBLICATION))
VERIFIED = closed(requestHash=HASH, assessment=FIT, label=text(90), definition=text(300), providerName=text(128),
                  context=closed(profileDigest=BATCH, catalogHash=BATCH, rowClassRef=IRI), analysisId=BATCH)
