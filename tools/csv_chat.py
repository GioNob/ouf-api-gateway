"""Gateway projections of CodelistChatProjection (Onboarding 51bffcdf).

Compile after verifying the owner package. Never change its private proof,
summary or model definitions in place, even when both roles share a URI.
"""
from copy import deepcopy

from tools.mcp_dispatch_contract import PARTIAL_PROOFS, READER_PROOFS, READER_PROOFS_DEFAULT

WIDTH = {'type': 'integer', 'minimum': 1, 'maximum': 512}
ORDINAL = {'type': 'integer', 'minimum': 0, 'maximum': 511}
HASH = {'type': 'string', 'pattern': '^sha256:[0-9a-f]{64}$'}


def closed(**fields):
    return dict(type='object', additionalProperties=False, required=list(fields), properties=fields)


def columns(item):
    return dict(type='array', minItems=1, maxItems=512, items=item)


def reader_result(contract=None):
    """The search omits ordinal and contract. The source declares both."""
    base = {} if contract is None else dict(ordinal=ORDINAL)
    alternatives = [closed(**base, reader={'const': 'IDENTITY'})]
    readers = READER_PROOFS[contract or PARTIAL_PROOFS[-1]]
    partial = {'type': 'boolean'} if contract is None or contract in PARTIAL_PROOFS else {'const': False}
    for name, spec in readers.items():
        branch = closed(**base, reader={'const': name}, partial=partial)
        if spec['type'] == 'INTEGER':
            branch['properties']['requiresBigInteger'] = {'const': True}
        if 'ambiguousCount' in spec['counters']:
            branch['properties']['requiresConfirmation'] = {'const': True}
        alternatives.append(branch)
    return {'oneOf': alternatives}


def column_projection(batch, proposal):
    # Apply the same reader rules and D-219 unit schema at both boundaries.
    batch['provenance']['source'] += ' / D-219 / CodelistChatProjection 51bffcdf'
    request = batch['inputSchema']
    request['required'].remove('rowCount')
    fields = request['properties']
    fields['includeTermDetails'] = {'type': 'boolean'}
    intent = fields['intents']['items']['properties']
    reduced = closed(dataType={'const': 'STRING'})
    reduced['properties']['readers'] = reader_result()
    intent['summary'] = {'oneOf': [intent['summary'], reduced]}

    def summaries(condition):
        return dict(properties=dict(intents=dict(items=dict(properties=dict(summary=condition)))))

    full = summaries({'required': ['nullCount', 'distinctCount']})
    full['required'] = ['rowCount']
    compact = summaries({'not': {'required': ['nullCount']}})
    compact['not'] = {'required': ['rowCount']}
    request['oneOf'] = [full, compact]
    unit = proposal['properties']['definition']['anyOf'][1]['properties']['unit']
    hits = batch['outputSchema']['properties']['results']['items']['properties']['hits']['items']
    hits['properties'].update(unit=unit, vocabularyRef=unit['properties']['iri'])
    hits['not'] = {'required': ['unit', 'vocabularyRef']}
    return batch


def proofs(contract):
    return closed(contract={'const': contract}, profileHash=HASH, columnCount=WIDTH,
                  columns=columns(reader_result(contract)))


def pin_schema(original):
    pin = deepcopy(original)
    decisions = columns(closed(ordinal=ORDINAL, code={'enum': [
        'MISSING', 'REPEATED', 'MISSING_AND_REPEATED', 'COMPLETE_UNIQUE', 'UNKNOWN']}))
    fields = pin['properties']
    for name in ('fileHash', 'sharedLists', 'points', 'readerProofs'):
        fields.pop(name, None)
    fields.update(verification={'const': 'PROFILE_VERIFIED'}, columnCount=WIDTH, keyDecisions=decisions)
    pin['required'] = [name for name in fields if name not in ('accessPolicyRef', 'extensions')]
    return pin


def source_schema(unit, source_id):
    text = {'type': 'string', 'minLength': 1, 'maxLength': 256}
    projection = closed(encoding={'const': 'UTF-8'}, delimiter={'enum': [',', ';']}, quote={'const': '"'},
                        header=columns(text), columns=dict(type='object', minProperties=1, maxProperties=512,
                                                          additionalProperties=closed(type={'const': 'string'})))
    return closed(mode={'const': 'CSV'}, sourceId=source_id, schemaVersion=text, schemaHash=HASH,
                  unitProfileRef=unit, projection=projection)


def proposal_evidence(schema, contracts):
    """MCP omits the private digests of file, reader marker and reader columns. Onboarding fills them itself.

    Only these IDs may omit detail. Every other proof keeps the full owner definition.
    """
    full = {'$ref': '#/$defs/model/$defs/evidence'}
    text = {'$ref': '#/$defs/model/$defs/text'}
    declared = {'const': 'DECLARED'}
    item = {'oneOf': [full,
                      closed(id={'const': 'file'}, kind={'const': 'OBSERVED'}, ref={'const': 'table:0'}),
                      closed(id={'const': 'csv-typed-v1'}, kind=declared, ref={'enum': list(contracts)}),
                      closed(id={'type': 'string', 'pattern': '^reader-[0-9]{1,3}$'}, kind=declared, ref=text)]}

    def replace(array):
        if array['items'] != full:
            raise ValueError('unexpected proposal evidence')
        array['items'] = item

    basis, propose = deepcopy(schema['proposedBasis']), deepcopy(schema['propose'])
    replace(basis['properties']['evidence'])
    offers = propose['properties']['Arguments']['properties'].get('meaningOffers')
    if offers:
        option = offers['properties']['columns']['items']['properties']['options']['items']
        replace(option['properties']['evidence'])
    return dict(schema, proposedBasis=basis, propose=propose)


def exchange_chat(schema, readers):
    """Compile the MCP graph for every negotiated version, including v1 fallback."""
    unit = schema['readerProofs']['properties']['unitProfileRef']
    source = source_schema(unit, schema['source']['properties']['sourceId'])
    contracts = READER_PROOFS if readers else [READER_PROOFS_DEFAULT]
    schema = proposal_evidence(schema, contracts)
    envelope = {'oneOf': [closed(contract={'const': c}, source=source, readerProofs=proofs(c)) for c in contracts]}
    pin = pin_schema(schema['pinChat'])
    pin['properties']['unitProfileRef'] = unit
    typed = pin_schema(schema['pinChatWithReaders'])
    summary = schema['summary']
    variants = []
    for original in summary.get('oneOf', [summary]):
        fields = original['properties']
        item = closed(**{k: fields[k] for k in ('contract', 'field', 'status', 'reason') if k in fields})
        if 'reason' not in fields:
            item['properties']['schemeIri'] = {'type': 'string', 'maxLength': 2048,
                                               'pattern': r'^[A-Za-z][A-Za-z0-9+.-]*:\S+$'}
        variants.append(item)
    # Semantic alone can see the technical head alongside the public projections.
    wrapped = closed(pin=schema['pinCsv'], csvPin={'oneOf': [pin, typed]},
                     csvSource={'oneOf': [source, envelope]})
    return continuations(dict(schema, pinCsvAnswer={'oneOf': [schema['pinCsv'], wrapped]},
                              pinChat=pin, pinChatWithReaders=typed, source=source,
                              sourceWithReaders=envelope, summary={'oneOf': variants}))


def row_outcome():
    # RowCsvRowOutcome.Decision.summary, not the private ledger.
    boolean = {'type': 'boolean'}
    ordinals = dict(type='array', maxItems=512, items=ORDINAL)
    question = closed(code={'enum': ['KEY_UNIQUENESS_OR_MINIMALITY', 'KEY_INCOMPLETE', 'IDENTICAL_ROWS']},
                      answeredIn={'enum': ['CHAT', 'THS']}, ordinals=ordinals)
    question['properties']['alternativeOrdinal'] = ORDINAL
    reasons = ['COLUMN_COUNT', 'HEADER_REPEATED', 'NO_GROUP', 'KEY_MISSING', 'KEY_REPEATED', 'NODE_KEY_MISSING']
    summary = closed(status={'enum': ['NONE', 'ALL', 'PARTIAL']}, hasExcluded=boolean, hasIdenticalCopies=boolean,
                     reasons=dict(type='array', uniqueItems=True, items={'enum': reasons}),
                     questions=dict(type='array', maxItems=8, items=question), hasMoreQuestions=boolean)
    summary['properties']['keyOrdinals'] = ordinals
    # Links without a destination. Only their number crosses the chat boundary.
    summary['properties']['heldRelations'] = {'type': 'integer', 'minimum': 0, 'maximum': 9007199254740991}
    return summary


def meaning_targets():
    uuid = {'type': 'string', 'pattern': '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$', 'maxLength': 36}
    column = closed(ordinal=ORDINAL, revisionId=uuid,
                    semanticId={'type': 'string', 'pattern': r'^[A-Za-z][A-Za-z0-9+.-]*:\S+$', 'maxLength': 2048},
                    semanticVersion={'type': 'string', 'pattern': r'^\S+$', 'maxLength': 128})
    return closed(contract={'const': 'ouf.csv.meaning-targets.v1'}, requestId=uuid,
                  originRevision={'type': 'integer', 'minimum': 1, 'maximum': 2147483647},
                  originBasisHash={'type': 'string', 'pattern': '^[a-f0-9]{64}$', 'maxLength': 64},
                  publicationSetId=uuid, columns=dict(type='array', minItems=1, maxItems=100, items=column))


def continuations(schema):
    # CsvContinuation.result() is shared by open, proposal receipts and later reads.
    pin = schema['pinChat']['properties']
    practice, source = pin['practiceRef'], pin['sourceId']
    read = closed(contract={'const': 'ouf.next-step.v1'}, action={'const': 'CALL_TOOL'},
                  tool={'const': 'source.onboarding.read'}, reasonCode={'const': 'CSV_READ_PRACTICE'},
                  arguments=closed(sourceId=source, onboardingVersionId=practice),
                  userMessage={'const': 'Rileggi questa pratica e verifica la revisione prima di continuare.'})
    revision = dict(type='integer', minimum=0, maximum=2147483647)
    common = dict(onboardingVersionId=practice, practiceRef=practice, sourceId=source, profileHash=HASH,
                  version=pin['version'], revision=revision, challengeStatus={'type': 'string',
                  'pattern': '^[A-Z_]{1,48}$'}, terminal={'const': False}, next=read, resume=read)
    extra = dict(basisHash=HASH, receiptRef=practice)
    draft = closed(**common, state={'const': 'DRAFT'})
    draft['properties'].update(version={'const': 1}, revision={'const': 0}, challengeStatus={'const': 'NONE'})
    schema['opened'] = {'oneOf': [schema['opened'], draft]}
    proposed = closed(**common, state=schema['proposed']['properties']['state'])
    proposed['properties'].update(extra)
    schema['proposed'] = {'oneOf': [schema['proposed'], proposed]}
    waiting, checked, *_ = schema['chat']['oneOf']
    base = dict(common, analysisId=waiting['properties']['analysisId'])
    pending = closed(**base, state={'const': 'VERIFYING'})
    pending['properties'].update(extra)
    fields = checked['properties']
    verified = closed(**base, **{k: fields[k] for k in ('state', 'evidenceVerified', 'verifiedReceiptRef',
                                                        'verifiedCatalog', 'basisHash')})
    model = closed(contract={'const': 'ouf.row-model.v2'}, analysisId=practice, revision=revision,
                   result=closed(status=fields['state'], binding=closed(profileHash=HASH, basisHash=HASH)))
    failures = ['CSV_MAPPING', 'RECORD_CLASS', 'SCHEMA_MAPPING', 'GROUP_PARTITION', 'READER_FORMAT',
                'TARGET_OWNER', 'TARGET_VALUES_INVALID', 'TERMINAL_RANGE', 'KEY_COMPLETENESS_UNIQUENESS',
                'VALUE_COVERAGE', 'INSTANCE_CARDINALITY', 'GRAPH_RECONCILIATION', 'RULE_FAILED']
    failed = closed(code={'enum': failures}, ordinals=dict(type='array', maxItems=512, items=ORDINAL))
    verified['properties'].update(model=model, codelistSummaries=fields['codelistSummaries'], receiptRef=practice,
                                  failedRules=dict(type='array', items=failed), rowOutcome=row_outcome())
    verified['oneOf'] = [{'required': ['model']}, {'required': ['codelistSummaries']}]
    schema['chat'] = {'oneOf': [*schema['chat']['oneOf'], pending, verified]}
    for response in schema['chat']['oneOf']:
        if 'revision' in response['properties']:
            response['properties']['meaningTargets'] = meaning_targets()
    abstain = schema['abstention']
    returned = closed(**common, state={'const': 'RETURNED'}, code={'const': 'CODELIST_ABSTAIN'},
                      codelistSummaries=abstain['properties']['codelistSummaries'])
    returned['properties'].update(extra, next={'const': dict(contract='ouf.next-step.v1', action='BLOCKED',
        reasonCode='CODELIST_ABSTAIN', actor='AGENT', alternatives=[],
        userMessage='Rivedi il vocabolario della colonna indicata e ripresenta la proposta.')})
    schema['abstention'] = {'oneOf': [abstain, returned]}

    # CsvContinuation.refusal and RowCsvRowOutcome.Decision.summary.
    rows = closed(**common, state={'const': 'RETURNED'}, code={'enum': [
        'CSV_ALL_ROWS_QUARANTINED', 'KEY_INCOMPLETE', 'KEY_UNIQUENESS_OR_MINIMALITY']}, rowOutcome=row_outcome())
    rows['properties'].update(extra, reviewUrl={'type': 'string', 'maxLength': 2048},
        next=closed(contract={'const': 'ouf.next-step.v1'}, action={'const': 'BLOCKED'},
                    reasonCode=rows['properties']['code'], actor={'enum': ['HUMAN_THS', 'AGENT']},
                    alternatives={'const': []}, userMessage={'type': 'string', 'minLength': 1, 'maxLength': 4096}))
    schema['returnedRows'] = rows
    return schema
