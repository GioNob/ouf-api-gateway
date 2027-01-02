from copy import deepcopy
from tests.test_row_model_v2_gateway import H


def projection(cases, suffix='_MIXED'):
    # CodelistChatProjection.source, csvPin, readerResults and readers (51bffcdf).
    pin = deepcopy(cases['PIN_CHAT' + suffix]['response']['body'])
    doc = deepcopy(cases['SOURCE_CHAT' + suffix]['response']['body'])
    return project_documents(pin, doc)


def project_documents(pin, doc):
    for key in ('fileHash', 'sharedLists', 'points', 'readerProofs'):
        pin.pop(key, None)
    source = doc.get('source', doc)
    stats = source.pop('observed')
    p = source['projection']
    names = p['header']
    assert len(stats['columns']) == len(names)
    p['columns'] = {name: dict(type=p['columns'][name]['type']) for name in names}
    source['schemaHash'] = H(dict(schemaVersion=source['schemaVersion'], projection=p))
    source['unitProfileRef']['schemaHash'] = H(['TABLE', p['delimiter'], names])
    pin.update(unitProfileRef=source['unitProfileRef'], profileHash=H(source), verification='PROFILE_VERIFIED',
               columnCount=len(names), keyDecisions=[dict(ordinal=i, code='UNKNOWN') for i in range(len(names))])
    if 'readerProofs' in doc:
        columns = []
        for col in doc['readerProofs']['columns']:
            item = dict(ordinal=col['ordinal'], reader='IDENTITY')
            for name in ('INTEGER_V1', 'DATE_ISO_V1', 'DATE_DMY_V1', 'DATE_DMY_DASH_V1'):
                r = col.get(name, {})
                if (r.get('validCount') and (not r['invalidCount'] or col.get('partial'))
                        and not r.get('overLimitCount') and not r.get('leadingZeroCount')):
                    item.update(reader=name, partial=col.get('partial', False))
                    if r.get('outsideIntCount'):
                        item['requiresBigInteger'] = True
                    if r.get('ambiguousCount'):
                        item['requiresConfirmation'] = True
            columns.append(item)
        doc['readerProofs'] = dict(contract=doc['contract'], profileHash=H(source),
                                   columnCount=len(names), columns=columns)
        pin['typedColumns']['proofHash'] = H(doc['readerProofs'])
    return pin, doc


def projected(cases):
    cases = deepcopy(cases)
    for suffix in ('', '_MIXED'):
        pin, doc = projection(cases, suffix)
        cases['PIN_CHAT'+suffix]['response']['body'] = pin
        cases['SOURCE_CHAT'+suffix]['response']['body'] = doc
        cases['OPEN'+suffix]['response']['body']['profileHash'] = pin['profileHash']
        cmd = cases['PROPOSE'+suffix]['request']['body']
        basis = cmd['Arguments']['basis']
        basis['source'] = project_documents({}, basis['source'])[1]
        cmd['RequestHash'] = H(cmd['Arguments'])[7:]
    for name in ('SUMMARY', 'SUMMARY_API', 'PROPOSE', 'PROPOSE_MIXED', 'PROJECT'):
        for key in ('response', 'abstention'):
            body = cases[name].get(key, {}).get('body') or {}
            for summary in body.get('codelistSummaries', []):
                for field in set(summary) - {'contract', 'status', 'field', 'reason', 'schemeIri'}:
                    del summary[field]
    return cases
