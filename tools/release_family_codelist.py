"""Materialize Onboarding's private HTTP matrix only in the exchange release."""
import copy
import hashlib
import json
from pathlib import Path

from tools.csv_lua import lua_source
from tools.csv_chat import exchange_chat, row_outcome as chat_outcome
from tools.shared_contracts import expected
from tools.delegation_functions import INSTALLATION_LABELS
from tools.large_files import CANDIDATES
from tools.mcp_dispatch_contract import READER_PROOFS_DEFAULT, reader_transports
from tools.release_family_source_api import ADAPTER, resources as fetch_resources

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / 'contracts/ouf.codelist-exchange.v1'
MANIFEST = expected(PACKAGE / 'manifest.json')
PACKAGE_V2 = PACKAGE.with_name('ouf.codelist-exchange.v2')
MANIFEST_V2 = expected(PACKAGE_V2 / 'manifest.json')
PACKAGE_V3 = PACKAGE.with_name('ouf.codelist-exchange.v3')
MANIFEST_V3 = expected(PACKAGE_V3 / 'manifest.json')
# Counts and questions about the rows of a file, as Onboarding publishes them. Unchanged copy.
ROW_OUTCOME = PACKAGE.with_name('ouf.csv-row-outcome.v1') / 'ouf.csv-row-outcome.v1.schema.json'
ROW_OUTCOME_SHA256 = expected(ROW_OUTCOME)
ROLES = dict(M='mcp', S='semantic', O='onboarding', I='ingestion', U='udp')
SERVICES = dict(S='ouf-semantic-registry', O='ouf-onboarding', I='ouf-ingestion-runtime',
                U='ouf-udp-object-resolution', SOURCE=ADAPTER)


def load_exchange(package=PACKAGE, manifest=MANIFEST):
    raw = (package / 'manifest.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest:
        raise ValueError('unrecognized exchange manifest')
    files = {path.name: path.read_bytes() for path in package.iterdir() if path.name != 'manifest.json'}
    if {k: 'sha256:' + hashlib.sha256(v).hexdigest() for k, v in files.items()} != json.loads(raw)['files']:
        raise ValueError('exchange package drift')
    # Ingestion CodelistExchange applies this transport amendment after manifest verification.
    # A full 4096-character cursor must fit alongside the signed context and JSON framing.
    contract = json.loads(files['routes.json'])
    probe = contract['routes']['PROBE_SNAPSHOT']
    if contract['contract'] == 'ouf.codelist-exchange.v1':
        if probe['responseBytes'] != 65536:
            raise ValueError('unexpected v1 snapshot probe limit')
    else:
        probe['responseBytes'] = 65536
    return contract, json.loads(files['exchange.schema.json'])['$defs']


def definitions(schema, names, local_key, *, apisix=False, namespace=''):
    """Compile the transitive closure of local pointers, including array indexes."""
    result = {}
    pending = [name for name in names if name]

    def project(value):
        if isinstance(value, list):
            return [project(v) for v in value]
        if not isinstance(value, dict):
            return value
        if not local_key and value.get('const') == 'LOCAL_KEY':
            return {'not': {}} if apisix else False
        if '$ref' in value:
            pending.append(value['$ref'])
        result = {k: project(v) for k, v in value.items() if k != '$defs'}
        if namespace and '$ref' in result:
            result['$ref'] = '#/$defs/' + namespace + '/$defs/' + result['$ref'][8:]
        return result

    while pending:
        name = pending.pop()
        if name in result:
            continue
        if name.startswith('#/$defs/'):
            value = schema
            for part in name[8:].split('/'):
                value = value[int(part)] if isinstance(value, list) else value[part]
        else:
            value = schema[name]
        result[name] = project(value)
    return result


def row_outcome():
    """The closed schema without references, so that its pointers never meet those of the exchange packages."""
    raw = ROW_OUTCOME.read_bytes()
    if hashlib.sha256(raw).hexdigest() != ROW_OUTCOME_SHA256:
        raise ValueError('unrecognized row outcome schema')
    schema = json.loads(raw)

    def inline(value):
        if isinstance(value, list):
            return [inline(v) for v in value]
        if not isinstance(value, dict):
            return value
        if '$ref' in value:
            return inline(schema['$defs'][value['$ref'].removeprefix('#/$defs/')])
        return {k: inline(v) for k, v in value.items()}

    return inline({k: v for k, v in schema.items() if k in ('type', 'additionalProperties', 'required', 'properties')})


def published_practice(v3):
    """The members that RowCsvPractice.row adds once the data are visible. Check the THS link locally."""
    from tools.release_family_row_model import closed

    summary = v3['chat']['oneOf'][1]['properties']
    fields = closed(**{name: summary[name] for name in
                       ('publishedDataUrl', 'visibilityUrl', 'publicColumns', 'publicColumnOrdinals', 'closedByOther')})
    count = {'type': 'integer', 'minimum': 0}
    label = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
    link = rf'^https://{label}(?:\.{label})*(?::[1-9][0-9]{{0,4}})?/[^\s\\\x00-\x1f\x7f]+$'
    data = closed(status={'enum': ['ACTIVE', 'HELD', 'STOPPED', 'OFF']},
                  reviewUrl=summary['publishedDataUrl'], url={'type': ['string', 'null'], 'pattern': link},
                  rows=count, toDecide=count, excludedByPerson=count, excludedByRule=count)
    data['required'] = ['status', 'reviewUrl', 'url', 'rows']
    data['dependentRequired'] = {'excludedByRule': ['excludedByPerson', 'toDecide']}
    data['allOf'] = [
        {'if': {'properties': {'status': {'const': 'ACTIVE'}}},
         'else': {'properties': {'excludedByPerson': False, 'excludedByRule': False}}},
        {'if': {'properties': {'status': {'enum': ['OFF', 'STOPPED']}}},
         'then': {'properties': {'url': {'type': 'null'}}}},
    ]
    fields['properties']['openData'] = data
    fields['required'] = ['publishedDataUrl']
    fields['dependentRequired'] = {**v3['chat']['oneOf'][1]['dependentRequired'], 'closedByOther': ['visibilityUrl']}
    return fields


def literal(value):
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    if ']==]' in data:
        raise ValueError('invalid Lua delimiter')
    return '[==[' + data + ']==]'


def document_guard(schema, names, local_key, script, additional=(), *, turns=False, references=False,
                   csv_external_discovery_v2=False, delivery=False):
    triple = len(additional) == 2
    scripts = ('source_api_json.lua', 'codelist_schema.lua', script)
    source = '\n'.join(lua_source(name, csv=True, csv_reader_proofs=True, dual=bool(additional), triple=triple,
                                  turns=turns, references=references, delivery=delivery,
                                  csv_external_discovery_v2=csv_external_discovery_v2) for name in scripts)
    graph = definitions(schema, names, local_key)
    if additional:
        graph = [graph] + [definitions(other, names, local_key) for other in additional]
        source = source.replace('__SELECT_PROFILE__', lua_source('codelist_profile.lua', triple=triple))
    return ("return function(conf, ctx)\nlocal cjson = require('cjson.safe')\n"
            + source.replace('__DEFS__', literal(graph))
            + '\nend')


def semantic_variants(legacy, schema, action, local_key, readers, version=1):
    from tools.apisix_request_schema import apisix_dialect
    from tools.release_family_row_model import EXTENSIONS, NO_LOCAL_KEY, closed, props, technical_plan

    defs = {}
    namespace = f'exchange{version}' if version > 1 else ''
    profile = extension_schema(f'ouf.codelist.v{version}') if namespace else EXTENSIONS
    fields = dict(legacy['properties'], extensions=profile)
    if action != 'csv-evidence':
        key = 'basis' if action == 'assess' else 'model'
        # Use the v2 branch only. Its local references are rooted in the exchange package.
        root = '#/$defs/model/oneOf/1'
        manifest = '#/$defs/proof/properties/manifest'
        graph = definitions(schema, [root, manifest if action == 'attest' else None],
                            local_key, apisix=True, namespace=namespace)
        model = fields[key] = graph.pop(root)
        if key == 'basis':
            model['required'].remove('result')
            del model['properties']['result']
        else:
            fields['manifest'] = graph.pop(manifest)
            fields['generation'] = schema['generation']
        if local_key:
            model['allOf'].append(props(plan={'anyOf': [props(leaves=NO_LOCAL_KEY), technical_plan('leaves')]}))
        for ref, value in graph.items():
            target = defs
            *parents, leaf = ref[8:].split('/')
            for part in parents:
                target = target.setdefault(part, {})
            target[leaf] = value
    variants = [closed(**fields)]
    if readers:
        variants.append(closed(**fields, batchId=schema['readerBatch'], expectedRevision=schema['readerRevision']))
    return apisix_dialect({'oneOf': variants, '$defs': {namespace: {'$defs': defs}} if namespace else defs},
                          csv_local_key=True)


def semantic_body(body, schema, action, local_key, readers, additional=()):
    # Identical local pointer names in each owner package can describe different leaves.
    legacy = dict(body)
    historical = legacy.pop('$defs', {})
    extended = semantic_variants(legacy, schema, action, local_key, readers)
    for version, owner in enumerate(additional, 2):
        other = semantic_variants(legacy, owner, action, local_key, readers, version)
        extended['oneOf'].extend(other['oneOf'])
        extended['$defs'].update(other['$defs'])
    if readers:
        # A typed column binds the batch and its revision even when no column uses a vocabulary.
        extended['oneOf'].insert(0, dict(
            legacy, required=[*legacy['required'], 'batchId', 'expectedRevision'],
            properties=dict(legacy['properties'], batchId=schema['readerBatch'],
                            expectedRevision=schema['readerRevision'])))
    return {'oneOf': [legacy, *extended['oneOf']], '$defs': historical | extended['$defs']}


def extension_schema(*profiles):
    return {'type': 'array', 'minItems': 1, 'maxItems': 1, 'items': {'enum': list(profiles)}}


def bind_ordinary(templates, schema, local_key, additional=(), *, large=False):
    from tools.release_family_row_model import COUNTER, EXTENSIONS, closed, props, technical_plan

    readers = 'row-model-assess-ready' in templates
    extensions = EXTENSIONS
    if additional:
        extensions = extension_schema(*(f'ouf.codelist.v{i}' for i in range(1, len(additional) + 2)))
        for owner in ('onboarding', 'authorization'):
            plugins = templates['row-model-udp-installed-' + owner]['plugins']
            plugins['request-validation']['body_schema']['properties']['extensions'] = extensions
    for action in ('assess', 'attest', 'csv-evidence'):
        plugins = templates['row-model-' + action]['plugins']
        validation = plugins['request-validation']
        validation['body_schema'] = semantic_body(validation['body_schema'], schema, action, local_key, readers, additional)
        if action != 'csv-evidence':
            names = ['#/$defs/model/oneOf/1', '#/$defs/proof/properties/extensions']
            if action == 'attest':
                names.append('#/$defs/proof/properties/manifest')
            guard = document_guard(schema, names, local_key, 'codelist_model.lua', additional)
            plugins['serverless-pre-function']['functions'].append(guard)

    for action in ('ingestion-mapping-compatibility', 'udp-mapping-compatibility', 'udp-onboarding-install'):
        plugins = templates['row-model-' + action]['plugins']
        body = plugins['request-validation']['body_schema']
        install = action == 'udp-onboarding-install'
        candidate = body['properties']['candidate'] if install else body
        fields = candidate['properties']
        fields['evidence']['properties']['extensions'] = extensions
        fields['publication']['properties']['extensions'] = extensions
        if install and additional:
            proofs = fields['evidence']['properties']['attestations']
            proofs['items']['properties']['extensions'] = extensions
        if len(additional) > 1:
            # Consent to public links (D-183). codelist_install.lua requires it in both documents.
            fields['evidence']['properties']['thsApproval']['oneOf'][0]['properties']['openLinksV1'] = {'const': True}
            if local_key:
                # INSTALL lifts the definitions of its candidate to the root of the body.
                body['$defs']['mapping']['properties']['openLinksV1'] = {'enum': [True]}
        if local_key:
            # The historical local-key schemas predate the negotiated leaf.
            candidate['anyOf'].append({'required': ['asset'], **props(
                mapping=technical_plan('include'),
                evidence={'required': ['extensions'], **props(model=props(plan=technical_plan('leaves')))})})
        names = ['check', 'checkINGESTION_RUNTIME', 'checkUDP'] if install else ['check']
        plugins['serverless-pre-function']['functions'].append(
            document_guard(schema, names, local_key, 'codelist_install.lua', additional, turns=large))

    # The owner schema adds only these counters. Recipients require them exactly when the bundle has codelists.
    count = {**COUNTER, 'minimum': 0}
    for owner in ('udp', 'onboarding'):
        plugins = templates[f'row-model-{owner}-lot-outcomes']['plugins']
        body = plugins['request-validation']['body_schema']
        body['properties']['pendingSummary'] = closed(codes=count, occurrences=count)
        if len(additional) > 1:
            plugins['request-validation']['body_schema'] = three_class_outcome(body, count)

    plugins = templates['row-model-lot-preflight']['plugins']
    plugins['request-validation']['body_schema']['properties']['extensions'] = extensions
    plugins['serverless-pre-function']['functions'].append(
        document_guard(schema, ['preflight'], local_key, 'codelist_preflight.lua', additional))


def three_class_outcome(body, count):
    """With the v3 profile a controlled column also reports its three classes and the values in doubt. Never a value."""
    from tools.release_family_row_model import closed

    body = copy.deepcopy(body)
    counts = closed(**dict.fromkeys(('positive', 'negative', 'doubt', 'missing', 'total'), count))
    text = {'type': 'string', 'minLength': 1, 'maxLength': 512}
    body['$defs']['measure']['properties']['summary'] = closed(
        contract={'const': 'ouf.codelist.summary.v3'}, status={'enum': ['VERIFIED', 'VERIFIED_PARTIAL']},
        rows=counts, distinct=counts, route=text, meaning=text, explanation=text)
    body['properties']['anomalies']['items']['properties']['code']['enum'].append('DOUBT')
    return body


def meaning_proposal(schema):
    """Admit the meaning card beside the proposal, with the leaves of the same profile."""
    from tools.release_family_row_model import meaning_offers

    propose = copy.deepcopy(schema['propose'])
    propose['properties']['Arguments']['properties']['meaningOffers'] = meaning_offers(
        '#/$defs/model/$defs/', '#/$defs/proposedBasis/properties/plan/properties/leaves/items')
    return {**schema, 'propose': propose}


def plain_answer(schema):
    """With the card a checked table may hold no vocabulary, hence no summaries. Onboarding answers with its reduced model."""
    from tools.release_family_row_model import UUID, closed

    waiting, checked = schema['chat']['oneOf']
    plain = copy.deepcopy(checked)
    fields = plain['properties']
    revision = fields['revision']
    for name in ('basisHash', 'revision', 'codelistSummaries'):
        del fields[name]
        plain['required'].remove(name)
    digest = schema['pinChat']['properties']['profileHash']
    fields['model'] = closed(contract={'const': 'ouf.row-model.v2'}, analysisId=UUID, revision=revision,
                             result=closed(status=fields['state'], binding=closed(profileHash=digest, basisHash=digest)))
    plain['required'].append('model')
    return {**schema, 'chat': {'oneOf': [waiting, checked, plain]}}


def reader_versions(schema):
    """Admit every proof contract of the table. Pointers into readerProofs/properties must keep resolving."""
    from tools.release_family_row_model import props

    transports = reader_transports()
    proofs = copy.deepcopy(schema['readerProofs'])
    if proofs != transports[READER_PROOFS_DEFAULT]:
        raise ValueError('unexpected exchange reader proofs')
    base = proofs['properties']
    base['contract'] = {'enum': list(transports)}
    del base['columns']['items']
    later = sorted({name for transport in transports.values() for name in transport['properties']} - base.keys())
    base.update({name: {} for name in later})

    def version(contract, transport):
        rules = transport['properties']
        # A closed transport requires all its fields: counting them excludes those of the other versions.
        return {'required': transport['required'], 'maxProperties': len(transport['required']),
                **props(contract={'const': contract}, columns={'items': rules['columns']['items']},
                        **{name: rules[name] for name in later if name in rules})}

    proofs['oneOf'] = [version(contract, transport) for contract, transport in transports.items()]
    propose = copy.deepcopy(schema['propose'])
    marker = propose['properties']['Arguments']['if']['properties']['basis']['properties']['evidence']['contains']
    if marker['properties']['ref'] != {'const': READER_PROOFS_DEFAULT}:
        raise ValueError('unexpected exchange reader marker')
    marker['properties']['ref'] = {'enum': list(transports)}
    return {**schema, 'readerProofs': proofs, 'propose': propose}


def probe_responses(defs, rows):
    """Extend only the response slot paired with its own PROBE request."""
    for operation, states in (
        ('READ', ['REVOKED', 'DELETED', 'SUPERSEDED', 'STALE_TARGET']),
        ('MANDATE', ['REVOKED', 'EXPIRED']),
    ):
        name = 'ready' + operation
        if not any(r['request'] == 'probe' + operation and r['response'] == name for r in rows):
            continue
        ready = defs[name]
        terminal = copy.deepcopy(ready)
        terminal['required'].append('contract')
        fields = terminal['properties']
        fields.update(contract={'const': f'ouf.codelist.probe-{operation.lower()}-terminal.v1'},
                      status={'enum': states}, healthy={'const': False})
        fields['fence']['minimum'] = 1
        defs = {**defs, name: {'oneOf': [ready, terminal]}}
    return defs


def exchange_routes(installation, resources, *, local_key, dual=False, triple=False, meaning_review=False,
                    large=False, version=None, references=False, csv_external_discovery_v2=False):
    from tools.release_family_row_model import workload_bindings
    contract, schema = load_exchange()
    dual = dual or triple
    packages = [load_exchange(PACKAGE_V2, MANIFEST_V2)] if dual else []
    if triple:
        packages.append(load_exchange(PACKAGE_V3, MANIFEST_V3))
    additional = [defs for _, defs in packages]
    # Release options never change the pinned packages, only the graphs compiled for these routes.
    exchanged = [schema, *additional]
    if version:
        for index, defs in enumerate(exchanged, 1):
            version.exchange(defs, index)
    # Both doors admit the same proofs, and only in a release with the readers.
    readers = 'row-model-assess-ready' in {row['id'] for row in resources}
    if readers:
        exchanged = [reader_versions(defs) for defs in exchanged]
    if meaning_review:
        exchanged = [meaning_proposal(plain_answer(defs)) for defs in exchanged]
    if dual:
        newer = packages[-1][0]
        def transport(matrix):
            return {key: {k: v for k, v in spec.items() if k not in ('requestBytes', 'responseBytes', 'request')}
                    for key, spec in matrix['routes'].items()}
        if any(transport(contract) != transport(matrix) for matrix, _ in packages):
            raise ValueError('incompatible exchange transport')
    grouped = {}
    for case, spec in contract['routes'].items():
        grouped.setdefault((spec['method'], spec['path']), {})[case] = spec
    fetch, = fetch_resources(installation)
    templates = {row['id']: row['body'] for row in resources}
    bind_ordinary(templates, schema, local_key, additional, large=large)
    workload = workload_bindings(installation, True, True)

    def exchange_guard(turns, versioned):
        source = '\n'.join(lua_source(name, csv=True, csv_reader_proofs=True, dual=dual, triple=triple, turns=turns,
                                      meaning_review=meaning_review, reader_versions=readers,
                                      csv_version=versioned, delivery=delivery) for name in (
            'delegation.lua', 'source_api_json.lua', 'codelist_schema.lua', 'tls_identity.lua', 'codelist_exchange.lua'))
        if meaning_review:
            source = source.replace('__MEANING_OFFERS__', lua_source('meaning_offers.lua'))
        if dual:
            source = source.replace('__SELECT_PROFILE__', 'local graphs = defs')
            source = source.replace('__VERIFY_V2__', lua_source('codelist_verify_v2.lua', triple=triple))
        if triple:
            public = chat_outcome()
            reasons = row_outcome()['properties']['reasons']['items']['properties']['code']
            if public['properties']['reasons']['items'] != reasons:
                raise ValueError('row outcome reasons drift')
            source = source.replace('__ROW_OUTCOME__', literal(public))
            source = source.replace('__PUBLISHED_PRACTICE__', literal(published_practice(additional[-1])))
        if versioned:
            source = source.replace('__VALID_ASSET__', version.asset_guard())
            source = source.replace('__VERSION_FAILURE__', version.failures())
        return source

    for (method, path), variants in grouped.items():
        name, first = next(iter(variants.items()))
        delivery = csv_external_discovery_v2 and first['request'] == 'propose'
        route_id = 'codelist-' + name.lower().replace('_', '-')
        route = copy.deepcopy(fetch['body'])
        route.update(name=route_id, host=installation('gateway.rowModel.exchangeHost'), uri=path,
                     methods=[method], vars=[['host', '~=', fetch['body']['host']]])
        labels = route['labels'] = {**workload, 'ouf-installation': installation('installationId'),
                                    'ouf-exposure': 'internal',
                                    'ouf-contract-sha256': MANIFEST, 'ouf-mediation': contract['contract'],
                                    'ouf-owner-response-limit': str(max(v['responseBytes'] for v in variants.values()))}
        if any(v['from'] == 'M' for v in variants.values()):
            template = templates['row-model-create' if name == 'OPEN' else 'row-model-pin']
            labels.update({key: template['labels'][key] for key in INSTALLATION_LABELS.values()})
            if triple or name == 'PROPOSE':
                # The only host whose review link may cross in a refusal.
                labels['ouf-ths-host'] = installation('gateway.publicApiHost')
        plugins = route['plugins']
        oidc = plugins['openid-connect']
        scopes = sorted({v['scope'] for v in variants.values()})
        if method == 'HEAD':
            del plugins['openid-connect']  # dedicated certificate scope, no bearer
            labels['ouf-capability'] = first['scope']
        elif len(scopes) == 1:
            oidc['required_scopes'] = scopes
        else:
            # OIDC requires ALL listed scopes. Lua checks the single scope of the selected variant.
            del oidc['required_scopes']
        rules = []
        versions = [variants]
        if dual:
            labels.update({'ouf-contract-sha256': MANIFEST_V2, 'ouf-contract-v1-sha256': MANIFEST,
                           'ouf-mediation': newer['contract']})
            if triple:
                labels.update({'ouf-contract-sha256': MANIFEST_V3, 'ouf-contract-v2-sha256': MANIFEST_V2})
            for matrix, _ in packages:
                versions.append({key: matrix['routes'][key] for key in variants})
        for index, group in enumerate(versions, 1):
            for v in group.values():
                if any(v[k] != first[k] for k in ('to', 'path', 'method', 'success', 'pending', 'idempotencyKey')):
                    raise ValueError('ambiguous exchange route')
                row = dict(caller=ROLES[v['from']], scope=v['scope'], request=v['request'] or '',
                           response='pinCsvAnswer' if v['response'] == 'pinCsv' else v['response'] or '',
                           limit=v['responseBytes'])
                if dual:
                    row.update(version=index, requestLimit=v['requestBytes'])
                if row not in rules:
                    rules.append(row)
        policy = dict(rules=rules, pending=first['pending'], keyed=first['idempotencyKey'] == 'H(body)',
                      native=first['to'] == 'SOURCE', abstention=first.get('abstention'),
                      transient=contract['transient'], permanent=contract['permanent'])

        def graph(defs, rows):
            defs = probe_responses(defs, rows)
            if any(row['caller'] == 'mcp' for row in rows):
                defs = exchange_chat(defs, readers)
                if references:
                    from tools.release_family_references import review_pending
                    review_pending(defs)
            if any(row['request'] == 'propose' for row in rows):
                from tools.release_family_row_model import STOP_ARGUMENTS, STOP_RESPONSE
                proposal = copy.deepcopy(defs['propose'])
                fields = proposal['properties']
                fields['Arguments'] = {'oneOf': [fields['Arguments'], STOP_ARGUMENTS]}
                defs['propose'] = proposal
                defs['proposed']['oneOf'].append(STOP_RESPONSE)
                if delivery:
                    from tools.csv_discovery import DELIVERY, RECORDED
                    fields['Arguments']['oneOf'].append(DELIVERY)
                    defs['proposed']['oneOf'].append(RECORDED)
            names = [r[k] for r in rows for k in ('request', 'response')]
            if 'propose' in names:
                names.append('returnedRows')
            return definitions(defs, names + [first.get('abstention')], local_key)

        if dual:
            policy.update(transient=newer['transient'], permanent=newer['permanent'])
            graphs = [graph(defs, [r for r in rules if r['version'] == i])
                      for i, defs in enumerate(exchanged, 1)]
            labels['ouf-owner-response-limit'] = str(max(r['limit'] for r in rules))
        else:
            graphs = graph(exchanged[0], rules)
        source = exchange_guard(large and route_id in CANDIDATES,
                                bool(version and name in ('OPEN', 'CHECK_I', 'CHECK_U')))
        body = source.replace('__POLICY__', literal(policy)).replace('__DEFS__', literal(graphs))
        plugins['serverless-post-function']['functions'] = ['return function(conf, ctx)\n'
            "local route = ctx.matched_route.value\n"
            "local labels = route.labels\n"
            "local DELEGATION_KEY_ENV = labels['ouf-delegation-key-env']\n" + body + '\nend']
        plugins['client-control']['max_body_size'] = max(v['requestBytes'] for g in versions for v in g.values())
        quota = plugins['limit-count']
        quota['_meta']['priority'] = -1999
        quota.pop('rejected_msg', None)
        quota.update(key=route_id, count=installation('gateway.rateLimits.rowModel.count'),
                     time_window=installation('gateway.rateLimits.rowModel.timeWindowSeconds'))
        plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
        service = SERVICES[first['to']]
        host = installation('services.bindings.' + service)
        route['upstream'].update(upstream_host=host, nodes=[
            dict(host=host, port=installation('services.ports.' + service), weight=1)])
        yield {'kind': 'routes', 'id': route_id, 'body': route}
