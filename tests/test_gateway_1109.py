"""Cross-module response contracts. No sockets or running owner services."""
from copy import deepcopy
from hashlib import sha256
import os
from pathlib import Path
import re

import pytest

from tests import test_codelist_exchange as ex, test_csv_discovery_gateway as csv
from tests.test_codelist_meaning_review import review, seal
from tests.test_csv_release_routes import matches, recovery
from tests.test_csv_version import ask
from tests.test_execute_delegation import Denied, Engine, human
from tests.test_release_family_open_data import handler
from tools.analysis_batch_protocol import verify_binding


WAITS = (408, 425, 429, 500, 502, 503, 504, 507, 599)


def stop(reason='INCOMPATIBLE'):
    q = deepcopy(ex.CASES['PROPOSE']['request'])
    args = q['body']['Arguments']
    del args['basis']
    args.update(originRevision=1, originBasisHash='a'*64, targetStop=reason)
    q['headers']['Idempotency-Key'] = args['commandKey']
    answer = dict(state='TARGET_STOPPED', requestId=args['commandKey'], targetStop=reason,
                  owner='HUMAN_THS', replacementChallengeId=csv.gw.uid())
    return seal(q), dict(status=200, headers={'Content-Type': 'application/json'}, body=answer)


def receipt(proof, raw, key):
    signed = verify_binding(proof.decode(), csv.gw.OWNER_KEY.encode(), 'ouf-source-api-owner-v1', 'bad')
    assert signed['bodyHash'] == sha256(raw).hexdigest()
    assert signed['idempotencyKey'] == key and signed['capability'] == csv.REVIEW
    assert signed['path'] == '/api/internal/v2/onboarding/row-model/propose'
    assert signed['method'] == 'POST' and signed['purpose'] == 'source-api-owner'


@pytest.mark.parametrize('reason', ['INCOMPATIBLE', 'CATALOG_CHANGED', 'VERIFICATION_FAILED'])
def test_stop(review, reason):
    q, s = stop(reason)
    args = q['body']['Arguments']
    raw = ex.wire(q['body']).ljust(65536)
    code, body, headers, calls, _ = ex.invoke(review, 'PROPOSE', request=q, response=s, raw=raw)
    assert (code, body, headers[b'Cache-Control']) == (200, ex.wire(s['body']), b'no-store')
    call, = calls
    assert call[b'body'] == raw
    assert call[b'headers'][b'Idempotency-Key'] == args['commandKey'].encode()
    receipt(call[b'headers'][b'X-OUF-Source-Api-Receipt'], raw, args['commandKey'])
    engine = csv.delegated(review['row-model-propose'], csv.REVIEW, args, source=None, padding=65536)
    assert len(engine.body) == 65536
    receipt(engine.headers[b'x-ouf-source-api-receipt'], engine.body, args['commandKey'])
    assert ask(engine, engine.owner_hook, s['body'])[:2] == (200, body)
    wrong = dict(s['body'], requestId=csv.gw.uid())
    assert ask(engine, engine.owner_hook, wrong)[0] == 502
    assert ex.invoke(review, 'PROPOSE', request=q, response=dict(s, body=wrong))[0] >= 400


def test_stop_closed(review):
    original, _ = stop()
    route = review['row-model-propose']
    for extra in [dict(basis={}), dict(meaningOffers={}), dict(values=[]), dict(targetStop='OTHER'),
                  dict(targetStop=False), dict(originRevision=0), dict(originBasisHash='F'*64)]:
        q = deepcopy(original)
        args = q['body']['Arguments']
        args.update(extra)
        result = ex.invoke(review, 'PROPOSE', request=seal(q))
        assert result[0] == 400 and not result[3]
        with pytest.raises(Denied):
            csv.delegated(route, csv.REVIEW, args, source=None)
    for options in [dict(delegated=False), dict(token={'source_id': 'foreign'}),
                    dict(raw=ex.wire(original['body']).ljust(65537))]:
        result = ex.invoke(review, 'PROPOSE', request=original, **options)
        assert result[0] == (413 if 'raw' in options else 403) and not result[3]
    for key in (None, csv.gw.uid()):
        q = deepcopy(original)
        if key:
            q['headers']['Idempotency-Key'] = key
        else:
            del q['headers']['Idempotency-Key']
        assert ex.invoke(review, 'PROPOSE', request=q)[0] == 400
    for changes in (dict(source='foreign'), dict(source=None, padding=65537), dict(source=None, scope='wrong')):
        with pytest.raises(Denied):
            csv.delegated(route, csv.REVIEW, original['body']['Arguments'], **changes)


@pytest.mark.parametrize('status', WAITS)
def test_wait_relays(review, status):
    outgoing = 503 if status == 408 else status
    env, run = handler()
    env.response.status = status
    env.response.headers['Retry-After'] = '137'
    run()
    assert (env.ngx.status, env.ngx.header['Retry-After']) == (outgoing, '137')
    engine, _ = recovery(review, status=status, delay=b'137')
    assert (engine.status, engine.lua.globals()[b'ngx'][b'header'][b'Retry-After']) == (outgoing, b'137')
    q, _ = stop()
    s = dict(status=status, headers={'Retry-After': '137'}, body=None)
    code, _, h, *_ = ex.invoke(review, 'PROPOSE', request=q, response=s)
    assert (code, h[b'Retry-After']) == (outgoing, b'137')
    sent = csv.delegated(review['row-model-propose'], csv.REVIEW, q['body']['Arguments'], source=None)
    assert ask(sent, sent.owner_hook, b'', status, '137')[::2] == (outgoing, b'137')


@pytest.mark.parametrize('path,query', [
    ('/api/onboarding/v1/sources', 'after=source-1&limit=10'),
    ('/api/trusted-human/v1/authorization/capabilities', 'limit=10&offset=20'),
])
def test_owner_query_and_response(review, path, query):
    route, = (r for r in review.values() if matches(r, '127.0.0.1', 'GET', path))
    plugins = route['plugins']
    engine = Engine(human(), {}, uri=path)
    ngx = engine.lua.globals()[b'ngx']
    target = (path + '?' + query).encode()
    ngx[b'var'][b'request_uri'] = target
    ngx[b'var'][b'args'] = query.encode()
    ngx[b'var'][b'request_method'] = b'GET'
    ex.gw.execute(engine, route, ('serverless-pre-function', 'serverless-post-function'))
    assert ngx[b'var'][b'request_uri'] == target and ngx[b'var'][b'args'] == query.encode()
    assert plugins.get('proxy-rewrite', {}).get('uri', path) == path
    assert 'response-rewrite' not in plugins
    for phase in ('serverless-pre-function', 'serverless-post-function'):
        assert plugins[phase]['phase'] in ('rewrite', 'access')


# Include every X-OUF literal, even if a future name has no obvious pagination keyword.
OTHER_HEADERS = set("""
authorization-receipt csrf csv-personal-checked installation-checksum installation-revision
lot-state managed-file-receipt permission-wait projection-purpose retryable review-actor
source-api-receipt source-binding source-epoch source-revision-receipt source-schema-version
startup wait-tool content-hash file-hash lake-receipt media-type run-id source-id
udp-acquisition-receipt udp-codelist-doubts-receipt udp-search-receipt actor-type
analysis-batch-start analysis-discovery-binding authentication-context-ref authorization-decision-ref
capability-id csv-practice-ref csv-profile-binding csv-profile-hash delegation delegation-verified
external-role-refs file-id gateway-verified granted-scopes principal-id service-principal tenant-id
token-audience token-issuer
""".split())
SIGNALS = {
    "x-ouf-analysis-mandate-authorization": {"mandate_recovery.go"},
    'x-ouf-has-more': {'OnboardingApi.java', 'AuthorizationAdminApi.java'},
    'x-ouf-truncated': {'ServingApi.java', 'AuthorizedPage.java'},
    'x-ouf-partial': {'ServingApi.java', 'AuthorizedPage.java'},
    # The two governance lists have no gateway route: only the retired R2F page called them.
    'x-ouf-continuation': {'ServingApi.java', 'GraphApi.java', 'SpatialApi.java', 'RelatedSearchApi.java',
                           'AuthorizedPage.java', 'PropertyGovernanceApi.java', 'GeometryGovernanceApi.java'},
    'x-ouf-catalog-filtered': {'GatewaySourceApiClient.java'},
    'content-range': {'OpenDataPublic.java'},
    'x-ratelimit-reset': {'GatewayReadPacing.java'},
    'x-ouf-onboarding-delegation': {'RowControlGateway.java'},
    'x-ouf-udp-csv-differences-receipt': {'CsvDifferences.java'},
    'x-ouf-udp-reference-preview-receipt': {'ReferenceApi.java'},
    'x-ouf-udp-reference-binding-receipt': {'ReferenceApi.java'},
}
HEADER = re.compile(r"""['"\x60]((?:x-ouf-[\w-]+|content-range|x-ratelimit-reset|retry-after|(?:x-|ouf-)[\w-]*(?:more|truncat|cursor|next|partial|page|total|continu|incomplete|offset|filter)[\w-]*))['"\x60]""", re.I)


SPRING_WAIT = {
    'onboarding': 'AnalysisMandateApi CsvDatabaseResolver RowAuthorityApi '
                  'RowCsvReadinessApi RowModelApi SourceApiMcpApi',
    'udp': 'ApiPropertyRetirement CodelistDoubtsApi CodelistWait CsvOwnerFailures CsvVersionApi '
           'LotControl LotGroupApi LotHeadApi ReferenceApi',
    'mcp': '',
}
WAIT_FILES = {
    'onboarding': ("""AnalysisMandateRights CodelistDoubtsThsApi GatewayManagedFileObjectStore GatewaySourceApiClient
        IamKeys KeycloakMandateIam ManagedActivationCoordinator ManagedFilePickerPage
        MinioManagedFileStagingStore PublishedDataThsApi ReferenceDoubtsThsApi ReferenceThsApi
        RegistryDatatypeResolver RowCsvVersionThsApi
        RowControlGateway RowSemantic StartupAvailability
        TableReviewOwner ThsErrors ThsRetryAfter UdpIdentityActivationVerifier WorkflowThsApi profile-recovery
        codelist-doubts file-expiry managed-file-picker open-data permissions published-data references session table-review
        workflow-review""",
        "ReferenceThsApi RowCsvVersionThsApi StartupAvailability ThsRetryAfter"),
    'udp': ("""CodelistExchange HandoffApi IamKeys LotRetry LotServing MaterializationRecoveryService
        ObjectSearchReceiptFilter OpenDataPublic OwnerResponseFilter PublishedRuntimeConfiguration S3LakeObjectStorageAdapter StartupAvailability""",
        "HandoffApi LotServing MaterializationRecoveryService ObjectSearchReceiptFilter OpenDataPublic "
        "OwnerResponseFilter StartupAvailability"),
    'mcp': ("""analysis_table_draft batch_mandate clients owner_due probe startup token_source""",
        "analysis_table_draft startup"),
}


def test_source_contract(review):
    checkout = os.environ.get('OUF_ONBOARDING_CHECKOUT')
    if not checkout:
        pytest.skip('Set OUF_ONBOARDING_CHECKOUT to check the three owner trees')
    onb = Path(checkout)
    udp = Path(os.getenv('OUF_UDP_CHECKOUT', onb.parent / 'wt-937'))
    mcp = Path(os.getenv('OUF_MCP_CHECKOUT', onb.parent / 'wt-900'))
    found = {}
    files = {}
    trees = {'onboarding': (onb / 'src/main',), 'udp': (udp / 'src/main',), 'mcp': (mcp / 'internal', mcp / 'cmd')}
    for module, roots in trees.items():
        waits, writers = set(), set()
        for root in roots:
            assert root.is_dir(), root
            for path in root.rglob('*'):
                if path.suffix not in {'.java', '.js', '.html', '.mjs', '.ts', '.go'} or path.name.endswith('_test.go'):
                    continue
                text = path.read_text(encoding='utf-8')
                text = re.sub(r'(?:org\.springframework\.http\.)?HttpHeaders\.RETRY_AFTER', '"Retry-After"', text)
                for name in HEADER.findall(text.lower()):
                    if name == 'retry-after':
                        waits.add(path.stem)
                        if re.search(r'\.(?:header|setHeader|set|add)\(\s*"Retry-After"', text, re.I):
                            writers.add(path.stem)
                    elif name.removeprefix('x-ouf-') not in OTHER_HEADERS:
                        found.setdefault(name, set()).add(path.name)
                        files[path.name] = text
        declared, producers = WAIT_FILES[module]
        assert waits == set(declared.split()) | set(SPRING_WAIT[module].split()), module
        assert writers == set(producers.split()) | set(SPRING_WAIT[module].split()), module
    assert found == SIGNALS
    for name, mapping, params in [('OnboardingApi.java', '/sources', ('after', 'limit')),
                                  ('AuthorizationAdminApi.java', '/capabilities', ('limit', 'offset'))]:
        method = files[name].split('@GetMapping("' + mapping + '")')[1].split('.header("X-OUF-Has-More"')[0]
        assert tuple(re.findall(r'@RequestParam\([^)]*\).*?\b(?:String|int) (\w+)', method)) == params
    # UDP lineage is owner-only. A new gateway route requires a forwarding test before exposure.
    for suffix in ('/lineage', '/properties/{property}/lineage'):
        path = '/objects/{id}' + suffix
        assert '@GetMapping("' + path + '")' in files['ServingApi.java']
        uri = '/api/udp/v1' + path.replace('{id}', csv.gw.uid()).replace('{property}', 'name')
        assert not any(matches(r, r.get('host'), 'GET', uri) for r in review.values())
    assert 'firstValue("X-Ouf-Catalog-Filtered")' in files['GatewaySourceApiClient.java']


def test_filtered_catalog():
    from types import SimpleNamespace
    from tests.source_api_vertical_fixture import catalog
    from tools.source_api_adapter import interpret, Upstream
    owner = Upstream(200, {'Content-Type': ['application/json']}, ex.wire(catalog()))
    request = SimpleNamespace(resource='COLLECTIONS', collection=None)
    for allowed in (None, {'edicole'}):
        result = interpret(request, SimpleNamespace(collections=allowed), owner)
        assert result.headers.get('X-Ouf-Catalog-Filtered') == ('true' if allowed else None)


def test_wait_source_adapter():
    from types import SimpleNamespace
    from tools.source_api_adapter import interpret
    for status in WAITS:
        response = SimpleNamespace(status=status, headers={'Retry-After': ['137']}, body=b'{}')
        failure = interpret(None, None, response)
        assert (failure.status, failure.headers()) == (status, {'Retry-After': '137'})


def test_probe_without_hint(review):
    s = dict(status=504, headers={}, body=None)
    code, _, headers, *_ = ex.invoke(review, 'READY_VERIFY', response=s)
    assert (code, headers[b'Retry-After']) == (504, b'5')


def test_wait_analysis():
    from types import SimpleNamespace
    from tools.analysis_batch_service import HTTPS, Authorization, Denied
    for status in WAITS:
        client = SimpleNamespace(path='/', post=lambda *a, **kw: (status, b'{}', {'Retry-After': '137'}))
        with pytest.raises(Denied) as error:
            HTTPS.evidence(client, b'{}')
        assert (error.value.status, error.value.retry_after) == (status, '137')
        with pytest.raises(Denied) as error:
            Authorization.command(client, 'read', {})
        assert (error.value.status, error.value.retry_after) == (status, '137')
    client = SimpleNamespace(post=lambda *a, **kw: (500, b'{"code":"REGISTRY_FAILURE"}', {'Retry-After': '137'}))
    with pytest.raises(Denied) as error:
        Authorization.command(client, 'read', {})
    assert (error.value.status, error.value.retry_after) == (500, '137')


def test_response_filters(review):
    # A terminating owner client needs a specific wire test. Direct proxies preserve these fields.
    clients = {p.name for p in Path('tools/lua').glob('*.lua') if "require('resty.http')" in p.read_text(encoding='utf8')}
    assert clients == {'codelist_exchange.lua', 'd245_owner.lua', 'csv_owner_call.lua', 'csv_version_response.lua',
                       'live_catalog.lua', 'mcp_recovery.lua', 'oidc_availability.lua', 'open_data.lua',
                       'search_batch_v2.lua'}
    for name, route in review.items():
        plugins = route['plugins']
        rewrite = plugins.get('response-rewrite', {})
        assert 'status_code' not in rewrite, name
        for field in (*SIGNALS, 'retry-after', 'x-ouf-retryable', 'x-ouf-permission-wait'):
            assert field not in str(rewrite.get('headers', {})).lower(), (name, field)
        for key in ('serverless-pre-function', 'serverless-post-function'):
            hook = plugins.get(key, {})
            if hook.get('phase') in ('header_filter', 'body_filter'):
                for source in hook['functions']:
                    assert not re.search(r'ngx\.status\s*=(?!=)', source), name


def test_open_data_range():
    env, run = handler()
    env.response.status = 206
    env.response.headers['Content-Range'] = 'bytes 1-3/7'
    run()
    assert (env.ngx.status, env.ngx.header['Content-Range']) == (206, 'bytes 1-3/7')


def unchecked_exits(source):
    """Inventory dynamic APISIX exits. Local helpers are reviewed separately below."""
    code = re.sub(r'--[^\n]*', '', source)
    guarded = '__OWNER_EXIT__' in code and 'ngx.status = owner_exit_status(' in code
    for match in re.finditer(r'(?:ngx\.exit|response\.exit)\s*\(\s*|ngx\.status\s*=(?!=)\s*', code):
        arg = code[match.end():].splitlines()[0].strip()
        if re.match(r'(?!408\b)\d{3}\b|ngx\.(?:ERROR|HTTP_OK)\b', arg):
            continue
        if '__OWNER_EXIT__' in code and arg.startswith('owner_exit_status('):
            continue
        if guarded and arg.startswith('ngx.status)'):
            continue
        yield arg
    # APISIX also accepts a bare status without a response document.
    for value in re.findall(r'\breturn\s+(408|(?:\w+\.)*(?:\w*_)?(?:status|code))(?=[ \t]*(?:end\b|;|$))', code, re.M):
        yield 'return ' + value
    for value in re.findall(r'\breturn\s+([\w.]+)\s*,', code):
        if value == '408' or not value.isdigit() and value not in ('false', 'true', 'nil'):
            yield 'return ' + value


def test_only_guarded_owner_exits():
    # The first group originates in local admission, never an owner request.
    # The remaining returns are helper results, including the guard itself.
    local = {
        'admit_schema_change_notice.lua': ['return status'],
        'admit_source_api_fetch.lua': ['return status'],
        'admit_source_api_notice.lua': ['return status'],
        'admit_semantic_workload.lua': ['status) end'],
        # Authority reads transmit HTTP 408, then terminate Lua with 200 after writing the response.
        'd245_owner.lua': ['status'],
        'delegation.lua': ['status', 'status)'],
        'screen_bulk_lot.lua': ['status', 'status)'],
        'screen_csv_version.lua': ['status', 'status)'],
        'source_api_errors.lua': ['status', 'status)'],
        'limit_semantic_provider.lua': ['return status', 'return count'],
        'owner_exit.lua': ['return status'],
        'open_data.lua': ['return status'] * 2,
        'open_data_refusal.lua': ['wrong_method and 405 or 404'],
        'csv_version_owner_failure.lua': ['return status'] * 4,
    }
    for path in Path('tools/lua').glob('*.lua'):
        source = path.read_text(encoding='utf8')
        if re.search(r'''require\s*\(?\s*['"]resty\.http''', source):
            assert '__OWNER_EXIT__' in source and 'owner_exit_status(' in source, path
        if path.name == 'd245_owner.lua':
            assert source.index('ngx.status = status') < source.index('ngx.print(data)') < source.index(
                'if status == 408 then return ngx.exit(200) end') < source.index('return ngx.exit(ngx.status)')
        assert list(unchecked_exits(source)) == local.get(path.name, []), path
    for exit in ('return ngx.exit(response.status)', 'return core.response.exit(code, body)',
                 'return 408', 'return owner.status', 'return 408, body', 'return owner.status, body', 'ngx.status = status'):
        assert list(unchecked_exits('__OWNER_EXIT__\n' + exit)), exit
