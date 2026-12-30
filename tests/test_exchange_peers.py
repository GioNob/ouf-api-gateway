"""Offline owner checks. Read only Git objects, even for a dirty checkout.

Compile the wire functions in isolation. No application, database, HTTP client,
Maven or Go dependency resolution is started. Only use trusted pinned revisions.
"""
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import subprocess

from jsonschema import Draft202012Validator
import pytest

from tests.test_exchange_extensions import PACK, PROFILES, VECTORS, cases, related
from tools.shared_contracts import CONTRACTS

MODULES = ('onboarding', 'udp', 'ingestion', 'mcp', 'semantic')
JAVA = 'src/main/java/it/comune/trieste/ouf/'


@pytest.fixture(scope='module')
def head():
    paths = {m: os.getenv(f'OUF_{m.upper()}_CHECKOUT') for m in MODULES}
    missing = [m for m, path in paths.items() if not path or not Path(path).is_dir()]
    if os.getenv('OUF_REQUIRE_PEERS') == '1':
        assert not missing, missing
        for module in MODULES:
            assert re.fullmatch('[a-f0-9]{40}', os.environ[f'OUF_{module.upper()}_SHA'])
    if missing:
        pytest.skip('Missing local OUF_*_CHECKOUT for ' + ', '.join(missing))

    def git(module, *args):
        path = Path(paths[module]).resolve().as_posix()
        return subprocess.check_output(
            ['git', '-c', 'safe.directory=' + path, '-C', path, '--no-lazy-fetch', *args],
            timeout=30).decode('utf-8')

    pins = {m: git(m, 'rev-parse', '--verify', 'HEAD').strip() for m in MODULES}
    for m, rev in pins.items():
        assert os.getenv(f'OUF_{m.upper()}_SHA', rev) == rev, (m, rev)

    @lru_cache(None)
    def read(module, name):
        if module != 'mcp' and not name.startswith('contracts/'):
            name = JAVA + module + '/' + name + '.java'
        return git(module, 'show', pins[module] + ':' + name)

    return read


def part(text, first, after):
    start = text.index(first)
    return text[start:text.index(after, start)]


def run(cmd, work, data=None, **env):
    result = subprocess.run(cmd, input=data, text=True, capture_output=True, encoding='utf-8',
                            cwd=work, timeout=180, env={**os.environ, **env})
    assert result.returncode == 0, result.stderr
    return result.stdout


@pytest.fixture(scope='module')
def java_wire(head, tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp('java-wire')
    # Compile Ingestion's unmodified validator alongside the wire code from each HEAD.
    jars = Path(os.getenv('OUF_M2', Path.home() / '.m2/repository')) / 'com/fasterxml/jackson/core'
    cp = os.pathsep.join(str(jars / name / v / f'{name}-{v}.jar') for name, v in (
        ('jackson-databind', '2.21.9'), ('jackson-core', '2.21.9'), ('jackson-annotations', '2.21')))
    java = Path(os.environ['JAVA_HOME']) / 'bin' if 'JAVA_HOME' in os.environ else Path()
    (tmp_path / 'CompiledSchema.java').write_text(head('ingestion', 'CompiledSchema'), 'utf-8')
    source = (Path(__file__).with_name('ExchangeWire.java.in')).read_text('utf-8')
    for name, module, file, first, after in [
        ('SEM_POLICY', 'semantic', 'application/RowModelLocalKey', 'static final String POLICY =', '\n'),
        ('SEM_PROOF_TYPES', 'semantic', 'application/CsvReaderProofs', 'record CsvReaderProofs(', '  /**\n   * An invalid cell'),
        ('SEM_PROOF', 'semantic', 'application/CsvReaderProofs', 'static boolean applies(', '  void checkSource('),
        ('SEM_BIND', 'semantic', 'application/CsvDiscoveryProfile', 'boolean typed = head.has("typedColumns")', '    require(schemaHash(source)'),
        ('ONB_SELECT', 'onboarding', 'application/CodelistChatProjection', 'private static ObjectNode select(', '\n  }'),
        ('ONB_READERS', 'onboarding', 'application/CodelistChatProjection', 'static ObjectNode readers(', '\n  }'),
        ('ONB_REDUCE', 'onboarding', 'application/CodelistChatProjection', 'return readers(proofs.transport())', '\n  }'),
        ('ING_DELAY', 'ingestion', 'RetryPolicy', 'static Duration retryAfter(', '\n  }'),
        ('UDP_DELAY', 'udp', 'PublicationAccessFailure', 'static Instant retryAfter(', '\n  }'),
        ('ONB_DELAY', 'onboarding', 'application/RowRetry', 'static final int DAY=', 'static RowDelivery.Transient unavailable'),
        ('IRI', 'udp', 'RelatedSearchService', 'private static boolean invalidIri(', '\n  }'),
        ('MASK', 'onboarding', 'application/RowCsv', 'if (value.length()>MAX_CELL_CHARS) ((ArrayNode)', '\n'),
        ('FREQUENCIES', 'semantic', 'application/RowModelProfile', 'var frequencies = new HashMap<String, Integer>();', 'values.put(field, cells);'),
        ('DECISION', 'semantic', 'adapters/discovery/ProviderFailurePolicy', 'public enum Kind', 'private static final Set<String> BLOCKED_CODES'),
        ('TRANSIENT', 'semantic', 'adapters/discovery/ProviderFailurePolicy', 'static boolean transientStatus(', '\n  }'),
        ('SEM_DELAY', 'semantic', 'adapters/discovery/ProviderFailurePolicy', 'public static Decision http(', '\n  }'),
        ('UDP_CONSTANTS', 'udp', 'CodelistExchange', 'static final String TERMINAL_PROBE', 'private static final SchemaRules CLOSED_READ'),
        ('UDP_REPLY', 'udp', 'CodelistReadApi', 'var q=body.get("request");\n    var answer=', 'if(!"CURRENT".equals(state))return answer;'),
        ('MANDATE', 'onboarding', 'application/CodelistSource', 'var result=JSON.createObjectNode().put("authorized"', '\n  }'),
        ('MANDATE_STATES', 'onboarding', 'application/RowModelArchive', 'enum MandateState', '\n'),
        ('TERMINALS', 'ingestion', 'CodelistExchange', 'static final Set<String> TERMINAL_STATES', 'static void validateTerminalRead'),
        ('RECEIPT', 'udp', 'LotGroupIntake', 'static ObjectNode groupReceipt(', '\n  }\n'),
        ('GROUP', 'ingestion', 'LotBulkContract', 'var rejected=answer.required("rejected")', 'return answer;'),
        ('MARKER', 'onboarding', 'application/RowCsv', 'if (value.length()>MAX_CELL_CHARS) included.', '\n'),
        ('TEXT', 'ingestion', 'ManagedTabularAdapter', 'private static Object evidenceText(', '\n  }\n'),
        ('CELL', 'ingestion', 'LotCells', 'require(cell.isMissingNode()', 'if(!cell.isMissingNode())'),
        ('PAGE', 'onboarding', 'application/RowCsv', 'var page=JSON.createObjectNode().put("profileHash"', 'if (canonical(page)'),
        ('NEXT', 'semantic', 'application/RowModelCsv', 'require(size > 0 && offset < profile.rowCount', '\n'),
        ('COLUMNS', 'semantic', 'application/RowModelCsv', 'var columns = response.path("columns");', 'if (next.isNull()) {'),
        ('RENEWAL', 'onboarding', 'application/CsvReviewRenewal', 'record CsvReviewRenewal(', ' {'),
        ('ORIGIN', 'onboarding', 'application/CodelistChatProjection', 'if (body.get("reviewRenewal")', 'if (input.has("meaningTargets"))'),
        ('HELD', 'onboarding', 'application/RowCsvRowOutcome', 'if (counts.has("relations"))', '\n'),
        ('UPLOAD', 'onboarding', 'api/PermissionDelegationVerifier', 'r.fileId()==null', '||r.subject()==null'),
    ]:
        snippet = part(head(module, file), first, after)
        source = source.replace('@' + name + '@', snippet)
    readers = part(head('onboarding', 'application/RowCsvReaderProofs'), 'enum Reader {', 'private final Pattern form')
    source = source.replace('@ONB_IDS@', ','.join(re.findall(r'^    ([A-Z0-9_]+)\(', readers, re.M)))
    # Keep UDP's codec as-is, omitting only Spring metadata and the database scope builder.
    cursor = head('udp', 'PageCursor')
    source += cursor[cursor.index('final class PageCursor'):cursor.index('  static String scope(')]
    source += cursor[cursor.index('  private static byte[] mac('):]
    source = re.sub(r'  @org.springframework.web.bind.annotation.ResponseStatus.*', '', source)
    (tmp_path / 'ExchangeWire.java').write_text(source, 'utf-8')
    run([java / 'javac', '-proc:none', '-encoding', 'UTF-8', '-cp', cp, '-d', '.',
         'CompiledSchema.java', 'ExchangeWire.java'], tmp_path)
    exchange = 'contracts/ouf.codelist-exchange.v1/'
    bulk = 'contracts/ouf.lot-bulk.v1/'
    data = dict(VECTORS,
                schema=json.loads(head('ingestion', exchange + 'exchange.schema.json')),
                requests=json.loads(head('udp', exchange + 'vectors.json')),
                responses=json.loads(head('ingestion', bulk + 'responses.schema.json')),
                group=json.loads(head('ingestion', bulk + 'vectors/csv.json'))['groups'][0]['body'])
    data['privatePin'] = json.loads((PACK / 'private-pin.json').read_bytes())
    return json.loads(run([java / 'java', '-cp', '.' + os.pathsep + cp, 'it.comune.trieste.ouf.ingestion.ExchangeWire'],
        tmp_path, json.dumps(data, sort_keys=True)))


@pytest.fixture(scope='module')
def go_wire(head, tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp('go-wire')
    def go(name):
        return head('mcp', 'internal/' + name + '.go')

    def function(file, signature):
        return part(go(file), 'func ' + signature, '\n}\n') + '\n}\n'

    source = Path(__file__).with_name('exchange_wire.go.in').read_text('utf-8')
    source += function('kernel/kernel', 'uploadKey(')
    source += function('orchestration/codelist', 'UsableDelay(')
    source += function('analysis/published_result', 'closedFields(')
    source += function('analysis/csv_workflow', '(r *CSVRevision) reviewReplacement(')
    source += part(go('manifest/owner_timeout'), 'const (', 'func (c Capability)')
    source += part(go('orchestration/service'), 'func OwnerDenial(', 'type IdentityClaims')
    source += part(go('orchestration/public_outcome'), 'type RowDecision', 'func PublicLoad(')
    strict = tmp_path / 'strictjson'
    strict.mkdir()
    (strict / 'valid.go').write_text(go('strictjson/valid'), 'utf-8')
    (tmp_path / 'go.mod').write_text('module local.test/wire\n\ngo 1.24\n', 'utf-8')
    (tmp_path / 'main.go').write_text(source, 'utf-8')
    env = dict(GOPROXY='off', GOSUMDB='off', GOWORK='off', GOTOOLCHAIN='local',
               GOENV='off', GOFLAGS='-mod=readonly', CGO_ENABLED='0', GOCACHE=str(tmp_path / 'cache'))
    output = run(['go', 'run', '.'], tmp_path, json.dumps(VECTORS), **env)
    return json.loads(output)


def test_go_boundaries(go_wire):
    for route, seconds in go_wire.items():
        if route.startswith('mcp-source-api-'):
            assert seconds == 20 or seconds == profile(route)['callerSeconds']
            continue
        reservation = profile(route)
        assert reservation['gatewaySeconds'] < seconds == reservation['callerSeconds'], route


def test_java_boundaries(java_wire):
    for token in java_wire['tokens']:
        related.test_related_signed_arguments(dict(related.ORDINARY, continuation=token))


def test_related(head, java_wire):
    manifest = json.loads(head('mcp', 'internal/manifest/capabilities.json'))
    name = 'urban.object.related_search'
    rule = manifest['nextPolicies'][name]['rules'][0]
    assert rule['when'] == {'partial': 'true', 'nextCursor': '?'}
    assert rule['args']['continuation'] == 'nextCursor'
    schema, = (c['inputSchema'] for c in manifest['capabilities'] if c['capabilityId'] == name)
    check = Draft202012Validator(schema)
    for token in java_wire['tokens']:
        check.validate(dict(related.ORDINARY, continuation=token))
    for token, valid in cases('continuation'):
        # Go uses an absolute end of input for $. Python's $ also accepts a final LF.
        assert (check.is_valid(dict(related.ORDINARY, continuation=token)) and
                isinstance(token, str) and '\n' not in token) == valid
    api = head('udp', 'RelatedSearchApi')
    assert 'cursor=request.getHeader("X-OUF-Continuation")' in api
    assert 'service.search(inputPlan,auth,cursor)' in api
    assert 'String nextCursor' in head('udp', 'RelatedSearchService')
    assert 'getUrlEncoder().withoutPadding()' in head('udp', 'PageCursor')


def test_transport_limits(head):
    assert 'put("responseBytes",65536)' in head('ingestion', 'CodelistExchange')
    for module, file in [('ingestion', 'LotBulkSettings'), ('udp', 'LotOccurrence')]:
        limit = re.search(r'MAX_ROWS\s*=\s*([0-9_]+)', head(module, file))[1]
        assert int(limit) == max(VECTORS['csvMaxRows']['valid'])
        code = head(module, 'CodelistExchange')
        assert 'List.of("rowHashes","rowGroups")' in code and 'manyRows(' in code
    assert 'Math.max(CsvLimits.DEFAULT.maxRows(),asset.get("rowHashes").size())' in head(
        'onboarding', 'application/RowCsvCompiler')


def test_projections(head):
    name = VECTORS['meaningTargets']['valid'][0]['contract']
    assert name in head('onboarding', 'application/RowCsvTermPlan')
    assert name in head('mcp', 'internal/analysis/csv_targets.go')
    for sample in VECTORS['targetStopped']['valid']:
        assert sample['targetStop'] in head('onboarding', 'application/RowCsvPractice')
    assert '"replacementChallengeId"' in head('mcp', 'internal/analysis/csv_target_worker.go')
    for name, file in [('udp', 'ReadPolicy'), ('udp', 'AcquisitionEvidenceApi'), ('ingestion', 'AcquisitionEvidenceApi')]:
        code = re.search(r'"((?:ING|UDP)_(?:READ|ACQUISITION)_NOT_AUTHORIZED)"', head(name, file))[1]
        assert dict(status=403, body=dict(code=code)) in VECTORS['publicResponse']['valid']
    assert 'Map.of("code","ING_ACQUISITION_UNAVAILABLE","state","WAITING")' in head('ingestion', 'AcquisitionEvidenceApi')
    assert 'reviewReplacement(reply.ReviewRenewal' in head('mcp', 'internal/analysis/csv_workflow.go')
    assert 'delete(body, "reviewRenewal")' in head('mcp', 'internal/kernel/csv_meaning_review.go')
    pin = json.loads((PACK / 'private-pin.json').read_bytes())['valid']
    fields = re.findall(r'answer.set\("(\w+)"', part(head('onboarding', 'application/RowCsvPractice'),
                                                    'static ObjectNode semanticPin(', 'return RowCsvReaderProofs.bounded'))
    assert set(fields) == set(pin)
    semantic = head('semantic', 'application/RowModelPins')
    assert all(f'raw.path("{k}").isObject()' in semantic for k in pin)
    assert 'equals(csv.proofs().transport())' in semantic
    for module in ('onboarding', 'semantic', 'mcp'):
        for version in (2, 3):
            path = f'ouf.csv-reader-proofs.v{version}/transport.schema.json'
            assert json.loads(head(module, 'contracts/' + path)) == json.loads((CONTRACTS / path).read_bytes())


def profile(route):
    found, = (p for p in PROFILES if route in p['routes'])
    return found


def test_owner_deadlines(head):
    def seconds(module, file, pattern):
        return int(re.search(pattern, head(module, file))[1])

    udp = head('udp', 'OwnerResponseFilter')
    for key, route in [
        ('ObjectSearchReceiptFilter.PATH', 'execute-urban-object-search'),
        ('ObjectSearchReceiptFilter.RELATED_PATH', 'mcp-related-search'),
        ('ObjectSearchReceiptFilter.DOUBTS_PATH', 'mcp-codelist-doubts-count'),
        ('ObjectSearchReceiptFilter.ACQUISITION_PATH', 'execute-urban-acquisition-read'),
        ('ServingApi.Published.PATH', 'ths-published-data-read'),
        ('OpenDataPreview.PATH', 'ths-open-data-preview'),
        ('RuntimeLakeApi.PATH', 'r4a-udp-runtime-lake-write'),
        ('LakeOriginalApi.PATH', 'lot-bulk-original'),
        ('LotBulk.MANIFESTS', 'lot-bulk-manifest'),
        ('LotBulk.GROUPS', 'lot-bulk-group'),
    ]:
        assert int(re.search(re.escape(key) + r',\s*(\d+)\)', udp)[1]) == profile(route)['ownerSeconds']
    response = head('semantic', 'api/OwnerResponse')
    assert 'INTERNAL + "row-model/codelist"' in response
    assert 'CODELIST.matches(path)) return OwnerDeadline.ROWS' in response
    assert 'exchange(tenant,ASSESS,codelistUrl,request' in head('onboarding', 'application/RowSemantic')
    assert profile('codelist-verify') == profile('row-model-codelist')
    duration = r'\s*=\s*Duration.ofSeconds\((\d+)\)'
    for name, route in [('ROWS', 'row-model-assess'), ('INTERACTIVE', 'mcp-semantic-search')]:
        assert seconds('semantic', 'application/OwnerDeadline', name + duration) == profile(route)['ownerSeconds']
    assert seconds('semantic', 'application/OwnerDeadline', 'CALLBACK' + duration) == profile(
        'row-model-csv-evidence')['callerSeconds']
    assert seconds('ingestion', 'OwnerReadFilter', 'ACQUISITION' + duration) == profile(
        'execute-ouf-ingestion-acquisition-read')['ownerSeconds']
    assert seconds('ingestion', 'ExchangeDeadline', 'CSV' + duration) == profile('lot-bulk-group')['callerSeconds']
    assert 'ExchangeDeadline.CSV.toSeconds()' in head('ingestion', 'LotBulkSettings')
    for name, route in [('EXCHANGE', 'row-model-catalog'), ('ASSESSMENT', 'row-model-assess')]:
        assert seconds('onboarding', 'application/RowSemantic', name + duration) == profile(route)['callerSeconds']
    for name, route in [('ordinary', 'mcp-managed-file-preview'), ('csv', 'row-model-csv-evidence')]:
        budget = seconds('onboarding', 'api/OwnerWindow', name + r'\(HttpServletRequest [^)]+\) \{\s*return .*?ofSeconds\((\d+)')
        assert budget <= profile(route)['ownerSeconds']
    turn = seconds('onboarding', 'application/SourceApiRecovery', 'TURN' + duration)
    timeout = seconds('onboarding', 'application/SourceApiTransport', r'source-api.timeout:PT(\d+)S')
    attempts = seconds('onboarding', 'application/SourceApiService', r'SCHEMA_ATTEMPTS = (\d+)')
    assert (turn + timeout) * 2 * attempts == profile('mcp-source-api-prepare')['ownerSeconds']


# Only the three measured discrepancies are expected. Setup/compile errors and unrelated
# drift remain failures. --runxfail makes them hard failures for the adoption gate.
@pytest.mark.xfail(strict=True, raises=AssertionError, reason='Onboarding masks a counted cell before Semantic recounts it')
def test_large_cell_recount(java_wire):
    assert java_wire['oversizedCountMatches']


@pytest.mark.xfail(strict=True, raises=AssertionError, reason='MCP permits 512 characters, UDP stops at 256')
def test_related_iri(head, java_wire):
    manifest = json.loads(head('mcp', 'internal/manifest/capabilities.json'))
    schema, = (c['inputSchema'] for c in manifest['capabilities'] if c['capabilityId'] == 'urban.object.related_search')
    query = dict(related.ORDINARY, relationIri='urn:' + 'x'*253, continuation=java_wire['tokens'][0])
    assert Draft202012Validator(schema).is_valid(query) == java_wire['iri257']


@pytest.mark.parametrize('route', ['mcp-source-api-prepare', 'mcp-source-api-collections-read',
                                   'mcp-source-api-registration-prepare'])
@pytest.mark.xfail(strict=True, raises=AssertionError, reason='MCP standard timeout is shorter than the source API read')
def test_source_api_caller(go_wire, route):
    assert profile(route)['gatewaySeconds'] < go_wire[route] == profile(route)['callerSeconds']
