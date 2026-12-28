"""Differential gate: APISIX's Lua validator must give the pinned MCP verdict.

Every JSON dispatch route is evaluated by the request-validation modules of
the APISIX image used in production, on a corpus derived from the pinned MCP
input schemas (current release) and from the MCP in service (mixed window of
the D-086 train, Gateway before MCP).
"""
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.dispatch_schema_parity import cases, dispatch_routes

APISIX_IMAGE = 'apache/apisix:3.18.0-debian'
SCRIPT = Path(__file__).resolve().parent / 'apisix_schema_parity.lua'


@pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX image')
def test_apisix_lua_validator_keeps_the_mcp_verdict(tmp_path):
    routes = dispatch_routes(tmp_path / 'release')
    corpus = cases(routes)
    schemas = {uri: route['plugins']['request-validation']['body_schema'] for uri, route in routes.items()}
    lines = evaluate(tmp_path, schemas, corpus)
    mismatches = []
    kinds = {'current': 0, 'predecessor': 0}
    for (uri, body, expected, kind), (index, verdict, error) in zip(corpus, lines):
        kinds[kind] += 1
        if (verdict == '1') != expected:
            mismatches.append({'uri': uri, 'kind': kind, 'expected': expected, 'lua': error,
                               'arguments': body['Arguments']})
    assert not mismatches, json.dumps(mismatches[:5], ensure_ascii=False)[:4000]
    assert kinds['current'] > 0 and kinds['predecessor'] > 0


@pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX image')
def test_apisix_csv_local_key(tmp_path):
    from tests.test_codelist_ordinary import commands
    from tests.test_csv_local_key import VECTORS, documents, invalid_documents, release, schema

    routes = release(tmp_path / 'release', True)
    corpus = [(action, body, True, name + revision)
              for name, vector in VECTORS.items() for revision in ('revision1', 'revision2')
              for action, body in documents(vector[revision]).items()]
    corpus.extend((action, body, False, case) for case, bodies in invalid_documents()
                  for action, body in bodies.items())
    for mode in ('CSV', 'API'):
        for action, body in commands(mode).items():
            if mode == 'API' and action == 'csv-evidence':
                continue
            corpus.append((action, body, True, mode))
            corpus.append((action, dict(body, extensions=['unknown']), False, mode))
            corpus.append((action, dict(body, extra=True), False, mode))
            if action != 'csv-evidence':
                plain = {k: v for k, v in body.items() if k != 'extensions'}
                corpus.append((action, plain, False, mode))
    schemas = {action: schema(routes, action) for action, *_ in corpus}
    lines = evaluate(tmp_path, schemas, corpus)
    for (action, _, expected, case), (_, verdict, error) in zip(corpus, lines):
        assert (verdict == '1') == expected, (action, case, error)


@pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX image')
def test_apisix_control_free_text_accepts_every_printable_character(tmp_path):
    from tools.apisix_request_schema import LUA_PATTERNS, apisix_dialect

    source = r'^[^\u0000-\u001f\u007f-\u009f]+$'
    assert source in LUA_PATTERNS
    accepted = ['B', 'u0-9f', '\u00c0', '\u00b0C', '\u00df', '\u4e2d', '\U0001f600', 'a\u00a0b', '\u00c2', '\\']
    rejected = ['', '\x00', 'a\n', '\n', 'a\tb', '\x1f', '\x7f', '\x80', 'a\x85b', '\x9f']
    corpus = [('text', {'code': value}, expected, 'text')
              for values, expected in ((accepted, True), (rejected, False)) for value in values]
    schemas = {'text': apisix_dialect({'type': 'object', 'properties': {'code': {'type': 'string', 'pattern': source}}})}
    for (_, body, expected, _), (_, verdict, error) in zip(corpus, evaluate(tmp_path, schemas, corpus)):
        assert (verdict == '1') == expected, (ascii(body), error)


def test_pattern_without_an_exact_lua_form_is_rejected():
    from tools.apisix_request_schema import apisix_dialect

    with pytest.raises(ValueError):
        apisix_dialect({'type': 'string', 'pattern': r'^[\u0041]+$'})


@pytest.mark.parametrize('schema', [{'pattern': r'^[\u0041]$'}, {'patternProperties': {r'^[\u0041]$': {}}}])
def test_final_gate_covers_every_embedded_schema(schema):
    from tools.apisix_request_schema import reject_untranslated_patterns

    with pytest.raises(ValueError, match='late-route'):
        reject_untranslated_patterns([{'id': 'late-route', 'body': {'plugins': [{'deep': schema}]}}])


def evaluate(tmp_path, schemas, corpus):
    work = tmp_path / 'work'
    work.mkdir()
    (work / 'schemas.yaml').write_text(yaml.safe_dump(schemas), encoding='utf-8')
    (work / 'cases.json').write_text(json.dumps([[uri, json.dumps(body)] for uri, body, _, _ in corpus]),
                                     encoding='utf-8')
    os.chmod(work, 0o755)
    output = subprocess.run([
        'docker', 'run', '--rm', '-v', f'{work}:/w:ro', '-v', f'{SCRIPT}:/parity.lua:ro',
        '--entrypoint', '/usr/local/openresty/bin/resty', APISIX_IMAGE,
        '-I', '/usr/local/apisix', '-I', '/usr/local/apisix/deps/share/lua/5.1',
        '/parity.lua', '/w/schemas.yaml', '/w/cases.json',
    ], capture_output=True, encoding='utf-8', timeout=600)
    lines = [line.split('\t') for line in output.stdout.rstrip('\n').split('\n')]
    assert lines and lines[-1] == ['DONE', str(len(corpus))], output.stderr[-4000:]
    assert len(lines) == len(corpus) + 1
    return lines[:-1]
