import json
from pathlib import Path

import pytest

from tools import source_api_adapter as sa


VECTORS = json.loads((Path(__file__).resolve().parents[1] / 'contracts' / 'ouf.source-fetch.v1'
                      / 'vectors.json').read_text(encoding='utf-8'))


@pytest.mark.parametrize('case', VECTORS, ids=lambda case: case['id'])
def test_source_fetch(case):
    body = json.dumps(case['request']).encode()
    if 'error' in case:
        with pytest.raises(sa.SourceFailure) as failure:
            sa.parse_request(body)
        assert failure.value.code == case['error']
    else:
        assert sa.target_of(sa.parse_request(body)) == '/collections/records/items?' + case['query']


def parse_fields(fields, **extra):
    request = VECTORS[0]['request']
    parameters = {**request['parameters'], 'fields': fields, **extra}
    body = json.dumps({**request, 'parameters': parameters}, separators=(',', ':')).encode()
    assert len(body) <= sa.MAX_REQUEST_BYTES
    return sa.parse_request(body)


@pytest.mark.parametrize('fields', [['a' * 257], ['😀' * 129], ['\ud800'], [str(i) for i in range(1025)]])
def test_invalid_fields(fields):
    with pytest.raises(sa.SourceFailure, match='SOURCE_REQUEST_INVALID'):
        parse_fields(fields)


def test_field_limits_inclusive():
    assert parse_fields(['😀' * 128]).query[-1] == ('fields', '😀' * 128)
    names = [str(i) for i in range(1024)]
    assert parse_fields(names).query[-1] == ('fields', ','.join(names))


def test_encoded_target_limit_includes_path_and_cursor():
    names = ['&' * 250 + str(i) for i in range(20)]
    remaining = 16384 - len(sa.target_of(parse_fields(names, cursor='x')))
    cursor = 'x' * (remaining + 1)
    assert len(sa.target_of(parse_fields(names, cursor=cursor))) == 16384
    with pytest.raises(sa.SourceFailure, match='SOURCE_REQUEST_INVALID'):
        parse_fields(names, cursor=cursor + 'x')
