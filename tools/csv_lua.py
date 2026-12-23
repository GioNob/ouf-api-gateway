"""Select CSV code at bundle generation while keeping legacy Lua bytes stable."""
from pathlib import Path


def _select(name, source, marker, enabled):
    prefix, *blocks = source.split(f'-- BEGIN {marker}\n')
    for block in blocks:
        branches, rest = block.split(f'-- END {marker}\n', 1)
        current, separator, previous = branches.partition('--[[ LEGACY\n')
        if separator:
            if not previous.endswith('--]]\n'):
                raise ValueError(f'{name}: malformed legacy Lua block')
            previous = previous[:-5]
        prefix += (current if enabled else previous) + rest
    return prefix


def lua_source(name, *, csv=False, batch_v3=False, csv_local_key=False, csv_reader_proofs=False,
               codelist=False, dual=False, triple=False,
               meaning_review=False, plain_model=False):
    source = (Path(__file__).with_name('lua') / name).read_text(encoding='utf-8')
    source = _select(name, source, 'CODELIST_V3', triple)
    source = _select(name, source, 'CODELIST_V2', dual)
    source = _select(name, source, 'MEANING_REVIEW', meaning_review)
    source = _select(name, source, 'PLAIN_MODEL', plain_model)
    source = _select(name, source, 'CODELIST', codelist)
    source = _select(name, source, 'READER_PROOFS', csv_reader_proofs)
    source = _select(name, source, 'CSV_LOCAL_KEY', csv_local_key)
    return _select(name, _select(name, source, 'CSV', csv), 'M8', batch_v3)
