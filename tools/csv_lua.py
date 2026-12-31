"""Select CSV code at bundle generation while keeping legacy Lua bytes stable."""
from pathlib import Path

from tools.mcp_dispatch_contract import PARTIAL_PROOFS, READER_PROOFS, READER_PROOFS_DEFAULT, READER_TYPES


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


def _literal(value):
    if value is True:
        return 'true'
    if isinstance(value, dict):
        return '{' + ','.join(f'["{key}"]={_literal(item)}' for key, item in value.items()) + '}'
    if isinstance(value, list):
        return '{' + ','.join(map(_literal, value)) + '}'
    return f'"{value}"'


def lua_source(name, *, csv=False, batch_v3=False, csv_local_key=False, csv_reader_proofs=False,
               codelist=False, dual=False, triple=False,
               meaning_review=False, reader_versions=False, lot_state=False, exchange=False,
               turns=False, visibility=False, open_data=False, object_url=False, families=False, csv_version=False,
               references=False, verified_meaning_terms=False, csv_external_discovery_v2=False, authority=False,
               discovery_proof=False, delivery=False):
    if type(csv_version) is not bool:
        raise ValueError('csv_version must be boolean')
    source = (Path(__file__).with_name('lua') / name).read_text(encoding='utf-8')
    source = _select(name, source, 'DISCOVERY_PROOF', discovery_proof)
    source = _select(name, source, 'DELIVERY', delivery)
    source = _select(name, source, 'DISCOVERY_V2', csv_external_discovery_v2)
    source = _select(name, source, 'AUTHORITY', authority)
    source = _select(name, source, 'VERIFIED_MEANING', verified_meaning_terms)
    source = _select(name, source, 'REFERENCES', references)
    source = _select(name, source, 'CSV_VERSION', csv_version)
    source = _select(name, source, 'TURNS', turns)
    source = _select(name, source, 'OPEN_DATA', open_data)
    source = _select(name, source, 'OBJECT_URL', object_url)
    source = _select(name, source, 'FAMILIES', families)
    source = _select(name, source, 'VISIBILITY', visibility)
    source = _select(name, source, 'EXCHANGE', exchange)
    source = _select(name, source, 'CODELIST_V3', triple)
    source = _select(name, source, 'LOT_STATE', lot_state)
    source = _select(name, source, 'CODELIST_V2', dual)
    source = _select(name, source, 'MEANING_REVIEW', meaning_review)
    source = _select(name, source, 'CODELIST', codelist)
    source = _select(name, source, 'READER_VERSIONS', reader_versions)
    source = _select(name, source, 'READER_PROOFS', csv_reader_proofs)
    source = _select(name, source, 'CSV_LOCAL_KEY', csv_local_key)
    source = _select(name, _select(name, source, 'CSV', csv), 'M8', batch_v3)
    if '__CSV_PUBLICATION__' in source:
        from tools.csv_version import PUBLICATION
        source = source.replace('__CSV_PUBLICATION__', PUBLICATION)
    if '__OWNER_EXIT__' in source:
        source = source.replace('__OWNER_EXIT__', lua_source('owner_exit.lua').rstrip())
    if '__RETRY_AFTER__' in source:
        source = source.replace('__RETRY_AFTER__', lua_source('retry_after.lua').rstrip())
    if '__DISCOVERY_RECEIPT__' in source:
        source = source.replace('__DISCOVERY_RECEIPT__', lua_source('discovery_receipt.lua').rstrip())
    if '__CSV_OWNER_CALL__' in source:
        source = source.replace('__CSV_OWNER_CALL__', lua_source('csv_owner_call.lua', delivery=delivery).rstrip())
    if '__CSV_CHAT_ERRORS__' in source:
        source = source.replace('__CSV_CHAT_ERRORS__', lua_source('csv_chat_errors.lua').rstrip())
    if '__MEANING_TARGETS__' in source:
        source = source.replace('__MEANING_TARGETS__', lua_source('meaning_targets.lua').rstrip())
    if '__PROFILE_BINDING__' in source:
        source = source.replace('__PROFILE_BINDING__', lua_source('csv_profile_binding.lua').rstrip())
    if '__CSV_CHAT__' in source:
        source = source.replace('__CSV_CHAT__', lua_source('csv_chat.lua').rstrip())
    if '__GATEWAY_CLIENT__' in source:
        source = source.replace('__GATEWAY_CLIENT__', lua_source('codelist_client.lua').rstrip())
    if '__READER_COUNTS__' in source:
        source = source.replace('__READER_COUNTS__', (Path(__file__).with_name('lua') / 'reader_proofs.lua')
                                .read_text(encoding='utf-8').rstrip())
    for marker, value in (('__READER_PROOFS__', READER_PROOFS), ('__READER_PROOFS_DEFAULT__', READER_PROOFS_DEFAULT),
                          ('__PARTIAL_PROOFS__', dict.fromkeys(PARTIAL_PROOFS, True)),
                          ('__READER_TYPES__', READER_TYPES)):
        source = source.replace(marker, _literal(value))
    return source
