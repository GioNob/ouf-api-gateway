"""Closed D-245 wire types shared by the opt-in Row Model extensions."""
from functools import cache
import unicodedata

from tools.analysis_batch_meaning import COUNTER, HASH, ID, ORDINAL, POSITIVE, REVISION, SOURCE, TENANT, array, closed


def nullable(item):
    return {'oneOf': [item, {'type': 'null'}]}


def guard(file, *, references=False, turns=True, csv_external_discovery_v2=False, delivery=False, **schemas):
    from tools.release_family_codelist import document_guard
    script = document_guard(schemas, list(schemas), True, file, turns=turns, references=references,
                            csv_external_discovery_v2=csv_external_discovery_v2, delivery=delivery)
    return unicode_guard(script)


def unicode_guard(script):
    from tools.csv_lua import lua_source
    if '__UNICODE__' not in script:
        return script
    return script.replace('__UNICODE__', lua_source('d245_unicode.lua').replace('__UCD__', unicode_data()))


@cache
def unicode_data():
    """OpenResty lacks Unicode normalization. Compile character properties at release time."""
    from tools.release_family_codelist import literal
    data = dict(invalid={}, combining={}, pairs={}, fold={})
    for code in range(0x110000):
        char = chr(code)
        if not unicodedata.is_normalized('NFC', char):
            data['invalid'][char] = True
        if cc := unicodedata.combining(char):
            data['combining'][char] = cc
        decomposition = unicodedata.decomposition(char).split()
        if len(decomposition) == 2 and not decomposition[0].startswith('<'):
            pair = ''.join(chr(int(x, 16)) for x in decomposition)
            if unicodedata.normalize('NFC', pair) == char:
                data['pairs'][pair] = True
        if char.isalpha():
            folded = unicodedata.normalize('NFKC', char).casefold()
            if char != folded:
                data['fold'][char] = folded
    return literal(data)
