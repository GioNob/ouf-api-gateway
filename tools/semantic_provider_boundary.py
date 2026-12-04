"""Bound the existing Semantic provider request grammar; no network or deployment I/O.

Installation bindings supply destinations. Candidate IRIs identify semantic data;
they never become a destination URL. This validator must run at the technical
southbound adapter before forwarding the admitted request to its registered endpoint.
"""
import re
from unicodedata import category
from urllib.parse import parse_qsl, urlsplit


class ProviderRequestDenied(ValueError):
    pass


PREFIX = ('PREFIX owl: <http://www.w3.org/2002/07/owl#>\n'
          'PREFIX skos: <http://www.w3.org/2004/02/skos/core#>\n'
          'PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>\n')
PATTERNS = {
    'CLASS': '?resource a owl:Class .',
    'PROPERTY': 'VALUES ?kind { owl:ObjectProperty owl:DatatypeProperty } ?resource a ?kind .',
    'RELATIONSHIP': '?resource a owl:ObjectProperty .',
    'CONCEPT': '?resource a skos:Concept .',
    'VOCABULARY': '?resource a skos:ConceptScheme .',
    'ONTOLOGY': '?resource a owl:Ontology .',
}
HEAD = 'SELECT DISTINCT ?resource ?label WHERE { '
MIDDLE = ' OPTIONAL { ?resource rdfs:label|skos:prefLabel ?label } FILTER(CONTAINS(LCASE(STR(COALESCE(?label,?resource))),LCASE("'
TAIL = '"))) } ORDER BY ?resource LIMIT 50'
_LITERAL_CONTENT = r'(?:[^"\\\x00-\x1f]|\\[\\"])*'
LITERAL = re.compile(_LITERAL_CONTENT + r'\Z')

# Semantic #75 (ffa81696), SchemaGovProvider.query and SchemaGovRanking.sparqlOrder.
_MAX_KEYWORD_TERMS = 5
_MAX_LANGUAGE_POINTS = 5
# DiscoveryJobService bounds the input to 2000 UTF-16 units before case expansion.
_MAX_INTENT_UNITS = 2000
_KEYWORD_START = (' ?resource rdfs:label|skos:prefLabel ?label .'
                  ' BIND(LCASE(STR(?label)) AS ?searchLabel) BIND(')
_KEYWORD_TERM = re.compile(rf'IF\(CONTAINS\(\?searchLabel,"({_LITERAL_CONTENT})"\),1,0\)')
_KEYWORD_FILTER = ' AS ?matchCount) FILTER(?matchCount > 0)'
_KEYWORD_TAIL = ' } ORDER BY DESC(?matchCount) DESC(?languagePoints) DESC(?labelQuality) ?resource ?label LIMIT 50'

# Ranking collapses the Java space runs and strips the Java whitespace at the edges.
_EXTRA_SPACES = '\x85\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+'
_SPACE_RUN = re.compile('[ \t\n\x0b\f\r' + _EXTRA_SPACES)
_SPACE_RUN_LITERAL = r'"[ \t\n\u000B\f\r' + _EXTRA_SPACES + '"'
_EDGE_SPACES_LITERAL = r'"^[ \u001C-\u001F]+|[ \u001C-\u001F]+$"'
# Only these C0 controls survive ranking normalization. Jena 5.5.0 strNT
# writes them literally; the escaped wire form uses uppercase hex.
_RANKING_CONTROL_HEX = r'00(?:0[0-8EF]|1[0-9A-F])'
_RANKING_CONTROL_CHARS = r'\x00-\x08\x0e-\x1f'
_RANKING_CONTROL = re.compile(rf'[{_RANKING_CONTROL_CHARS}]')
_RANKING_ESCAPE_CONTENT = rf'[\\"]|u{_RANKING_CONTROL_HEX}'
_RANKING_ESCAPE = re.compile(rf'\\({_RANKING_ESCAPE_CONTENT})')
_RANKING_LITERAL_CONTENT = rf'(?:[^"\\\x00-\x1f]|[{_RANKING_CONTROL_CHARS}]|\\(?:{_RANKING_ESCAPE_CONTENT}))*'
_NON_WORD = (r'[^\p{L}\p{M}\p{Nl}\p{Nd}\p{Pc}' + '\u200c\u200d'
             '\u24b6-\u24e9\U0001f130-\U0001f149\U0001f150-\U0001f169\U0001f170-\U0001f189]')
_REGEX_META = re.compile(r'[\\.^$|?*+()\[\]{}]')
_NORMALIZE_LABEL = (f' BIND(REPLACE(REPLACE(?searchLabel,{_SPACE_RUN_LITERAL}," "),'
                    f'{_EDGE_SPACES_LITERAL},"") AS ?normalizedLabel)')
_NORMALIZE_LABEL_JENA = _NORMALIZE_LABEL.replace(r'\u000B', '\x0b').replace(r'\u001C', '\x1c').replace(r'\u001F', '\x1f')
_LANGUAGE_POINT = r'IF\(LCASE\(LANG\(\?label\)\)="([a-z]{2,8}(?:-[a-z0-9]{1,8}){0,3})",[1-5],'
_LANGUAGE_POINTS = re.compile(_LANGUAGE_POINT)
_QUALITY_START = ' BIND(IF(REPLACE(?normalizedLabel," ","")='
_ORDER_INPUTS = re.compile(
    rf'(?P<normalization>{re.escape(_NORMALIZE_LABEL)}|{re.escape(_NORMALIZE_LABEL_JENA)})'
    + re.escape(' BIND(')
    + rf'(?P<languages>(?:{_LANGUAGE_POINT}){{0,{_MAX_LANGUAGE_POINTS}}})0\){{0,{_MAX_LANGUAGE_POINTS}}}'
    + re.escape(' AS ?languagePoints)' + _QUALITY_START)
    + rf'"{_RANKING_LITERAL_CONTENT}",95,IF\(STRSTARTS\(\?normalizedLabel,"(?P<intent>{_RANKING_LITERAL_CONTENT})"\),80,'
)
_STOP_WORDS = frozenset(
    'a ad ai agli al all alla alle allo anche che con d da dai dagli dal dall dalla dalle dallo dei degli '
    'del dell della delle dello di e ed fra gli i il l la le lo nei negli nel nell nella nelle nello o od '
    'per su sul sull sulla sulle sullo tra un una uno an and are as at be by for from in is it of on or s '
    'that the this to was were with'.split()
)


def _literal_value(literal):
    return re.sub(r'\\([\\"])', r'\1', literal)


def _ranking_escape_value(match):
    escape = match[1]
    if escape.startswith('u'):
        return chr(int(escape[1:], 16))
    return escape


def _sparql_literal(value, escape_controls):
    escaped = value.replace('\\', '\\\\').replace('"', '\\"')
    if escape_controls:
        escaped = _RANKING_CONTROL.sub(lambda match: f'\\u{ord(match[0]):04X}', escaped)
    return f'"{escaped}"'


def _utf16_length(text):
    return len(text.encode('utf-16-le')) // 2


def _keyword_order(intent, languages, normalization):
    points = '0'
    for index in range(len(languages) - 1, -1, -1):
        points = f'IF(LCASE(LANG(?label))="{languages[index]}",{_MAX_LANGUAGE_POINTS - index},{points})'
    escape_controls = normalization == _NORMALIZE_LABEL
    literal = _sparql_literal(intent, escape_controls)
    compact = _sparql_literal(intent.replace(' ', ''), escape_controls)
    regex_intent = _REGEX_META.sub(lambda match: '\\' + match[0], intent)
    word_pattern = _sparql_literal(f'(^|{_NON_WORD}){regex_intent}($|{_NON_WORD})', escape_controls)
    return (
        f'{normalization} BIND({points} AS ?languagePoints)'
        f'{_QUALITY_START}{compact},95,IF(STRSTARTS(?normalizedLabel,{literal}),80,'
        f'IF(REGEX(?normalizedLabel,{word_pattern}),65,'
        f'IF(CONTAINS(?normalizedLabel,{literal}),50,20)))) AS ?labelQuality)'
        + _KEYWORD_TAIL
    )


def _words(intent):
    # Java WORD starts with L/Nd and then also admits combining marks and underscores.
    start = None
    for index, char in enumerate(intent + ' '):
        kind = category(char)
        if kind.startswith('L') or kind == 'Nd':
            if start is None:
                start = index
        elif start is not None and not (kind.startswith('M') or char == '_'):
            yield intent[start:index]
            start = None


def _matches_keyword_order(order, terms):
    match = _ORDER_INPUTS.match(order)
    if not match:
        return False
    languages = _LANGUAGE_POINTS.findall(match['languages'])
    intent = _RANKING_ESCAPE.sub(_ranking_escape_value, match['intent'])
    # U+0130 is the only expansion from Java's root lowercase. Whitespace
    # discarded by Semantic cannot be recovered from the ranking literal.
    if _utf16_length(intent.replace('i\u0307', '\u0130')) > _MAX_INTENT_UNITS:
        raise ProviderRequestDenied('INTENT_INVALID')
    if len(set(languages)) != len(languages) or intent != intent.lower():
        return False
    # With one significant word Java ranks that word, even for a multi-word request.
    if len(terms) == 1 and intent != terms[0]:
        return False
    if _SPACE_RUN.sub(' ', intent).strip(' \x1c\x1d\x1e\x1f') != intent:
        return False
    # Tokenization can change the Java lowercase context inside a space-delimited
    # segment. A whole segment has the same context in both lowercase passes.
    words = {}
    for segment in intent.split(' '):
        for word in _words(segment):
            if word not in _STOP_WORDS:
                words.setdefault(word, word != segment)
    ranked_terms = list(words.items())[:_MAX_KEYWORD_TERMS]
    if len(ranked_terms) != len(terms):
        return False
    for (word, contextual), term in zip(ranked_terms, terms, strict=True):
        if word != term and not (contextual and word.replace('ς', 'σ') == term.replace('ς', 'σ')):
            return False
    return order == _keyword_order(intent, languages, match['normalization'])


def _matches_keyword_search(query, offset, max_intent_chars):
    terms = []
    for _ in range(_MAX_KEYWORD_TERMS):
        match = _KEYWORD_TERM.match(query, offset)
        if not match:
            return False
        terms.append(_literal_value(match[1]))
        offset = match.end()
        if not query.startswith(' + ', offset):
            break
        offset += len(' + ')
    else:
        return False
    if not query.startswith(_KEYWORD_FILTER, offset):
        return False
    if any(not term.strip() for term in terms) or sum(map(_utf16_length, terms)) > max_intent_chars:
        raise ProviderRequestDenied('INTENT_INVALID')
    # Semantic uses String equality after Locale.ROOT lowercasing.
    if len(set(terms)) != len(terms):
        return False
    return _matches_keyword_order(query[offset + len(_KEYWORD_FILTER):], terms)


def _form(body, max_bytes, fields):
    if type(max_bytes) is not int or not 1 <= max_bytes <= 65536:
        raise ProviderRequestDenied('REQUEST_LIMIT_INVALID')
    if not isinstance(body, bytes) or len(body) > max_bytes:
        raise ProviderRequestDenied('REQUEST_TOO_LARGE')
    try:
        text = body.decode('utf-8', errors='strict')
        if re.search(r'%(?![0-9A-Fa-f]{2})', text):
            raise ValueError()
        pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=True,
                          encoding='utf-8', errors='strict', max_num_fields=len(fields))
    except (ValueError, UnicodeError):
        raise ProviderRequestDenied('REQUEST_ENCODING_INVALID') from None
    if len(pairs) != len(fields) or {k for k, _ in pairs} != set(fields):
        raise ProviderRequestDenied('REQUEST_FIELDS_INVALID')
    return dict(pairs)


def validate_search_form(body, *, max_bytes, max_intent_chars):
    if type(max_intent_chars) is not int or not 1 <= max_intent_chars <= _MAX_INTENT_UNITS:
        raise ProviderRequestDenied('INTENT_LIMIT_INVALID')
    form = _form(body, max_bytes, ('query', 'format'))
    if form['format'] != 'application/sparql-results+json':
        raise ProviderRequestDenied('RESPONSE_FORMAT_INVALID')
    query = form['query']
    for artifact_type, pattern in PATTERNS.items():
        head = PREFIX + HEAD + pattern
        start = head + MIDDLE
        if query.startswith(start) and query.endswith(TAIL):
            literal = query[len(start):-len(TAIL)]
            if not LITERAL.fullmatch(literal):
                break
            # Only backslash and quote escapes are admitted by the owner's grammar.
            intent = _literal_value(literal)
            if not intent.strip() or _utf16_length(intent) > max_intent_chars:
                raise ProviderRequestDenied('INTENT_INVALID')
            return {'artifactType': artifact_type, 'query': query}
        start = head + _KEYWORD_START
        if query.startswith(start) and _matches_keyword_search(query, len(start), max_intent_chars):
            return {'artifactType': artifact_type, 'query': query}
    raise ProviderRequestDenied('SEARCH_GRAMMAR_REJECTED')


def validate_fetch_form(body, *, max_bytes, namespace_prefixes):
    form = _form(body, max_bytes, ('uri',))
    uri = form['uri']
    if not isinstance(namespace_prefixes, (list, tuple)) or not namespace_prefixes:
        raise ProviderRequestDenied('NAMESPACE_BINDING_REQUIRED')
    for prefix in namespace_prefixes:
        _semantic_iri(prefix)
        if not prefix.endswith(('/', '#')):
            raise ProviderRequestDenied('NAMESPACE_BOUNDARY_REQUIRED')
    _semantic_iri(uri)
    if not any(uri.startswith(prefix) and len(uri) > len(prefix) for prefix in namespace_prefixes):
        raise ProviderRequestDenied('CANDIDATE_NAMESPACE_REJECTED')
    # Returned value is data for a bounded query at the registered provider.
    # Do not pass it to an HTTP client, Jena network resolver or redirect resolver.
    return {'canonicalUri': uri}


def _semantic_iri(value):
    if not isinstance(value, str) or len(value) > 2048 or re.search(r'[\x00-\x20<>"{}|\\^`]', value):
        raise ProviderRequestDenied('SEMANTIC_IRI_INVALID')
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        raise ProviderRequestDenied('SEMANTIC_IRI_INVALID') from None
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.query or port == 0:
        raise ProviderRequestDenied('SEMANTIC_IRI_INVALID')
    if re.search(r'%(?![0-9A-Fa-f]{2})', value):
        raise ProviderRequestDenied('SEMANTIC_IRI_INVALID')


def validate_provider_endpoint(value):
    """Validate a trusted installation URL, without resolving it or claiming egress readiness."""
    _semantic_iri(value)
    parsed = urlsplit(value)
    if parsed.scheme != 'https' or parsed.fragment or not parsed.path or parsed.path == '/':
        raise ProviderRequestDenied('PROVIDER_ENDPOINT_INVALID')
    return value
