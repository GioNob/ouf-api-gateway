import json
from pathlib import Path
from urllib.parse import parse_qs, urlencode

import pytest

from tools import semantic_provider_relay as relay
from tools.semantic_provider_boundary import ProviderRequestDenied, validate_fetch_form, validate_search_form


# Transcribed from ffa81696 (SchemaGovProvider.searchTerms/query and
# SchemaGovRanking.sparqlOrder), using the escaped ranking literals.
PREFIX = (
    'PREFIX owl: <http://www.w3.org/2002/07/owl#>\n'
    'PREFIX skos: <http://www.w3.org/2004/02/skos/core#>\n'
    'PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>\n'
    'SELECT DISTINCT ?resource ?label WHERE { '
)
KEYWORDS = (
    ' ?resource rdfs:label|skos:prefLabel ?label .'
    ' BIND(LCASE(STR(?label)) AS ?searchLabel) BIND('
)
NORMALIZE = (
    ' AS ?matchCount) FILTER(?matchCount > 0)'
    r' BIND(REPLACE(REPLACE(?searchLabel,"[ \t\n\u000B\f\r'
    '\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000'
    r']+"," "),"^[ \u001C-\u001F]+|[ \u001C-\u001F]+$","") AS ?normalizedLabel)'
)
WORD_BOUNDARY = (
    r'[^\\p{L}\\p{M}\\p{Nl}\\p{Nd}\\p{Pc}'
    '\u200c\u200dⒶ-ⓩ🄰-🅉🅐-🅩🅰-🆉]'
)
ORDER = ' } ORDER BY DESC(?matchCount) DESC(?languagePoints) DESC(?labelQuality) ?resource ?label LIMIT 50'
ADDRESS = (
    PREFIX + '?resource a owl:Class .' + KEYWORDS
    + 'IF(CONTAINS(?searchLabel,"indirizzo"),1,0) + IF(CONTAINS(?searchLabel,"sede"),1,0)'
    ' + IF(CONTAINS(?searchLabel,"attività"),1,0) + IF(CONTAINS(?searchLabel,"commerciale"),1,0)'
    + NORMALIZE
    + ' BIND(IF(LCASE(LANG(?label))="it",5,IF(LCASE(LANG(?label))="en",4,0)) AS ?languagePoints)'
    ' BIND(IF(REPLACE(?normalizedLabel," ","")="indirizzodellasededell\'attivitàcommerciale",95,'
    'IF(STRSTARTS(?normalizedLabel,"indirizzo della sede dell\'attività commerciale"),80,'
    f'IF(REGEX(?normalizedLabel,"(^|{WORD_BOUNDARY})indirizzo della sede dell\'attività commerciale'
    f'($|{WORD_BOUNDARY})"),65,'
    'IF(CONTAINS(?normalizedLabel,"indirizzo della sede dell\'attività commerciale"),50,20)))) AS ?labelQuality)'
    + ORDER
)
TAX_CODE = (
    PREFIX + 'VALUES ?kind { owl:ObjectProperty owl:DatatypeProperty } ?resource a ?kind .' + KEYWORDS
    + 'IF(CONTAINS(?searchLabel,"codice"),1,0) + IF(CONTAINS(?searchLabel,"fiscale"),1,0)'
    ' + IF(CONTAINS(?searchLabel,"impresa"),1,0)'
    + NORMALIZE
    + ' BIND(0 AS ?languagePoints)'
    ' BIND(IF(REPLACE(?normalizedLabel," ","")="codicefiscaledell\'impresa",95,'
    'IF(STRSTARTS(?normalizedLabel,"codice fiscale dell\'impresa"),80,'
    f'IF(REGEX(?normalizedLabel,"(^|{WORD_BOUNDARY})codice fiscale dell\'impresa($|{WORD_BOUNDARY})"),65,'
    'IF(CONTAINS(?normalizedLabel,"codice fiscale dell\'impresa"),50,20)))) AS ?labelQuality)'
    + ORDER
)
START_DATE = (
    PREFIX + '?resource a skos:Concept .' + KEYWORDS
    + 'IF(CONTAINS(?searchLabel,"data"),1,0) + IF(CONTAINS(?searchLabel,"inizio"),1,0)'
    ' + IF(CONTAINS(?searchLabel,"attività"),1,0)'
    + NORMALIZE
    + ' BIND(IF(LCASE(LANG(?label))="it-it",5,IF(LCASE(LANG(?label))="en",4,'
    'IF(LCASE(LANG(?label))="de",3,IF(LCASE(LANG(?label))="sl",2,'
    'IF(LCASE(LANG(?label))="fr",1,0))))) AS ?languagePoints)'
    ' BIND(IF(REPLACE(?normalizedLabel," ","")="datadiinizioattività",95,'
    'IF(STRSTARTS(?normalizedLabel,"data di inizio attività"),80,'
    f'IF(REGEX(?normalizedLabel,"(^|{WORD_BOUNDARY})data di inizio attività($|{WORD_BOUNDARY})"),65,'
    'IF(CONTAINS(?normalizedLabel,"data di inizio attività"),50,20)))) AS ?labelQuality)'
    + ORDER
)
SINGLE_KEYWORD = (
    PREFIX + '?resource a owl:Class .' + KEYWORDS
    + 'IF(CONTAINS(?searchLabel,"codice"),1,0)'
    + NORMALIZE
    + ' BIND(0 AS ?languagePoints)'
    ' BIND(IF(REPLACE(?normalizedLabel," ","")="codice",95,IF(STRSTARTS(?normalizedLabel,"codice"),80,'
    f'IF(REGEX(?normalizedLabel,"(^|{WORD_BOUNDARY})codice($|{WORD_BOUNDARY})"),65,'
    'IF(CONTAINS(?normalizedLabel,"codice"),50,20)))) AS ?labelQuality)'
    + ORDER
)
PHRASE = (
    PREFIX + '?resource a owl:Ontology . OPTIONAL { ?resource rdfs:label|skos:prefLabel ?label }'
    r' FILTER(CONTAINS(LCASE(STR(COALESCE(?label,?resource))),LCASE("testo \"citato\" con \\ slash")))'
    ' } ORDER BY ?resource LIMIT 50'
)


def search_form(query):
    return urlencode({'query': query, 'format': 'application/sparql-results+json'}).encode()


def keyword_query(terms, intent, *, regex_intent=None):
    # Each input is the content of a SPARQL string as emitted on the wire.
    count = ' + '.join(f'IF(CONTAINS(?searchLabel,"{term}"),1,0)' for term in terms)
    regex_intent = intent if regex_intent is None else regex_intent
    return (
        PREFIX + '?resource a owl:Class .' + KEYWORDS + count + NORMALIZE
        + ' BIND(0 AS ?languagePoints)'
        f' BIND(IF(REPLACE(?normalizedLabel," ","")="{intent.replace(" ", "")}",95,'
        f'IF(STRSTARTS(?normalizedLabel,"{intent}"),80,'
        f'IF(REGEX(?normalizedLabel,"(^|{WORD_BOUNDARY}){regex_intent}($|{WORD_BOUNDARY})"),65,'
        f'IF(CONTAINS(?normalizedLabel,"{intent}"),50,20)))) AS ?labelQuality)'
        + ORDER
    )


@pytest.mark.parametrize(('query', 'artifact_type'), [
    (ADDRESS, 'CLASS'), (TAX_CODE, 'PROPERTY'), (START_DATE, 'CONCEPT'),
    (SINGLE_KEYWORD, 'CLASS'), (PHRASE, 'ONTOLOGY'),
])
def test_search_admits_semantic_queries(query, artifact_type):
    assert validate_search_form(search_form(query), max_bytes=65536, max_intent_chars=2000) == {
        'artifactType': artifact_type, 'query': query,
    }


@pytest.mark.parametrize(('artifact_type', 'pattern'), [
    ('CLASS', '?resource a owl:Class .'),
    ('PROPERTY', 'VALUES ?kind { owl:ObjectProperty owl:DatatypeProperty } ?resource a ?kind .'),
    ('RELATIONSHIP', '?resource a owl:ObjectProperty .'),
    ('CONCEPT', '?resource a skos:Concept .'),
    ('VOCABULARY', '?resource a skos:ConceptScheme .'),
    ('ONTOLOGY', '?resource a owl:Ontology .'),
])
def test_search_preserves_both_predecessor_forms_for_each_artifact_type(artifact_type, pattern):
    for query in (PHRASE.replace('?resource a owl:Ontology .', pattern),
                  SINGLE_KEYWORD.replace('?resource a owl:Class .', pattern)):
        assert validate_search_form(search_form(query), max_bytes=65536, max_intent_chars=2000) == {
            'artifactType': artifact_type, 'query': query,
        }


@pytest.mark.parametrize(('original', 'changed'), [
    ('"indirizzo"', '"indirizzo"),1,0) + 1 + IF(CONTAINS(?searchLabel,"x"'),
    ('"indirizzo"', r'"indi\u0072izzo"'),
    ('"indirizzo"', '"fuori"'),
    (' BIND(IF(REPLACE', ' FILTER(true) BIND(IF(REPLACE'),
    ('DESC(?matchCount) DESC(?languagePoints)', 'DESC(?languagePoints) DESC(?matchCount)'),
    ('"it",5,', '"it",4,'),
    ('"en",4,', '"it",4,'),
    ('"it",5,', '"IT",5,'),
    ('indirizzodellasede', 'indirizzodellaluogo'),
    (r'[ \t', r'[ \u0009'),
    ('LIMIT 50', 'LIMIT 51'),
    ('owl:Class', 'owl:Thing'),
    ('PREFIX owl:', 'prefix owl:'),
    ('ORDER BY DESC', 'ORDER BY  DESC'),
    (' FILTER(?matchCount > 0)', ' FILTER(?matchCount >= 0)'),
    ('LIMIT 50', 'LIMIT 50\n'),
])
def test_search_rejects_noncanonical_keyword_queries(original, changed):
    altered = ADDRESS.replace(original, changed, 1)
    assert altered != ADDRESS
    with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
        validate_search_form(search_form(altered), max_bytes=65536, max_intent_chars=2000)


def test_search_enforces_keyword_count_limit():
    close_count = ' AS ?matchCount)'
    five = (
        ADDRESS.replace(close_count, ' + IF(CONTAINS(?searchLabel,"contatto"),1,0)' + close_count, 1)
        .replace("indirizzodellasededell'attivitàcommerciale", "indirizzodellasededell'attivitàcommercialecontatto")
        .replace("indirizzo della sede dell'attività commerciale", "indirizzo della sede dell'attività commerciale contatto")
    )
    assert validate_search_form(search_form(five), max_bytes=65536, max_intent_chars=2000)['query'] == five
    six = five.replace(close_count, ' + IF(CONTAINS(?searchLabel,"civico"),1,0)' + close_count, 1)
    with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
        validate_search_form(search_form(six), max_bytes=65536, max_intent_chars=2000)


def test_search_preserves_literal_and_regex_escapes_in_ranking_intent():
    # Semantic ranks the original phrase data ("di") inizio attività, including punctuation.
    query = (
        START_DATE.replace('"datadiinizioattività"', r'"data(\"di\")inizioattività"')
        .replace('"data di inizio attività"', r'"data (\"di\") inizio attività"')
        .replace(')data di inizio attività($|', r')data \\(\"di\"\\) inizio attività($|')
    )
    assert validate_search_form(search_form(query), max_bytes=65536, max_intent_chars=2000)['query'] == query


def test_search_rejects_duplicate_terms_after_java_lowercasing():
    # Locale.ROOT lowercasing preserves both lowercase sigma forms. Semantic's
    # distinct() keeps each once, even if the source also contains uppercase Σ.
    query = keyword_query(('σ', 'ς'), 'σ ς σ')
    assert validate_search_form(search_form(query), max_bytes=65536, max_intent_chars=2000)['query'] == query
    duplicate = keyword_query(('σ', 'σ'), 'σ ς σ')
    with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
        validate_search_form(search_form(duplicate), max_bytes=65536, max_intent_chars=2000)
    reordered = keyword_query(('ς', 'σ'), 'σ ς σ')
    with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
        validate_search_form(search_form(reordered), max_bytes=65536, max_intent_chars=2000)


@pytest.mark.parametrize('escape', [r'\u0000', r'\u0008', r'\u001C', r'\u001F'])
def test_search_admits_control_escapes_in_ranking_intent(escape):
    query = keyword_query(('codice', 'fiscale'), f'codice{escape}fiscale')
    assert validate_search_form(search_form(query), max_bytes=65536, max_intent_chars=2000)['query'] == query


@pytest.mark.parametrize('escape', [r'\u001f', r'\u0009', r'\u0020', r'\u005C', r'\u03A3', r'\b', '\x1f'])
def test_search_rejects_noncanonical_ranking_escapes(escape):
    query = keyword_query(('codice', 'fiscale'), f'codice{escape}fiscale')
    with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
        validate_search_form(search_form(query), max_bytes=65536, max_intent_chars=2000)


def test_search_admits_jena_ranking_literals_with_raw_controls():
    # Verified against NodeFmtLib.strNT from Jena 5.5.0.
    query = keyword_query(('codice', 'fiscale'), 'codice\x1ffiscale')
    query = query.replace(r'\u000B', '\x0b').replace(r'\u001C-\u001F', '\x1c-\x1f')
    assert validate_search_form(search_form(query), max_bytes=65536, max_intent_chars=2000)['query'] == query
    mixed = query.replace('codice\x1ffiscale', r'codice\u001Ffiscale', 1)
    with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
        validate_search_form(search_form(mixed), max_bytes=65536, max_intent_chars=2000)


@pytest.mark.parametrize(('punctuation', 'regex_punctuation'), [('.', r'\\.'), ('😀', '😀')])
def test_search_enforces_keyword_intent_utf16_limit(punctuation, regex_punctuation):
    available = 2000 - len('sedevia')
    size = len(punctuation.encode('utf-16-le')) // 2
    count, remainder = divmod(available, size)
    for extra, admitted in [(0, True), (1, False)]:
        intent = 'sede' + punctuation * count + '!' * (remainder + extra) + 'via'
        regex_intent = 'sede' + regex_punctuation * count + '!' * (remainder + extra) + 'via'
        query = keyword_query(('sede', 'via'), intent, regex_intent=regex_intent)
        body = search_form(query)
        if admitted:
            assert validate_search_form(body, max_bytes=65536, max_intent_chars=2000)['query'] == query
        else:
            with pytest.raises(ProviderRequestDenied, match='^INTENT_INVALID$'):
                validate_search_form(body, max_bytes=65536, max_intent_chars=2000)


def test_search_counts_utf16_units_in_keyword_budget():
    query = keyword_query(('𐐨', 'via'), '𐐨 via')
    body = search_form(query)
    assert validate_search_form(body, max_bytes=65536, max_intent_chars=5)['query'] == query
    with pytest.raises(ProviderRequestDenied, match='^INTENT_INVALID$'):
        validate_search_form(body, max_bytes=65536, max_intent_chars=4)


def test_search_bounds_intent_before_root_lowercase_expansion():
    # 'sede' + 1992 punctuation characters + 'İvia' occupies 2000 UTF-16 units.
    intent = 'sede' + '!' * 1992 + 'i\u0307via'
    query = keyword_query(('sede', 'i\u0307via'), intent)
    assert validate_search_form(search_form(query), max_bytes=65536, max_intent_chars=2000)['query'] == query


def test_search_enforces_the_total_keyword_length():
    body = search_form(TAX_CODE)
    assert validate_search_form(body, max_bytes=65536, max_intent_chars=20)['query'] == TAX_CODE
    with pytest.raises(ProviderRequestDenied, match='^INTENT_INVALID$'):
        validate_search_form(body, max_bytes=65536, max_intent_chars=19)


@pytest.mark.parametrize('term', ['', ' '])
def test_search_rejects_empty_keyword(term):
    body = search_form(SINGLE_KEYWORD.replace('"codice"', f'"{term}"', 1))
    with pytest.raises(ProviderRequestDenied, match='^INTENT_INVALID$'):
        validate_search_form(body, max_bytes=65536, max_intent_chars=2000)


def test_relay_exchanges_only_the_admitted_query(monkeypatch):
    binding = relay.ProviderBinding('https://schema.example/sparql', ('https://vocab.example/',))
    calls = []

    def exchange(binding, form, **options):
        calls.append(parse_qs(form.decode()))
        return relay.ProviderResponse(b'{"results":{"bindings":[]}}', 'application/sparql-results+json')

    monkeypatch.setattr(relay, 'exchange', exchange)
    relay.search(binding, search_form(ADDRESS))
    with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
        relay.search(binding, search_form(ADDRESS.replace('LIMIT 50', 'LIMIT 100')))
    with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
        relay.search(binding, search_form(keyword_query(('σ', 'σ'), 'σ ς')))
    assert calls == [{'query': [ADDRESS], 'format': ['application/sparql-results+json']}]


GOLD = Path(__file__).with_name('fixtures') / 'semantic-hlazy-queries'
GOLD_FORMS = {
    'profile-classes-culture': ('CLASS', 2001),
    'profile-classes-school': ('CLASS', 2001),
    'profile-properties-culture': ('PROPERTY', 2001),
    'profile-properties-school': ('PROPERTY', 2001),
    'standalone-address-native': ('CLASS', 50),
    'standalone-address-portable': ('CLASS', 50),
    'standalone-denomination-native': ('PROPERTY', 50),
    'standalone-quoted-identifier': ('CLASS', 50),
    'standalone-stop-word': ('CLASS', 50),
    'standalone-theatre-eight-words': ('CLASS', 50),
    'text-class-resolution-native': ('CLASS', 400),
    'text-pec-portable': ('PROPERTY', 400),
    'text-property-portable': ('PROPERTY', 400),
    'text-theatre-native': ('CLASS', 400),
    'values-native': ('CONCEPT', 200),
    'values-notation': ('CONCEPT', 200),
    'values-portable': ('CONCEPT', 200),
}


def gold_query(name):
    # Keep wire whitespace intact, including the text-block final newline.
    return (GOLD / f'{name}.rq').read_bytes().decode('utf-8')


def admit(query, max_intent_chars=2000):
    return validate_search_form(search_form(query), max_bytes=65536, max_intent_chars=max_intent_chars)


@pytest.mark.parametrize('name', sorted(GOLD_FORMS.keys() | {path.stem for path in GOLD.glob('*.rq')}))
def test_search_admits_gold_queries(name):
    artifact, limit = GOLD_FORMS[name]
    query = gold_query(name)
    assert admit(query) == {'artifactType': artifact, 'query': query, 'rowLimit': limit}


@pytest.mark.parametrize(('name', 'original', 'replacement'), [
    ('text-theatre-native', '    FILTER(isLiteral(?label))', '    SERVICE <https://example.test/> { ?s ?p ?o }'),
    ('text-theatre-native', 'SELECT ?resource', 'INSERT DATA { <https://example.test/s> a owl:Class } SELECT ?resource'),
    ('text-theatre-native', 'LIMIT 400\n', 'LIMIT 400\nLOAD <https://example.test/data>'),
    ('text-theatre-native', 'bif:contains', 'bif:containsOther'),
    ('text-theatre-native', "'teatr*' OR", "'teatr*' NEAR"),
    ('text-theatre-native', "'teatr*' OR", "'teatr**' OR"),
    ('text-theatre-native', 'owl:Class }', 'owl:Class owl:Ontology }'),
    ('text-theatre-native', 'LIMIT 400', 'LIMIT 401'),
    ('text-theatre-native', '<https://example.test/graphs/test-ontopia>', '<file:///etc/onto>'),
    ('text-theatre-native', '<https://example.test/graphs/test-ontopia>', '<https://name@example.test/onto>'),
    ('text-theatre-native', '<https://example.test/graphs/test-ontopia>', '<https://example.test/onto?q=1>'),
    ('text-theatre-native', 'http://dati.beniculturali.it/cis/', 'http://dati.beniculturali.it/cis'),
    ('text-pec-portable', 'CONTAINS(?normalizedText, "pec")', r'CONTAINS(?normalizedText, "\u0070ec")'),
    ('profile-properties-school', '<https://w3id.org/italia/onto/School/IstituzioneScolastica>', '<urn:school>'),
    ('profile-properties-school', '<https://w3id.org/italia/onto/School/IstituzioneScolastica>',
     '<https://w3id.org/italia/onto/School/AnotherClass>'),
    ('profile-classes-school', 'LIMIT 2001', 'LIMIT 2000'),
    ('standalone-address-native', '"Address"', r'"\u0041ddress"'),
    ('standalone-address-native', "'address'", "'school'"),
    ('standalone-address-native', 'DESC(?labelQuality) DESC(?languagePoints)', 'DESC(?languagePoints) DESC(?labelQuality)'),
    ('standalone-theatre-eight-words', 'BIND(?matchCount >= 2 AS ?legacyMatch)', 'BIND(?matchCount >= 9 AS ?legacyMatch)'),
    ('standalone-theatre-eight-words', 'BIND(IF(CONTAINS(?searchLabel,"teatro")',
     'BIND(IF(CONTAINS(?searchLabel,"nono"),1,0) + IF(CONTAINS(?searchLabel,"teatro")'),
    ('standalone-theatre-eight-words', ' AS ?labelMatchCount)', ' +  AS ?labelMatchCount)'),
    ('standalone-theatre-eight-words', 'CONTAINS(?searchDescription,"teatro")',
     'CONTAINS(?searchDescription,"luogo")'),
    ('standalone-theatre-eight-words', 'AS ?descriptionHit0)', 'AS ?descriptionHit1)'),
    ('standalone-theatre-eight-words', 'COALESCE(?descriptionHit0,0)', 'COALESCE(?descriptionHit1,0)'),
    ('standalone-theatre-eight-words', 'AS ?descriptionHit7) WHERE { ?resource a owl:Class .',
     'AS ?descriptionHit7) WHERE { ?resource a owl:Ontology .'),
    ('standalone-theatre-eight-words', '?resource rdfs:comment|skos:definition ?description .',
     '?resource rdfs:comment ?description .'),
    ('standalone-theatre-eight-words', 'AS ?searchDescription) } GROUP BY ?resource }',
     'AS ?searchDescription) } GROUP BY ?description }'),
    ('values-native', '"secondaria primo grado"', '"secondaria"'),
    ('values-native', '?lab bif:contains', '?lab bif:search'),
    ('values-notation', 'LIMIT 200', 'LIMIT 400'),
    ('values-notation', '"032006"', r'"03200\u0036"'),
])
def test_search_rejects_changes_outside_the_templates(name, original, replacement):
    query = gold_query(name)
    assert original in query
    with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
        admit(query.replace(original, replacement, 1))


def test_search_rejects_predecessor_discovery_description_count():
    query = gold_query('standalone-theatre-eight-words')
    start = query.index(' OPTIONAL { SELECT ?resource (MAX(IF(CONTAINS(?searchDescription,')
    end = query.index(' AS ?descriptionMatchCount)', start)
    terms = ('teatro', 'luogo', 'spettacolo', 'pubblico', 'comune', 'sede', 'culturale', 'indirizzo')
    descriptions = ' + '.join(
        f'IF(!CONTAINS(?searchLabel,"{term}") && EXISTS {{ ?resource rdfs:comment|skos:definition ?description .'
        f' FILTER(isLiteral(?description) && CONTAINS(LCASE(STR(?description)),"{term}")) }},1,0)'
        for term in terms
    )
    with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
        admit(query[:start] + f' BIND({descriptions}' + query[end:])


@pytest.mark.parametrize(('count', 'allowed'), [(8, True), (9, False)])
def test_search_bounds_fulltext_roots(count, allowed):
    query = gold_query('text-theatre-native').replace(
        "'teatr*' OR 'theatr*' OR 'theater'", ' OR '.join(f"'term{i}'" for i in range(count)),
    )
    if allowed:
        assert admit(query)['query'] == query
    else:
        with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
            admit(query)


@pytest.mark.parametrize(('count', 'allowed'), [(32, True), (33, False)])
def test_search_bounds_namespaces(count, allowed):
    query = gold_query('text-theatre-native')
    original = '(STRSTARTS(STR(?resource), "http://dati.beniculturali.it/cis/")' \
        ' && STRLEN(STR(?resource)) > STRLEN("http://dati.beniculturali.it/cis/"))'
    assert original in query
    updated = ' || '.join(original.replace('cis/', f'namespace{i}/') for i in range(count - 1))
    query = query.replace(original, updated)
    if allowed:
        assert admit(query)['query'] == query
    else:
        with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
            admit(query)


@pytest.mark.parametrize(('count', 'allowed'), [(8, True), (9, False)])
def test_search_bounds_sample_values(count, allowed):
    query = gold_query('values-notation').replace('"032006"', ', '.join(f'"03200{i}"' for i in range(count)))
    if allowed:
        assert admit(query)['query'] == query
    else:
        with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
            admit(query)


@pytest.mark.parametrize(('length', 'allowed'), [(2048, True), (2049, False)])
def test_search_bounds_iri_length(length, allowed):
    graph = 'https://example.test/'
    query = gold_query('text-theatre-native').replace(
        'https://example.test/graphs/test-ontopia', graph + 'g' * (length - len(graph)),
    )
    if allowed:
        assert admit(query)['query'] == query
    else:
        with pytest.raises(ProviderRequestDenied, match='^SEARCH_GRAMMAR_REJECTED$'):
            admit(query)


@pytest.mark.parametrize('name', ['text-theatre-native', 'standalone-address-native'])
def test_search_bounds_discovery_intent(name):
    with pytest.raises(ProviderRequestDenied, match='^INTENT_INVALID$'):
        admit(gold_query(name), max_intent_chars=3)


@pytest.mark.parametrize(('name', 'limit'), [(None, 50), ('standalone-address-native', 50),
    ('text-theatre-native', 400), ('values-native', 200), ('profile-properties-school', 2001),
    ('profile-classes-school', 2001)])
def test_relay_enforces_the_admitted_template_row_limit(monkeypatch, name, limit):
    binding = relay.ProviderBinding('https://schema.example/sparql', ('https://vocab.example/',))
    query = ADDRESS if name is None else gold_query(name)
    count = limit

    def exchange(binding, form, **options):
        assert parse_qs(form.decode()) == {'query': [query], 'format': ['application/sparql-results+json']}
        return relay.ProviderResponse(json.dumps({'results': {'bindings': [{}] * count}}).encode(),
                                      'application/sparql-results+json')

    monkeypatch.setattr(relay, 'exchange', exchange)
    relay.search(binding, search_form(query))
    count += 1
    with pytest.raises(relay.RelayDenied, match='^PROVIDER_SEARCH_RESULT_INVALID$'):
        relay.search(binding, search_form(query))


def test_fetch_requires_the_installation_namespace_for_new_ontology():
    prefix = 'http://dati.beniculturali.it/cis/'
    uri = prefix + 'Theatre'
    body = urlencode({'uri': uri}).encode()
    ontopia = 'https://w3id.org/italia/onto/'
    with pytest.raises(ProviderRequestDenied, match='^CANDIDATE_NAMESPACE_REJECTED$'):
        validate_fetch_form(body, max_bytes=65536, namespace_prefixes=(ontopia,))
    assert validate_fetch_form(body, max_bytes=65536, namespace_prefixes=(ontopia, prefix)) == {'canonicalUri': uri}
