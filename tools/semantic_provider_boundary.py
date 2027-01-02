"""Bound the existing Semantic provider request grammar; no network or deployment I/O.

Installation bindings supply destinations. Candidate IRIs identify semantic data;
they never become a destination URL. This validator must run at the technical
southbound adapter before forwarding the admitted request to its registered endpoint.
"""
import re
from textwrap import dedent
from unicodedata import category, normalize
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


# Semantic #79 (0987835d), SchemaGovSparql and SchemaGovProvider.standaloneQuery.
# Keep these templates in the files already copied by the R3 adapter image.
_MAX_DISCOVERY_WORDS = 8
_MAX_NAMESPACES = 32
_MAX_VALUES = 8
_MAX_SAMPLE_WORDS = 32
_MAX_IRI_LENGTH = 2048
_PREFIX_OWL, _PREFIX_SKOS, _PREFIX_RDFS = PREFIX.splitlines(keepends=True)
_HL_PREFIX = _PREFIX_RDFS + _PREFIX_OWL + _PREFIX_SKOS
_TEXT_TYPES = dict(zip(PATTERNS, (
    'owl:Class', 'owl:ObjectProperty owl:DatatypeProperty owl:Class',
    'owl:ObjectProperty', 'skos:Concept', 'skos:ConceptScheme', 'owl:Ontology',
), strict=True))
_HL_SELECT = 'SELECT ?resource ?t ?p ?label ?rng ?score WHERE {\n'
_PROFILE_SELECT = 'SELECT ?p ?t (MIN(?hop) AS ?h)\n'
_CLASSES_SELECT = 'SELECT ?k (GROUP_CONCAT(DISTINCT STR(?l); separator=" || ") AS ?labels)\n'
_VALUES_SELECT = 'SELECT ?x ?kind ?scheme ?lab ?ct WHERE {\n'
_STANDALONE_SELECT = 'SELECT DISTINCT ?resource ?label ?descriptionMatchCount'
_TEXT_PREDICATES = 'FILTER(?p IN (rdfs:label, rdfs:comment, skos:prefLabel, skos:definition))'
_LABEL_WEIGHT = ' * IF(?p IN (rdfs:label, skos:prefLabel), 3, 1)'
_SEARCH_LIMITS = {
    _HL_SELECT: 400, _PROFILE_SELECT: 2001, _CLASSES_SELECT: 2001, _VALUES_SELECT: 200,
}

# These are RDF identifiers inside a fixed query. The endpoint remains installation-bound.
_DNS_LABEL = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?'
_IRI_COMPONENT = r'(?:[A-Za-z0-9._~!$&()*+,;=:@/-]|%[0-9A-Fa-f]{2})*'
_HTTP_IRI = re.compile(rf'https?://(?:{_DNS_LABEL}\.)+[A-Za-z]{{2,63}}(?:/{_IRI_COMPONENT})?(?:#{_IRI_COMPONENT})?')
_IRI_TOKEN = re.compile(rf'<([^<>\s]{{1,{_MAX_IRI_LENGTH}}})>')
_JAVA_ESCAPES = {'\\': r'\\', '"': r'\"', '\t': r'\t', '\n': r'\n', '\r': r'\r', '\f': r'\f'}
_UNESCAPE = {v: k for k, v in _JAVA_ESCAPES.items()}
_JENA_ESCAPE = re.compile(r'\\[\\"tnrf]')
_JENA_LITERAL = re.compile(r'"((?:[^"\\\t\n\r\f]|\\[\\"tnrf])*)"')
_LANGUAGE = re.compile(r'[a-z]{2,8}(?:-[a-z0-9]{1,8}){0,3}')
_TOKEN = re.compile(r'[a-z0-9]+')
_BIF_TOKEN = re.compile(r"'([a-z0-9]+)(\*?)'")
_JAVA_WHITESPACE = ' \t\n\x0b\f\r\x1c\x1d\x1e\x1f\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2008\u2009\u200a\u2028\u2029\u205f\u3000'
_METALANGUAGE = frozenset(
    'classe classi class classes proprietà proprieta property properties concetto concetti concept concepts '
    'ontologia ontologie ontology ontologies ontopia vocabolario vocabolari vocabulary vocabularies '
    'rappresentare represent modellare model schema schemas'.split()
)
_ITALIAN_STOP = frozenset(
    'campo colonna attributo valore valori entita oggetto dato dati elenco anagrafica anagrafe riga righe'.split()
) | _STOP_WORDS | _METALANGUAGE
_NO_STEM = frozenset('cap pec url istat lat long web email mail'.split())
_STEM_SUFFIXES = 'zioni zione mente ita ici ico ica che chi i e o a'.split()
# ItalianDiscoveryText.SYNONYMS in source order. Each alternative has one to three words.
_SYNONYMS = {
    'denominazione': ('nome', 'name', 'legal name'), 'pec': ('posta elettronica certificata', 'certified email', 'email certificata'),
    'email': ('posta elettronica', 'email address'), 'mail': ('email',), 'sito': ('website', 'pagina web'), 'web': ('website',),
    'cap': ('codice avviamento postale', 'post code'), 'latitudine': ('lat', 'latitude'), 'longitudine': ('long', 'longitude'),
    'paese': ('country',), 'nazione': ('country',), 'comune': ('citta', 'city', 'municipality'), 'indirizzo': ('address',),
    'codice': ('identificativo', 'identifier'), 'abbinamento': ('attribuzione', 'assignment'),
    'note': ('nota', 'descrizione', 'description'), 'fonte': ('sorgente', 'provenienza', 'source'),
    'istituto': ('istituzione scolastica', 'institute'), 'scuola': ('istituzione scolastica', 'school'),
    'teatro': ('theatre', 'theater'), 'plesso': ('punto di erogazione',), 'anno': ('year',), 'data': ('date',),
    'scolastico': ('accademico',), 'coordinate': ('coordinata',), 'sistema': ('system',), 'provincia': ('province',),
    'regione': ('region',), 'direttivo': ('direzione', 'centrale'), 'categoria': ('tipo', 'tipologia'),
}
_MAX_TEXT_ALTERNATIVES = _MAX_DISCOVERY_WORDS + sum(sorted(map(len, _SYNONYMS.values()))[-_MAX_DISCOVERY_WORDS:])


def _jena_literal(value):
    return '"' + ''.join(_JAVA_ESCAPES.get(c, c) for c in value) + '"'


def _strip_accents(value):
    return ''.join(c for c in normalize('NFD', value) if category(c) != 'Mn')


def _italian_tokens(value):
    return (word for word in _TOKEN.findall(_strip_accents(value.lower())) if word not in _ITALIAN_STOP)


def _stem(token):
    if token not in _NO_STEM and not token.isdigit():
        for suffix in _STEM_SUFFIXES:
            if token.endswith(suffix) and len(token) - len(suffix) >= 4:
                return token[:-len(suffix)], True
    return token, False


def _search_alternatives(word):
    return tuple(tuple(map(_stem, phrase.split())) for phrase in (word, *_SYNONYMS.get(word, ())))


def _phrase_alternatives(value):
    roots = list(dict.fromkeys(_italian_tokens(value)))[:_MAX_DISCOVERY_WORDS]
    return tuple(dict.fromkeys(alt for root in roots for alt in _search_alternatives(root)))


def _project_words(alternatives, native):
    return tuple(tuple((word, prefix and native) for word, prefix in alt) for alt in alternatives)


def _discovery_word_cost(alternatives, native, maximum=_MAX_DISCOVERY_WORDS):
    """Minimum root-word cost for the ordered, de-duplicated synonym expansion."""
    synonyms = tuple((len(word), _search_alternatives(word)) for word in _SYNONYMS)
    # Portable SPARQL omits the stem flag, after Java deduplicates with the flag.
    # Keep both identities while walking the bounded sequence.
    states = {(0, frozenset()): 0}
    best = None
    for _ in range(maximum):
        next_states = {}
        for (offset, seen), cost in states.items():
            alt = alternatives[offset]
            roots = list(synonyms)
            if len(alt) == 1:
                word, starred = alt[0]
                for prefix in ((starred,) if native else (False, True)):
                    sources = (word + suffix for suffix in _STEM_SUFFIXES) if prefix else (word,)
                    lengths = [len(source) for source in sources if source not in _ITALIAN_STOP
                               and source not in _SYNONYMS and _stem(source) == (word, prefix)]
                    if lengths:
                        roots.append((min(lengths), (((word, prefix),),)))
            for length, group in roots:
                fresh = tuple(dict.fromkeys(item for item in group if item not in seen))
                if not fresh or alternatives[offset:offset + len(fresh)] != _project_words(fresh, native):
                    continue
                end = offset + len(fresh)
                total = cost + length
                if end == len(alternatives):
                    best = total if best is None else min(best, total)
                else:
                    key = end, seen.union(fresh)
                    next_states[key] = min(next_states.get(key, total), total)
        if not next_states:
            break
        states = next_states
    return best


class _DiscoveryQuery:
    """Read the Java wire grammar in order. Every consumed byte is fixed or typed."""

    def __init__(self, query, max_intent_chars, policy=None):
        self.query = query
        self.offset = 0
        self.max_intent_chars = max_intent_chars
        self.policy = policy

    def graph(self):
        value = self.iri()
        if self.policy and value != self.policy.graph:
            self.reject()

    def accept(self, fragment):
        if self.query.startswith(fragment, self.offset):
            self.offset += len(fragment)
            return True
        return False

    def take(self, fragment):
        if not self.accept(fragment):
            self.reject()

    def read(self, pattern):
        match = pattern.match(self.query, self.offset)
        if not match:
            self.reject()
        self.offset = match.end()
        return match

    def choose(self, choices):
        for key, fragment in choices.items():
            if self.accept(fragment):
                return key
        self.reject()

    @staticmethod
    def reject():
        raise ProviderRequestDenied('SEARCH_GRAMMAR_REJECTED')

    def reject_terms(self):
        if self.policy:
            raise ProviderRequestDenied('INTENT_INVALID')
        self.reject()

    def slots(self, template, **fields):
        for fragment in re.split(r'(\$[a-z]+)', dedent(template)):
            if fragment.startswith('$'):
                fields[fragment[1:]]()
            else:
                self.take(fragment)

    def literal(self):
        return _JENA_ESCAPE.sub(lambda match: _UNESCAPE[match[0]], self.read(_JENA_LITERAL)[1])

    def iri(self):
        value = self.read(_IRI_TOKEN)[1]
        if not _HTTP_IRI.fullmatch(value):
            self.reject()
        return value

    def prefixes(self, variable, *, local=False, maximum=_MAX_NAMESPACES, metadata=False):
        string = f'STR({variable})'
        self.take('(')
        prefixes = []
        while len(prefixes) < maximum:
            self.take(f'{"(" if local else ""}STRSTARTS({string}, ')
            prefix = self.literal()
            if len(prefix) > _MAX_IRI_LENGTH or not prefix.endswith(('/', '#')) or not _HTTP_IRI.fullmatch(prefix):
                self.reject()
            if self.policy:
                self.policy.prefix(prefix, metadata)
            prefixes.append(prefix)
            self.take(')')
            if local:
                self.take(f' && STRLEN({string}) > STRLEN({_jena_literal(prefix)}))')
            if not self.accept(' || '):
                self.take(')')
                return tuple(prefixes)
        self.reject()

    def scope(self, variable, *, metadata=True):
        self.take(f'FILTER(isIRI({variable})) FILTER')
        allow = self.prefixes(variable, local=True)
        if len(set(allow)) != len(allow):
            self.reject()
        excluded = ()
        if metadata and self.accept(' FILTER(!'):
            excluded = self.prefixes(variable, metadata=True)
            self.take(')')
        return allow, excluded

    def fulltext(self, variable, score, *, samples=False, expected=None):
        if samples and self.accept('FILTER(false)'):
            return (), False
        native = self.accept(f'{variable} bif:contains ')
        if native:
            alternatives = _read_bif(self.literal(), samples)
            self.take(' OPTION (score ?textScore) .')
            if score:
                self.take(f' BIND(?textScore{_LABEL_WEIGHT} AS {score})')
        else:
            alternatives = self.portable_words(variable, score or '?portableMatches', samples)
        if self.policy and expected is not None and alternatives != _project_words(expected, native):
            self.reject()
        if not samples:
            maximum = _MAX_DISCOVERY_WORDS
            if self.policy:
                maximum = self.policy.words(alternatives)
            cost = _discovery_word_cost(alternatives, native, maximum)
            if cost is None:
                self.reject_terms()
            if cost > self.max_intent_chars:
                raise ProviderRequestDenied('INTENT_INVALID')
        return alternatives, native

    def portable_words(self, variable, score, samples):
        normalized = f'LCASE(STR({variable}))'
        for vowels in ('àáâäa', 'èéêëe', 'ìíîïi', 'òóôöo', 'ùúûüu'):
            normalized = f'REPLACE({normalized}, "[{vowels[:4]}]", "{vowels[4]}")'
        self.take(f'BIND({normalized} AS ?normalizedText) BIND((')
        alternatives = []
        for _ in range(_MAX_SAMPLE_WORDS if samples else _MAX_TEXT_ALTERNATIVES):
            self.take('IF((')
            words = []
            for _ in range(1 if samples else 3):
                self.take('CONTAINS(?normalizedText, "')
                words.append((self.read(_TOKEN)[0], False))
                self.take('")')
                if not self.accept(' && '):
                    break
            self.take('), 1, 0)')
            alternatives.append(tuple(words))
            if not self.accept(' + '):
                self.take(f'){"" if samples else _LABEL_WEIGHT} AS {score}) FILTER({score} > 0)')
                return tuple(alternatives)
        self.reject()

    def literal_list(self, maximum):
        values = []
        for _ in range(maximum):
            values.append(self.literal())
            if not self.accept(', '):
                return values
        self.reject()


def _read_bif(expression, samples):
    # Parse the Virtuoso expression too. SPARQL literal escaping alone would admit
    # a second, unconstrained query language inside bif:contains.
    maximum = _MAX_SAMPLE_WORDS if samples else _MAX_TEXT_ALTERNATIVES
    parts = expression.split(' OR ', maximum)
    if len(parts) > maximum:
        _DiscoveryQuery.reject()
    alternatives = []
    for alternative in parts:
        grouped = not samples and alternative.startswith('(') and alternative.endswith(')')
        words = alternative[1:-1].split(' AND ', 3) if grouped else [alternative]
        matches = [_BIF_TOKEN.fullmatch(word) for word in words]
        if (grouped and not 2 <= len(words) <= 3) or not all(matches):
            _DiscoveryQuery.reject()
        alternatives.append(tuple((match[1], bool(match[2])) for match in matches))
    return tuple(alternatives)


def _hl_text(query):
    query.take('  GRAPH ')
    query.graph()
    query.take(' {\n    VALUES ?t { ')
    artifact = query.choose({key: value + ' }\n' for key, value in _TEXT_TYPES.items()})
    query.take('    ?resource a ?t ; ?p ?label .\n'
               '    FILTER(isLiteral(?label))\n'
               f'    {_TEXT_PREDICATES}\n    ')
    query.scope('?resource', metadata=artifact in ('CLASS', 'PROPERTY', 'RELATIONSHIP'))
    query.take('\n    ')
    query.fulltext('?label', '?score')
    query.take('\n    OPTIONAL { ?resource rdfs:range ?rng . FILTER(isIRI(?rng)) }\n'
               '  }\n} ORDER BY DESC(?score) ?resource ?p ?label ?rng LIMIT 400\n')
    return artifact


def _hl_properties(query):
    row_class = None
    namespace = None

    def class_iri():
        nonlocal row_class, namespace
        value = query.iri()
        if query.policy:
            query.policy.identifier(value)
        if row_class is None:
            row_class = value
            separator = max(value.rfind('/'), value.rfind('#'))
            namespace = value[:separator + 1]
        elif value != row_class:
            query.reject()

    def class_namespace():
        query.take('FILTER')
        if query.prefixes('?p', maximum=1) != (namespace,):
            query.reject()

    def scope():
        allow, excluded = query.scope('?p')
        if not any(row_class.startswith(p) and len(row_class) > len(p) for p in allow) or any(
                row_class.startswith(p) for p in excluded):
            query.reject()

    query.slots('''\
          (GROUP_CONCAT(DISTINCT STR(?l); separator=" || ") AS ?labels)
          (SAMPLE(?c) AS ?comment) (SAMPLE(?r) AS ?rng) WHERE {
          GRAPH $graph {
            { $rowclass rdfs:subClassOf* ?d . ?p rdfs:domain ?d . BIND(1 AS ?hop) }
            UNION { ?p rdfs:domain owl:Thing . BIND(3 AS ?hop) }
            UNION { ?p a ?t . $namespace BIND(1 AS ?hop) }
            UNION {
              { { $rowclass rdfs:subClassOf* ?d0 . ?p0 rdfs:domain ?d0 }
                UNION { ?p0 rdfs:domain owl:Thing } }
              ?p0 rdfs:range ?d . FILTER(isIRI(?d) && ?d != owl:Thing)
              ?p rdfs:domain ?d . BIND(2 AS ?hop)
            }
            UNION {
              { { $rowclass rdfs:subClassOf* ?d1 . ?q rdfs:domain ?d1 }
                UNION {
                  { { $rowclass rdfs:subClassOf* ?d2 . ?q0 rdfs:domain ?d2 }
                    UNION { ?q0 rdfs:domain owl:Thing } }
                  ?q0 rdfs:range ?d3 . FILTER(isIRI(?d3) && ?d3 != owl:Thing)
                  ?q rdfs:domain ?d3
                } }
              ?p rdfs:subPropertyOf ?q . BIND(2 AS ?hop)
            }
            ?p a ?t . VALUES ?t { owl:ObjectProperty owl:DatatypeProperty }
            $scope
            OPTIONAL { ?p rdfs:label ?l . FILTER(LANG(?l) IN ("it", "en", "")) }
            OPTIONAL { ?p rdfs:comment ?c . FILTER(LANG(?c) = "it") }
            OPTIONAL { ?p rdfs:range ?r . FILTER(isIRI(?r)) }
          }
        } GROUP BY ?p ?t ORDER BY ?p ?t LIMIT 2001
        ''', graph=query.graph, rowclass=class_iri, namespace=class_namespace, scope=scope)
    return 'PROPERTY'


def _hl_classes(query):
    query.slots('''\
          (SAMPLE(?c) AS ?comment) WHERE {
          GRAPH $graph {
            ?k a owl:Class .
            FILTER$namespace
            $scope
            OPTIONAL { ?k rdfs:label ?l . FILTER(LANG(?l) IN ("it", "en", "")) }
            OPTIONAL { ?k rdfs:comment ?c . FILTER(LANG(?c) = "it") }
          }
        } GROUP BY ?k ORDER BY ?k LIMIT 2001
        ''', graph=query.graph, namespace=lambda: query.prefixes('?k', maximum=1), scope=lambda: query.scope('?k'))
    return 'CLASS'


def _hl_values(query):
    query.take('  GRAPH ')
    query.iri()
    query.take(' {\n    { ?x skos:prefLabel ?lab ; skos:inScheme ?scheme .\n      ')
    text_start = query.offset
    alternatives, native = query.fulltext('?lab', '', samples=True)
    text = query.query[text_start:query.offset]
    query.take('\n      FILTER(LCASE(STR(?lab)) IN (')
    labels = query.literal_list(2 * _MAX_VALUES)
    query.take('))\n      BIND("concept" AS ?kind)\n      ?x a ?ct . ')
    scope = query.scope('?ct')
    query.take(' FILTER(?ct != skos:Concept)\n    }\n    UNION {\n'
               '      ?x skos:notation ?lab ; skos:inScheme ?scheme .\n      FILTER(STR(?lab) IN (')
    raw = query.literal_list(_MAX_VALUES)
    if len(set(raw)) != len(raw) or any(not v or v.strip(_JAVA_WHITESPACE) != v or _utf16_length(v) > 128
                                      or any(category(c) == 'Cc' for c in v) for v in raw):
        query.reject()
    lowered = [v.lower() for v in raw]
    expected_labels = list(dict.fromkeys([_strip_accents(v.replace('_', ' ')) for v in lowered] + lowered))
    tokens = dict.fromkeys(word for value in raw for word in _italian_tokens(value)
                           if len(word) >= 3 and not word.isdigit())
    expected = tuple((_stem(word),) for word in list(tokens)[:_MAX_SAMPLE_WORDS])
    if labels != expected_labels or alternatives != _project_words(expected, native):
        query.reject()
    query.take('))\n      BIND("notation" AS ?kind)\n      ?x a ?ct . ')
    if query.scope('?ct') != scope:
        query.reject()
    query.take(' FILTER(?ct != skos:Concept)\n    }\n    UNION {\n'
               '      ?x a owl:Class ; rdfs:label ?lab .\n      ')
    query.take(text)
    query.take('\n      BIND("class" AS ?kind)\n      ')
    if query.scope('?x') != scope:
        query.reject()
    query.take('\n    }\n  }\n} ORDER BY ?kind ?x ?lab LIMIT 200\n')
    return 'CONCEPT'


_DESCRIPTION = '?resource rdfs:comment|skos:definition ?description .'
_DESCRIPTION_TEST = 'isLiteral(?description) && CONTAINS(LCASE(STR(?description)),'


def _standalone_terms(query, resource_scope):
    phrase = query.accept(' BIND(IF(CONTAINS(LCASE(STR(COALESCE(?label,?resource))),LCASE(')
    if phrase:
        value = query.literal()
        words = list(_words(value))
        if (not value.strip(_JAVA_WHITESPACE) or len(words) > 1 or '\n' in value or '\r' in value
                or any(normalize('NFC', word.lower()) in _METALANGUAGE for word in words)):
            query.reject_terms()
        term = f'LCASE({_jena_literal(value)})'
        query.take(f')),1,0) AS ?labelMatchCount) OPTIONAL {{ {_DESCRIPTION}'
                   f' FILTER({_DESCRIPTION_TEST}{term})) }}'
                   ' BIND(IF(?labelMatchCount=0 && BOUND(?description),1,0) AS ?descriptionMatchCount)'
                   ' BIND(?labelMatchCount + ?descriptionMatchCount >= 1 AS ?legacyMatch)')
        return [value], False

    query.take(' BIND(')
    terms = []
    for _ in range(_MAX_DISCOVERY_WORDS):
        query.take('IF(CONTAINS(?searchLabel,')
        term = query.literal()
        if list(_words(term)) != [term] or term != term.lower() or term in _STOP_WORDS or normalize('NFC', term) in _METALANGUAGE:
            query.reject_terms()
        terms.append(term)
        query.take('),1,0)')
        if not query.accept(' + '):
            break
    else:
        query.reject_terms()
    if len(set(terms)) != len(terms):
        query.reject_terms()
    literals = [_jena_literal(term) for term in terms]
    hits = ' '.join(
        f'(MAX(IF(CONTAINS(?searchDescription,{literal}),1,0)) AS ?descriptionHit{index})'
        for index, literal in enumerate(literals)
    )
    descriptions = ' + '.join(
        f'IF(CONTAINS(?searchLabel,{literal}),0,COALESCE(?descriptionHit{index},0))'
        for index, literal in enumerate(literals)
    )
    query.take(' AS ?labelMatchCount)'
               f' OPTIONAL {{ SELECT ?resource {hits} WHERE {{ {resource_scope} {_DESCRIPTION}'
               ' FILTER(isLiteral(?description)) BIND(LCASE(STR(?description)) AS ?searchDescription)'
               ' } GROUP BY ?resource }'
               f' BIND({descriptions} AS ?descriptionMatchCount)'
               ' BIND(?labelMatchCount + ?descriptionMatchCount AS ?matchCount) BIND(?matchCount >= ')
    minimum = range(1, len(terms) + 1) if len(terms) >= 3 else (1,)
    query.choose({n: f'{n} AS ?legacyMatch)' for n in minimum})
    return terms, True


def _standalone_ranking(query, terms):
    query.take(_NORMALIZE_LABEL_JENA + ' BIND(')
    languages = set()
    for index in range(_MAX_LANGUAGE_POINTS):
        if not query.accept('IF(LCASE(COALESCE(LANG(?label),""))='):
            break
        language = query.literal()
        if not _LANGUAGE.fullmatch(language) or language in languages:
            query.reject()
        languages.add(language)
        query.take(f',{_MAX_LANGUAGE_POINTS - index},')
    query.take('0' + ')' * len(languages) + ' AS ?languagePoints)')
    intent = _SPACE_RUN.sub(' ', ' '.join(terms)).strip(' \x1c\x1d\x1e\x1f').lower()
    literal = _jena_literal(intent)
    compact = _jena_literal(intent.replace(' ', ''))
    regex_intent = _REGEX_META.sub(lambda m: '\\' + m[0], intent)
    word_pattern = _jena_literal(f'(^|{_NON_WORD}){regex_intent}($|{_NON_WORD})')
    query.take(f'{_QUALITY_START}{compact},95,IF(STRSTARTS(?normalizedLabel,{literal}),80,'
               f'IF(REGEX(?normalizedLabel,{word_pattern}),65,'
               f'IF(CONTAINS(?normalizedLabel,{literal}),50,20)))) AS ?labelQuality)')


def _standalone(query):
    query.take(' ?legacyMatch ?matchedComment ?score FROM ')
    query.graph()
    query.take(' WHERE { ')
    scope_start = query.offset
    artifact = query.choose(PATTERNS)
    data_column = artifact in ('PROPERTY', 'RELATIONSHIP')
    scope = query.scope('?resource', metadata=data_column)
    resource_scope = query.query[scope_start:query.offset]
    query.take(' FILTER(isIRI(?resource)) OPTIONAL { ?resource rdfs:label|skos:prefLabel ?label }'
               ' BIND(LCASE(STR(COALESCE(?label,""))) AS ?searchLabel)')
    terms, by_words = _standalone_terms(query, resource_scope)
    if query.policy:
        query.policy.terms(terms)
    if sum(_utf16_length(term.replace('i\u0307', '\u0130') if by_words else term)
           for term in terms) > query.max_intent_chars:
        raise ProviderRequestDenied('INTENT_INVALID')
    _standalone_ranking(query, terms)
    expected = _phrase_alternatives(' '.join(terms)) if query.policy or not by_words else None
    if query.accept(' OPTIONAL { SELECT ?resource (MAX(?fullTextScore) AS ?providerScore)'):
        query.take(' (GROUP_CONCAT(DISTINCT IF(?p IN (rdfs:comment,skos:definition),STR(?searchLiteral),"");separator=" " )'
                   ' AS ?matchedComment) WHERE { ' + PATTERNS[artifact] + ' '
                   '?resource ?p ?searchLiteral . FILTER(isLiteral(?searchLiteral))'
                   f' {_TEXT_PREDICATES} ')
        if query.scope('?resource', metadata=data_column) != scope:
            query.reject()
        query.take(' ')
        alternatives, native = query.fulltext('?searchLiteral', '?fullTextScore', expected=expected)
        if not query.policy and not by_words and alternatives != _project_words(expected, native):
            query.reject()
        query.take(' } GROUP BY ?resource }'
                   ' BIND(IF(?legacyMatch,1,0) + COALESCE(?providerScore/(1+?providerScore),0) AS ?score)'
                   ' FILTER(?legacyMatch || BOUND(?providerScore))')
    else:
        if expected or (by_words and any(next(_italian_tokens(term), None) for term in terms)):
            query.reject()
        query.take(' BIND(0 AS ?score) FILTER(?legacyMatch)')
    query.take(' } ORDER BY DESC(?score) ')
    if by_words:
        query.take('DESC(?matchCount) DESC(?labelMatchCount) DESC(?languagePoints) DESC(?labelQuality)')
    else:
        query.take('DESC(?labelMatchCount) DESC(?labelQuality) DESC(?languagePoints)')
    query.take(' STRLEN(?searchLabel) ?resource ?label LIMIT 50')
    return artifact


def _new_search_form(query, max_intent_chars, policy=None):
    wire = _DiscoveryQuery(query, max_intent_chars, policy)
    if wire.accept(_HL_PREFIX):
        templates = {_HL_SELECT: _hl_text, _PROFILE_SELECT: _hl_properties,
                     _CLASSES_SELECT: _hl_classes, _VALUES_SELECT: _hl_values}
        select = wire.choose({select: select for select in templates})
        if policy and select == _VALUES_SELECT:
            wire.reject()
        artifact, row_limit = templates[select](wire), _SEARCH_LIMITS[select]
    else:
        wire.take(PREFIX + _STANDALONE_SELECT)
        artifact, row_limit = _standalone(wire), 50
    if wire.offset != len(query):
        wire.reject()
    return {'artifactType': artifact, 'query': query, 'rowLimit': row_limit}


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


def validate_search_form(body, *, max_bytes, max_intent_chars, policy=None):
    if type(max_intent_chars) is not int or not 1 <= max_intent_chars <= _MAX_INTENT_UNITS:
        raise ProviderRequestDenied('INTENT_LIMIT_INVALID')
    form = _form(body, max_bytes, ('query', 'format'))
    if form['format'] != 'application/sparql-results+json':
        raise ProviderRequestDenied('RESPONSE_FORMAT_INVALID')
    query = form['query']
    if policy:
        # Live discovery requires an explicit graph and namespace scope.
        return _new_search_form(query, max_intent_chars, policy)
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
    return _new_search_form(query, max_intent_chars)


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
