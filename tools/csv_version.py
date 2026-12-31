"""Private, opt-in projections of ouf.csv-version.v1. Never edit the pinned exchange matrices."""
import hashlib
import json
from pathlib import Path

from tools.csv_lua import lua_source
from tools.shared_contracts import expected

SCHEMA = Path(__file__).resolve().parents[1] / 'contracts/ouf.csv-version.v1/ouf.csv-version.v1.schema.json'
DIGEST = expected(SCHEMA)
OPERATIONS = {'csv-version-' + op: op for op in ('start', 'group', 'resume', 'finish', 'lookup', 'differences', 'lists')}
CHECKS = ('ingestion-mapping-compatibility', 'udp-mapping-compatibility', 'udp-onboarding-install')
# What the chat reads about the published lists: which can be updated, and what the person chose on the protected page.
DESTINATIONS = ('destinations', 'destination-selection')
ROUTES = {'codelist-open', 'codelist-check-i', 'codelist-check-u',
          *('row-model-' + action for action in (*OPERATIONS, *CHECKS, 'create', *DESTINATIONS,
                                                 'udp-onboarding-visibility'))}
MIB = 1024 * 1024
PUBLICATION = (r'^(?:[A-Za-z0-9][A-Za-z0-9_.:-]*:[A-Za-z0-9][A-Za-z0-9_.-]*:sha256:[0-9a-f]{64}'
               r'|urn:ouf:publication:[A-Za-z0-9._:-]+|[a-z0-9][a-z0-9.-]*)$')


class CsvVersion:
    def __init__(self, rows, concurrency, readers, dual, triple):
        raw = SCHEMA.read_bytes().replace(b'\r\n', b'\n')
        if hashlib.sha256(raw).hexdigest() != DIGEST:
            raise ValueError('CSV version schema drift')
        self.defs = json.loads(raw)['$defs']
        self.defs['destination']['oneOf'][1]['properties']['basePublicationRef'] = {
            'type': 'string', 'pattern': PUBLICATION, 'maxLength': 512}
        self.rows = rows
        self.concurrency = concurrency
        self.profiles = ['ouf.codelist.v2'] if dual or triple else []
        if triple:
            self.profiles.append('ouf.codelist.v3')
        self.readers = readers
        for schema in [self.defs['asset'], *self.defs['start']['oneOf']]:
            schema['properties']['rows']['maximum'] = rows
        for key in ('asset', 'finish', 'group', 'lists'):
            fields = self.defs[key]['properties']
            fields['groupNo' if 'groupNo' in fields else 'groupCount']['maximum'] = rows
        self.defs['row']['properties']['ordinal']['maximum'] = rows - 1

    def schema(self, name):
        # The same document is embedded under several unrelated $defs roots.
        def expand(node):
            if isinstance(node, list):
                return [expand(v) for v in node]
            if not isinstance(node, dict):
                return node
            # APISIX cannot reliably distinguish a missing const from const:null.
            if node == {'const': None}:
                return {'type': 'null'}
            if 'const' in node:
                return {'enum': [node['const']]}
            if '$ref' in node:
                return self.schema(node['$ref'].removeprefix('#/$defs/'))
            return {k: expand(v) for k, v in node.items()}

        return expand(self.defs[name])

    def create(self, profiles=None):
        profiles = self.profiles if profiles is None else profiles
        branches = []
        for branch in self.schema('create')['oneOf']:
            fields = branch['properties']
            if 'readerProofsContract' in fields and not self.readers:
                continue
            if 'extensions' in fields:
                if not profiles:
                    continue
                fields['extensions']['items']['enum'] = profiles
            branches.append(branch)
        return {'oneOf': branches}

    def exchange(self, defs, version):
        # OPEN and CHECK are also served on the dedicated vocabulary host.
        profiles = [] if version == 1 else [f'ouf.codelist.v{version}']
        defs['open']['properties']['Arguments'] = self.create(profiles)
        defs['opened'] = {'oneOf': [defs['opened'], self.schema('current')]}
        defs['asset'] = self.schema('asset')

    def failures(self):
        from tools.release_family_codelist import literal
        return (lua_source('csv_version_failure.lua')
                + lua_source('csv_version_owner_failure.lua').replace('__FAILURE__', literal(self.schema('failure'))))

    def close_failures(self, resources):
        """Close the refusals of every route that carries a version. client-control is the first plugin that refuses."""
        guard = lua_source('csv_version_refusals.lua').replace('__FAILURES__', lua_source('csv_version_failure.lua'))
        for resource in resources:
            if resource['kind'] == 'routes' and resource['id'] in ROUTES:
                resource['body']['plugins']['client-control'].setdefault('_meta', {})['pre_function'] = guard

    def asset_guard(self):
        return lua_source('csv_version_asset.lua').replace('__ROW_LIMIT__', str(self.rows))

    def differences_authority(self, path, capability):
        from tools.release_family_row_model import closed
        binding = closed(sourceId=self.schema('sourceId'), practiceRef=self.schema('uuid'),
                         revision={'type': 'integer', 'minimum': 1, 'maximum': 2147483647},
                         comparisonRef=self.schema('uuid'), comparisonHash=self.schema('hash'))
        return onboarding_authority(path, capability, binding, self.schema('uuid'), self.schema('counter'))

    def selection(self):
        """Open the protected choice of one analysis, or read back the answer given there."""
        from tools.release_family_row_model import closed
        return {'type': 'object', 'oneOf': [
            closed(selectionRef=self.schema('uuid')),
            closed(analysisId={'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
                   selectionRevision={'type': 'integer', 'minimum': 1, 'maximum': 2**53 - 1},
                   commandKey=self.schema('uuid'))]}

    def selected(self):
        from tools.release_family_row_model import closed
        fields = dict(selectionRef=self.schema('uuid'),
                      expiresAt={'type': 'string', 'pattern': r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$'})
        return {'oneOf': [
            closed(**fields, state={'const': 'SELECTED'}, destination=self.schema('destination')),
            closed(**fields, state={'enum': ['PENDING', 'STALE', 'EXPIRED']}, destination={'type': 'null'})]}

    def response_guard(self, op):
        from tools.release_family_codelist import document_guard
        defs = self.defs.copy()
        if op == 'destinations':
            item = {'type': 'object', 'additionalProperties': False,
                    'required': ['destination', 'visibleSince'],
                    'properties': {'destination': self.schema('destination')['oneOf'][1],
                                   'visibleSince': {'type': 'string',
                                                    'pattern': r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$'}}}
            from tools.release_family_row_model import closed
            legacy = closed(reasonCode={'const': 'CSV_BEFORE_VERSIONS'})
            answer = {'type': 'array', 'items': {'oneOf': [item, legacy]}}
        elif op == 'destination-selection':
            answer = self.selected()
        elif op in ('differences', 'lists'):
            answer = defs['page' if op == 'differences' else 'listGroup']
        else:
            answer = {'oneOf': [{'$ref': '#/$defs/result'}, {'$ref': '#/$defs/progress'}]}
        defs['answer'] = answer
        names = ['answer'] + ([] if op in DESTINATIONS else ['result'])
        guard = document_guard(defs, names, True, 'csv_version_response.lua', turns=True)
        return guard.replace('__OP__', op).replace('__VERSION_FAILURE__', self.failures())

    def guard(self, op):
        from tools.release_family_codelist import document_guard
        key = 'asset' if op in CHECKS else op
        schema = self.create() if key == 'create' else self.schema(key)
        script = document_guard({'wire': schema}, ['wire'], True, 'csv_version.lua', turns=True)
        helper = self.asset_guard() if key == 'asset' else ''
        return script.replace('__OP__', key).replace('__VALID_ASSET__', helper)


def onboarding_authority(path, capability, binding, uuid, counter, *, references=False):
    from tools.release_family_codelist import document_guard
    from tools.release_family_row_model import closed
    digest = {'type': 'string', 'pattern': '^[0-9a-f]{64}$'}
    identity = {'type': 'string', 'minLength': 1, 'pattern': r'^[^\u0000-\u001f\u007f-\u009f]+$'}
    proof = closed(v={'const': 1}, purpose={'const': 'onboarding-human-delegation'},
                   path={'const': path}, method={'const': 'POST'}, capability={'const': capability},
                   bodyHash=digest, requestHash=digest, iat=counter, exp=counter,
                   issuer=identity, audience=identity, workload=identity, subject=identity,
                   tenant=dict(identity, maxLength=256), client=identity, acr=identity,
                   roles={'type': 'string'}, scope=dict(identity, maxLength=8192),
                   correlationId=uuid, binding=binding)
    guard = document_guard({'proof': proof}, ['proof'], True, 'onboarding_delegation.lua', references=references)
    return guard.replace('__DELEGATION__', lua_source('delegation.lua'))
