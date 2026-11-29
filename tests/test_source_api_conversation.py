"""Gateway D-109 scope with a synthetic custodian and two source collections."""
import base64
from contextlib import contextmanager
from email.message import Message
import hashlib
import hmac
import json
import secrets
from unittest import TestCase, mock

from tools import source_api_adapter as adapter
from tools.mcp_dispatch_contract import EXECUTE_PATH
from tools.release_family_source_api import BINDINGS_PATH, CONTROL_PATHS, NOTICE_ID, conversation_resources


NOW = 100
PATHS = {name: path for path, name in CONTROL_PATHS.items()}


def registry_entry(endpoint='https://catalog.example.invalid', suffix='one', tenant='tenant-a'):
    return {'bindingRef': 'gateway://sources/' + suffix, 'title': 'Approved catalogue',
            'contract': adapter.CONTRACT, 'origin': 'https://deployed.example.invalid',
            'allowedNetworks': ['192.0.2.0/24'], 'credentialRef': 'secret://' + suffix,
            'registrationEndpoint': endpoint, 'tenants': [tenant], 'collections': ['edicole', 'cantieri'],
            'limits': {'maxPageBytes': 4096, 'timeout': 'PT2S', 'maxRequestsPerMinute': 12, 'maxConcurrency': 2},
            'status': 'ACTIVE'}


def load_registry(*entries):
    aliases = {entry['bindingRef']: entry['registrationEndpoint'] for entry in entries if 'registrationEndpoint' in entry}
    bindings = [{key: value for key, value in entry.items() if key != 'registrationEndpoint'} for entry in entries]
    return adapter.load_registry(json.dumps(
        {'schema': adapter.REGISTRY_SCHEMA, 'revision': 1, 'bindings': bindings}).encode(), aliases)


class CustodyConversation(TestCase):
    def setUp(self):
        self.entry = registry_entry()
        self.ref = self.entry['bindingRef']
        self.binding = load_registry(self.entry)[1][self.ref]
        self.admission = adapter.Admission('installation', 'https://issuer.example.invalid', 'gateway', 'source.fetch',
                                           {'ONBOARDING': 'onboarding', 'INGESTION': 'ingestion'})
        self.key = secrets.token_hex(32)
        self.bindings_key = secrets.token_hex(32)
        self.config = mock.Mock(admission=self.admission, receipt_key=self.key,
                                bindings_receipt_key=self.bindings_key, mcp_workload='mcp', fetch_path=adapter.FETCH_PATH)
        self.config.registry.return_value = (1, {self.ref: self.binding})
        self.config.credential_present.return_value = False
        self.token = secrets.token_urlsafe(32)
        self.config.credential.return_value = self.token

    def service_request(self, path, arguments, tenant='tenant-a', workload='onboarding'):
        body = json.dumps(arguments).encode()
        claims = {'purpose': adapter.PURPOSE, 'installation': self.admission.installation,
                  'issuer': self.admission.issuer, 'audience': self.admission.audience,
                  'scope': self.admission.scope, 'actor': 'SERVICE', 'subject': workload, 'workload': workload,
                  'tenant': tenant, 'iat': NOW - 1, 'exp': NOW + 5,
                  'requestHash': adapter.request_hash('POST', path, body)}
        headers = Message()
        headers.add_header('Content-Type', 'application/json')
        headers.add_header(adapter.HEADER, adapter.sign_receipt(self.key, claims))
        return body, headers

    def service(self, path, arguments, tenant='tenant-a', workload='onboarding', **options):
        body, headers = self.service_request(path, arguments, tenant, workload)
        return json.loads(adapter.dispatch(self.config, 'POST', path, headers, body, now=NOW, **options).body)

    def bindings(self, args, tenant='tenant-a', *, tamper=False):
        body = json.dumps({'Arguments': args}).encode()
        claims = {'v': 1, 'purpose': 'source-api-bindings', 'method': 'POST', 'path': BINDINGS_PATH,
                  'bodyHash': hashlib.sha256(body).hexdigest(), 'capability': adapter.BINDINGS_CAPABILITY,
                  'issuer': self.admission.issuer, 'audience': self.admission.audience,
                  'workload': 'mcp', 'tenant': tenant, 'scope': adapter.BINDINGS_CAPABILITY, 'actor': 'HUMAN',
                  'installation': self.admission.installation, 'subject': 'operator', 'acr': 'trusted-context',
                  'iat': NOW - 1, 'exp': NOW + 5}
        encoded = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b'=')
        digest = hmac.new(self.bindings_key.encode('ascii'), b'ouf-source-api-bindings-v1.' + encoded,
                          hashlib.sha256).digest()
        receipt = encoded + b'.' + base64.urlsafe_b64encode(digest).rstrip(b'=')
        headers = Message()
        headers.add_header('Content-Type', 'application/json')
        headers.add_header(adapter.OWNER_RECEIPT_HEADER, receipt.decode())
        return json.loads(adapter.dispatch(self.config, 'POST', BINDINGS_PATH, headers,
                                           body + (b' ' if tamper else b''), now=NOW).body)

    def denied(self, code, callback, *args, **kwargs):
        with self.assertRaises(adapter.SourceFailure) as failure:
            callback(*args, **kwargs)
        self.assertEqual(failure.exception.code, code)
        self.assertNotIn(self.token.encode(), failure.exception.body())

    def test_origin_resolution_uses_installation_binding_and_tenant(self):
        result = self.service(PATHS['resolve'], {'endpoint': self.entry['registrationEndpoint'].upper() + ':443/'})
        self.assertEqual(result, {'bindingRef': self.ref, 'credentialRef': self.entry['credentialRef']})
        self.denied('SOURCE_BINDING_NOT_ALLOWED', self.service, PATHS['resolve'],
                    {'endpoint': self.entry['origin']})
        self.denied('SOURCE_BINDING_NOT_ALLOWED', self.service, PATHS['resolve'],
                    {'endpoint': self.entry['registrationEndpoint']}, tenant='neighbor')
        self.denied('SOURCE_ADMISSION_DENIED', self.service, PATHS['resolve'],
                    {'endpoint': self.entry['registrationEndpoint']}, workload='ingestion')
        self.config.credential.assert_not_called()

    def test_registration_rejects_sensitive_fields_and_values_without_echo(self):
        for args in ({'endpoint': 'Bearer ' + self.token}, {'endpoint': self.token},
                     {'endpoint': self.entry['registrationEndpoint'] + '/?api_key=' + self.token},
                     {'endpoint': self.entry['registrationEndpoint'], 'extras': {'api-key': self.token}}):
            self.denied('ONB_API_PLAINTEXT_FORBIDDEN', self.service, PATHS['resolve'], args)
        self.denied('ONB_API_PLAINTEXT_FORBIDDEN', self.bindings, {'after': 'Bearer ' + self.token})
        self.config.registry.assert_not_called()
        self.config.credential.assert_not_called()

    def test_custodian_confirmation_and_binding_discovery(self):
        reference = {'bindingRef': self.ref, 'credentialRef': self.entry['credentialRef']}
        self.denied('SOURCE_BINDING_NOT_ALLOWED', self.service, PATHS['confirm'], reference)
        self.assertEqual(self.bindings({})['bindings'], [])
        self.config.credential_present.return_value = True
        self.denied('SOURCE_BINDING_NOT_ALLOWED', self.service, PATHS['confirm'],
                    {**reference, 'credentialRef': 'secret://different-slot'})
        self.assertEqual(self.service(PATHS['confirm'], reference), {'bindingRef': self.ref, 'status': 'ACTIVE'})
        self.assertEqual(self.service(PATHS['confirm'], reference), {'bindingRef': self.ref, 'status': 'ACTIVE'})
        visible = self.bindings({})
        self.assertEqual(visible['next']['arguments'], {'bindingRef': self.ref})
        self.assertEqual(set(visible['bindings'][0]), {'bindingRef', 'title', 'contract', 'status'})
        self.assertEqual(self.bindings({}, tenant='neighbor')['bindings'], [])
        self.denied('SOURCE_ADMISSION_DENIED', self.bindings, {}, tamper=True)
        self.config.credential.assert_not_called()

    def test_quota_is_shared_by_both_collections_and_uses_runtime_rate_identity(self):
        self.config.credential_present.return_value = True
        quotas = [self.service(PATHS['quota'], {'bindingRef': self.ref, 'collection': collection})
                  for collection in ('edicole', 'cantieri')]
        self.assertEqual(quotas[0], quotas[1])
        self.assertEqual(quotas[0], {'windows': [{'limitRef': 'source-api-rate:' + adapter.quota_key(
            self.admission.installation, self.binding), 'windowSeconds': 60, 'maxRequests': 12}]})
        self.denied('SOURCE_BINDING_NOT_ALLOWED', self.service, PATHS['quota'],
                    {'bindingRef': self.ref, 'collection': 'foreign'})
        self.config.credential.assert_not_called()

    def test_catalogue_fetch_resolves_secret_only_after_admission_and_refuses_reflection(self):
        args = {'bindingRef': self.ref, 'parameters': {'resource': 'COLLECTIONS'}, 'correlationId': 'test'}
        path = adapter.FETCH_PATH
        self.denied('SOURCE_BINDING_NOT_ALLOWED', self.service, path, args)
        self.config.credential.assert_not_called()
        self.config.credential_present.return_value = True

        @contextmanager
        def admit(binding):
            self.assertEqual(binding, self.binding)
            yield

        limiter = mock.Mock(admit=admit)
        reflected = ''.join('\\u%04x' % ord(char) for char in self.token).encode()
        for payload in (self.token.encode(), reflected):
            body = b'{"debug":"' + payload + b'"}'
            upstream = adapter.Upstream(200, {'Content-Type': ['application/json']}, body)
            with mock.patch.object(adapter, 'exchange', return_value=upstream) as exchange:
                self.denied('SOURCE_RESPONSE_INVALID', self.service, path, args, limiter=limiter)
                self.assertEqual(exchange.call_args.args[1:], ('/collections', self.token))
        with mock.patch.object(adapter, 'exchange', return_value=adapter.Upstream(401, {}, b'')):
            self.denied('SOURCE_CREDENTIAL_REJECTED', self.service, path, args, limiter=limiter)
        reflected_denial = adapter.Upstream(401, {}, b'{"error":"' + self.token.encode() + b'"}')
        with mock.patch.object(adapter, 'exchange', return_value=reflected_denial):
            self.denied('SOURCE_CREDENTIAL_REJECTED', self.service, path, args, limiter=limiter)

        rows = [{'collection': name, 'schemaVersion': 'v1'} for name in ('edicole', 'cantieri', 'other')]
        catalogue = {'schemaVersion': 'test-catalogue', 'collections': rows}
        upstream = adapter.Upstream(200, {'Content-Type': ['application/json']}, json.dumps(catalogue).encode())
        with mock.patch.object(adapter, 'exchange', return_value=upstream):
            result = self.service(path, args, limiter=limiter)
        self.assertEqual(result['collections'], rows[:2])
        self.assertEqual(result['schemaVersion'], adapter.catalog_digest([('edicole', 'v1'), ('cantieri', 'v1')]))

    def test_registration_registry_rejects_slot_aliasing_and_preserves_legacy(self):
        with self.assertRaisesRegex(adapter.ConfigurationDenied, 'REGISTRATION_SLOT_AMBIGUOUS'):
            load_registry(self.entry, registry_entry(suffix='other'))
        with self.assertRaisesRegex(adapter.ConfigurationDenied, 'REGISTRATION_SLOT_AMBIGUOUS'):
            load_registry(self.entry, {**registry_entry(suffix='other', tenant='neighbor'),
                                       'credentialRef': self.entry['credentialRef']})
        legacy = {key: value for key, value in self.entry.items() if key != 'registrationEndpoint'}
        self.assertIsNone(load_registry(legacy)[1][self.ref].registration_endpoint)

    def test_binding_selection_reserves_one_of_four_alternatives_for_pagination(self):
        entries = [registry_entry(endpoint=f'https://catalog-{i}.example.invalid', suffix=f'binding-{i}')
                   for i in range(5)]
        self.config.registry.return_value = load_registry(*reversed(entries))
        self.config.credential_present.return_value = True

        page = self.bindings({})
        alternatives = page['next']['alternatives']
        self.assertEqual(len(alternatives), 4)
        continuation = alternatives[-1]
        self.assertTrue(page['hasMore'])
        self.assertEqual(continuation['tool'], 'source.api.bindings.read')
        self.assertEqual(continuation['arguments']['after'], page['nextCursor'])
        remainder = self.bindings(continuation['arguments'])
        self.assertFalse(remainder['hasMore'])
        self.assertEqual([alt['arguments']['bindingRef'] for alt in alternatives[:-1] +
                          remainder['next']['alternatives']], [entry['bindingRef'] for entry in entries])


class ConversationRoutes(TestCase):
    def test_exact_source_routes_and_ingestion_notice_selector(self):
        resource = {'id': 'mcp-source-revision-read', 'body': {
            'labels': {}, 'upstream': {'scheme': 'http', 'timeout': {'read': 3}},
            'plugins': {'request-validation': {'body_schema': {'type': 'object', 'properties': {}}},
                        'limit-count': {}, 'serverless-post-function': {}}}}
        routes = {route['id']: route['body'] for route in conversation_resources(
            lambda name: {'$installation': name}, [resource, {**resource, 'id': 'mcp-ingestion-status'}])}
        dispatches = {route['uri'].removeprefix(EXECUTE_PATH) for key, route in routes.items()
                      if key.startswith('mcp-source-api-')}
        self.assertEqual(dispatches, {'/source.api/' + suffix for suffix in (
            'bindings', 'collections', 'prepare', 'read', 'registration/prepare', 'collections/select', 'cadence/set')}
            | {'/ouf.ingestion.delta.read'})
        self.assertTrue(all(route['upstream']['retries'] == 0 for route in routes.values()))
        dispatch = routes['mcp-source-api-registration-prepare']['plugins']
        self.assertEqual(dispatch['serverless-pre-function']['phase'], 'rewrite')
        self.assertEqual(dispatch['serverless-post-function']['phase'], 'access')
        notice = routes[NOTICE_ID]
        self.assertEqual(notice['methods'], ['POST'])
        self.assertEqual(notice['labels']['ouf-ingestion-workload'], {'$installation': 'iam.workloadClients.ingestion'})
        selector = notice['vars'][0][2]
        self.assertRegex('/api/onboarding/v1/sources/source-a/schema-surveillance', selector)
        self.assertNotRegex('/api/onboarding/v1/sources/source-a/schema-surveillance/resolve', selector)
