import json
import sqlite3
from contextlib import closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import IPv4Address

from tools.operational_incidents import SQLiteOperationalIncidentStore as CollectorStore
from tests.tenant_operational_api import GatewayOperationalOwnerAPI as TenantAPI
from owner_authorization_fixture import fixture_owner_authorize
from tools.gateway_operational_api import GatewayOperationalOwnerAPI
from tools.reference_operational_incidents import SQLiteOperationalIncidentStore


def trusted_headers():
    return {
        "X-OUF-Gateway-Verified": "true",
        "X-OUF-Tenant-ID": "tenant",
        "X-OUF-Principal-ID": "operator",
        "X-OUF-Authorization-Decision-Ref": "authz://decision/1",
    }


def test_private_owner_cold_start_and_restore(tmp_path):
    """Host the reference adapter only on loopback. SQLite stays on its opening thread."""
    directory = tmp_path / 'owner'
    directory.mkdir(mode=0o700)
    path = directory / 'incidents.sqlite'
    restored = tmp_path / 'restored.sqlite'
    headers = trusted_headers()
    tenant = headers['X-OUF-Tenant-ID']

    def authorize(context, capability, resource):
        if resource['tenant'] != tenant or context['X-OUF-Principal-ID'] != headers['X-OUF-Principal-ID']:
            return {'allowed': False}
        return fixture_owner_authorize(context, capability, resource)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            code, result = self.server.owner.handle(self.path, dict(self.headers), body)
            self.send_response(code)
            self.end_headers()
            self.wfile.write(json.dumps(result).encode())

    def request(endpoint, context):
        with closing(HTTPConnection(*server.server_address, timeout=3)) as client:
            client.request('POST', endpoint, b'{}', context)
            server.handle_request()
            response = client.getresponse()
            return response.status, json.loads(response.read())

    record = dict(dedup_key='fixture:dependency', event_type='DEPENDENCY_UNAVAILABLE',
                  severity='ERROR', error_code='UNAVAILABLE', impact_summary='Dependency unavailable.')
    loopback = str(IPv4Address(bytes([127, 0, 0, 1])))
    with HTTPServer((loopback, 0), Handler) as server:
        server.timeout = 3
        assert not path.exists()
        with closing(SQLiteOperationalIncidentStore(path)) as store:
            owner = server.owner = GatewayOperationalOwnerAPI(store, authorize)
            for endpoint in (owner.SUMMARY_PATH, owner.INCIDENTS_PATH):
                assert request(endpoint, {})[0] == 401
                code, empty = request(endpoint, headers)
                assert code == 200 and empty['items'] == [] and not empty['truncated']
            incident = store.open_incident(**record)
            with closing(sqlite3.connect(restored)) as backup:
                store.db.backup(backup)

        for database in (path, restored):
            with closing(SQLiteOperationalIncidentStore(database)) as store:
                server.owner = GatewayOperationalOwnerAPI(store, authorize)
                assert store.open_incident(**record).incident_id == incident.incident_id
                for endpoint in (owner.SUMMARY_PATH, owner.INCIDENTS_PATH):
                    code, denied = request(endpoint, headers | {'X-OUF-Tenant-ID': 'other'})
                    assert (code, denied) == (403, {'code': 'OWNER_CAPABILITY_DENIED'})
                    code, result = request(endpoint, headers)
                    assert code == 200
                    item, = result['items']
                    assert item['incident_id'] == incident.incident_id and item['occurrence_count'] == 2


def test_owner_api_requires_verified_gateway_and_authorization(tmp_path):
    store = SQLiteOperationalIncidentStore(tmp_path / "gateway.sqlite")
    api = GatewayOperationalOwnerAPI(store, fixture_owner_authorize)
    status, body = api.handle(api.SUMMARY_PATH, {})
    assert status == 401
    assert body["code"] == "TRUSTED_GATEWAY_CONTEXT_REQUIRED"
    status, body = api.handle(api.SUMMARY_PATH, {"X-OUF-Gateway-Verified": "true"})
    assert status == 403
    assert body["code"] == "VERIFIED_AUTHORIZATION_CONTEXT_REQUIRED"
    store.close()


def test_owner_api_returns_safe_persisted_incident_projection(tmp_path):
    store = SQLiteOperationalIncidentStore(tmp_path / "gateway.sqlite")
    incident = store.open_incident(
        dedup_key="gateway:publication:blocked",
        event_type="GATEWAY_PUBLICATION_BLOCKED",
        severity="ERROR",
        error_code="PUBLICATION_STAGE_FAILED",
        impact_summary="Gateway configuration publication is blocked.",
        correlation_id="publication-1",
        endpoint_ref="gateway://control-plane/publication",
    )
    api = GatewayOperationalOwnerAPI(store, fixture_owner_authorize)
    status, body = api.handle(api.INCIDENTS_PATH, trusted_headers(), '{"limit":10}')
    assert status == 200
    assert body["partial"] is False
    assert len(body["items"]) == 1
    item = body["items"][0]
    assert item["incident_id"] == incident.incident_id
    assert item["module"] == "GATEWAY"
    assert item["endpoint_ref"].startswith("gateway://")
    assert "hostname" not in str(item).lower()
    assert "token" not in str(item).lower()
    store.close()


def test_owner_api_is_bounded(tmp_path):
    store = SQLiteOperationalIncidentStore(tmp_path / "gateway.sqlite")
    api = GatewayOperationalOwnerAPI(store, fixture_owner_authorize)
    status, body = api.handle(api.INCIDENTS_PATH, trusted_headers(), '{"limit":101}')
    assert status == 400
    assert body["code"] == "OPERATIONAL_LIMIT_INVALID"
    store.close()


def test_tenant_owner_api_returns_safe_persisted_incident_projection(tmp_path):
    store = CollectorStore(tmp_path / "gateway.sqlite")
    incident = store.open_incident(
        dedup_key="gateway:publication:blocked",
        event_type="GATEWAY_PUBLICATION_BLOCKED",
        severity="ERROR",
        error_code="PUBLICATION_STAGE_FAILED",
        impact_summary="Gateway configuration publication is blocked.",
        correlation_id="publication-1",
        endpoint_ref="gateway://control-plane/publication",
        visibility_class="TENANT_OPERATIONAL",
    )
    api = TenantAPI(store, tenant_id="tenant-a", summary_authorizer=lambda *args: True)
    status, body = api.handle(api.INCIDENTS_PATH, {**trusted_headers(), "X-OUF-Tenant-ID": "tenant-a"}, '{"limit":10}')
    assert status == 200
    assert body["partial"] is False
    assert len(body["items"]) == 1
    item = body["items"][0]
    assert item["incident_id"] == incident.incident_id
    assert item["module"] == "GATEWAY"
    assert item["endpoint_ref"].startswith("gateway://")
    assert "hostname" not in str(item).lower()
    assert "token" not in str(item).lower()
    store.close()


def test_tenant_owner_requires_verified_headers_and_bounds(tmp_path):
    store = CollectorStore(tmp_path / "gateway.sqlite")
    try:
        api = TenantAPI(store)
        assert api.handle(api.SUMMARY_PATH, {}) == (401, {"code": "TRUSTED_GATEWAY_CONTEXT_REQUIRED"})
        assert api.handle(api.SUMMARY_PATH, {"X-OUF-Gateway-Verified": "true"}) == (
            403, {"code": "VERIFIED_AUTHORIZATION_CONTEXT_REQUIRED"})
        assert api.handle(api.INCIDENTS_PATH, trusted_headers(), '{"limit":101}') == (
            400, {"code": "OPERATIONAL_LIMIT_INVALID"})
    finally:
        store.close()
