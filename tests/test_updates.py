import base64
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4

import pytest
from jsonschema import Draft202012Validator

from tests.release_bundle_fixture import development_upload_media_types
from tests.test_execute_delegation import Engine, Denied, human, workload, envelope, ROOT
from tests.test_value_type_schemas import matched_route_context
from tools import gateway_operational_collector as collector
from tools.apply_installation_projection import ProjectionError
from tools.authorization_boundary import GatewayAuthorizationBoundary
from tools.identity_boundary import NormalizedIdentity
from tools.materialize_updates import materialize
from tools.mcp_dispatch_contract import capability_contracts
from tools.operational_incidents import SQLiteOperationalIncidentStore

READ, CONFIRM = "ouf.updates.read", "ouf.updates.confirm"
PREFIX = "ouf.operations.updates."


def profile():
    p = json.loads((ROOT / "tests/fixtures/installation-projection-lab.json").read_bytes())
    p["gateway"].update(managedUploadMediaTypes=development_upload_media_types(),
                        UPDATE_ROUTES_ENABLED=True, UPDATE_ADMIN_GRANTS_ENABLED=True)
    p["iam"]["updates"] = dict(tenantId=human()["tenant_id"], thsClient="browser")
    p["iam"]["updateRoles"] = {READ:"role:r", CONFIRM:"role:c"}
    return p


def routes(p):
    return {r["id"]: r for r in materialize(p, "$ENV://OIDC_SECRET", "TEST_KEY", "OWNER_KEY")["routes"]}


@pytest.fixture(scope="module")
def enabled():
    return routes(profile())


def test_pinned_mcp_declarations():
    declarations = [row for name, row in capability_contracts().items() if name.startswith(PREFIX)]
    assert hashlib.sha256(json.dumps(declarations, sort_keys=True).encode()).hexdigest() == (
        "9424cf4f8f1c0c318fee85284f5b248fcb74d58c60fa377432c4234296c0ea47")


def test_update_scope_projection_is_gated(enabled):
    def functions(runtime):
        return runtime["public-mcp-endpoint"]["plugins"]["serverless-post-function"]["functions"]

    delegation, headers = functions(enabled)
    _, marker, tail = delegation.partition("-- Project the same reduced authority")
    projection, proof, _ = tail.partition("local proof =")
    assert marker and proof
    assert hashlib.sha256((marker + projection).encode()).hexdigest() == (
        "fc4ca903ba6fc661c0f76a6a2d9c03132f3eff0423e0cee59c888f30dcb95a33")
    for flag in ("UPDATE_ROUTES_ENABLED", "UPDATE_ADMIN_GRANTS_ENABLED"):
        p = profile()
        p["gateway"][flag] = False
        assert functions(routes(p)) == [
            delegation.replace(marker + projection, ""),
            headers.replace("ctx and ctx.ouf_mcp_scopes or ", ""),
        ]


def test_independent_switches_and_no_chat_decision(enabled):
    for flag in ("UPDATE_ROUTES_ENABLED", "UPDATE_ADMIN_GRANTS_ENABLED"):
        p = profile()
        del p["gateway"][flag]
        assert not any("updates" in name for name in routes(p))
    assert {k for k in enabled if "updates" in k} == {
        "mcp-updates-list", "mcp-updates-read", "mcp-updates-review-prepare",
        "trusted-human-updates-read", "trusted-human-updates-confirm"}
    ths = enabled["trusted-human-updates-confirm"]
    assert ths["methods"] == ["POST"] and ths["upstream"]["retries"] == 0
    assert CONFIRM not in capability_contracts()
    engine = Engine(workload(), {"X-OUF-Delegation": "fake", "Cookie": "session"})
    engine.lua.execute(ths["plugins"]["serverless-pre-function"]["functions"][0].encode())()
    assert set(engine.headers) == {b"cookie"}


def test_ambiguous_role_projection_or_shared_client_blocks_activation():
    p = profile()
    p["iam.ouf.updates.read.externalRole"] = "different"
    with pytest.raises(ProjectionError):
        routes(p)
    p = profile()
    p["iam"]["workloadClients"]["updateProducer"] = p["iam"]["workloadClients"]["mcpServer"]
    with pytest.raises(ProjectionError):
        routes(p)


def test_technical_routes_match_document():
    p = profile()
    p["iam"]["workloadClients"].update(updateProducer="producer", updateRelease="release")
    doc = (ROOT / "docs/D163_UPDATES.md").read_text(encoding="utf-8")
    prefix = "/api/internal/v1/onboarding/updates/"
    expected = [(method, prefix + path) for method, path in
                re.findall(r"^[*] `([A-Z]+) ([^`]+)`$", doc, re.M)]
    actual = [(method, route["uri"]) for key, route in routes(p).items()
              if key.startswith("internal-updates-") for method in route["methods"]]
    assert sorted(actual) == sorted(expected)


@pytest.mark.parametrize("kind", ["required", "overdue", "coverage"])
def test_unchanged_updates_stay_visible(tmp_path, kind):
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    db = SQLiteOperationalIncidentStore(tmp_path/"store", clock=lambda: now)
    try:
        for hour in (0, 23, 26, 50):
            now = start + timedelta(hours=hour)
            if kind == "coverage":
                db.update_coverage_lost()
            else:
                db.reconcile_updates("site", hour+1, int(now.timestamp()), str(hour),
                                     [("updates:item", "HIGH", False, kind == "overdue")])
            summary = db.summary()
            assert summary["openIncidents"] == len(summary["items"]) == 1
            item, = db.incident_page({}, "reader")["items"]
            assert item["occurrence_count"] == 1
    finally:
        db.close()


def test_technical_channels_never_receive_session_or_delegation():
    p = profile()
    clients = p["iam"]["workloadClients"]
    clients.update(updateProducer="producer", updateRelease="release")
    rendered = routes(p)
    for operation in ("notices", "outbox", "reserve", "unobserved", "run", "authorize", "consume", "receipt"):
        route = rendered["internal-updates-"+operation]
        assert route["upstream"]["retries"] == 0
        client = clients["updateProducer" if operation == "notices" else "updateRelease"]
        claims = dict(workload(), iss=p["gateway"]["issuerUrl"].rstrip("/"),
                      azp=client, scope=route["labels"]["ouf-capability"])
        def call(**change):
            engine = Engine(dict(claims, **change), {"Cookie":"session", "X-OUF-Delegation":"fake"})
            guard, = route["plugins"]["serverless-post-function"]["functions"]
            engine.lua.execute(guard.encode())(None, matched_route_context(engine, route))
            assert set(engine.headers) == {b"authorization"}
        call()
        for change in (dict(azp=clients["mcpServer"]), dict(ouf_actor_type="HUMAN"),
                       dict(scope=CONFIRM), dict(tenant_id="other"), dict(client_id="other")):
            with pytest.raises(Denied):
                call(**change)


def test_authority_rechecked_per_request():
    settings = dict(profile()["iam"]["updates"], readRole="role:r", confirmRole="role:c")
    install = dict(updates=settings, issuerUrl=human()["iss"], gatewayAudience=human()["aud"])
    admin = NormalizedIdentity(settings["thsClient"], human()["sub"], settings["tenantId"], "HUMAN",
                               install["issuerUrl"], frozenset([install["gatewayAudience"]]),
                               frozenset([READ, CONFIRM]), "id", "acr", frozenset(["role:r", "role:c"]))
    def allowed(identity, cap, scope, ths=False):
        return GatewayAuthorizationBoundary().authorize(identity, cap, scope, installation=install, ths=ths).allowed
    assert allowed(admin, PREFIX+"list", READ)
    assert allowed(admin, CONFIRM, CONFIRM, True)
    assert not allowed(admin, CONFIRM, CONFIRM)
    assert not allowed(replace(admin, scopes=frozenset([CONFIRM])), CONFIRM, CONFIRM, True)
    assert not allowed(replace(admin, service_principal_id=workload()["azp"]), CONFIRM, CONFIRM, True)
    assert not allowed(replace(admin, scopes=frozenset([READ])), CONFIRM, CONFIRM, True)
    for change in (dict(tenant_id="other"), dict(issuer="other"), dict(actor_type="AI_AGENT"),
                   dict(actor_type="SERVICE"), dict(external_roles=frozenset()),
                   dict(scopes=frozenset(["operations.incident.read"]))):
        actor = replace(admin, **change)
        assert not allowed(actor, PREFIX+"read", READ)
        assert not allowed(actor, CONFIRM, CONFIRM, True)
    assert not allowed(admin, "ouf.updates.release", "ouf.updates.release")
    settings["confirmRole"] = "revoked"
    assert not allowed(admin, CONFIRM, CONFIRM, True)


def token(encoded):
    payload = encoded.split(b".")[0]
    return json.loads(base64.urlsafe_b64decode(payload + b"=" * (-len(payload) % 4)))


def dispatch(enabled, mode, changes=None, wrong_key=False, revoked=False):
    p = profile()
    identity = dict(iss=p["gateway"]["issuerUrl"].rstrip("/"), aud=p["gateway"]["requiredAudience"])
    claims = dict(human(), **identity, scope="mcp.connect "+READ+" "+CONFIRM, externalRoleRefs=["role:r", "role:c"])
    claims.update(changes or {})
    ingress = enabled["public-mcp-endpoint"]
    engine = Engine(claims)
    ctx = matched_route_context(engine, ingress)
    for lua in ingress["plugins"]["serverless-post-function"]["functions"]:
        engine.lua.execute(lua.encode())(None, ctx)
    proof = engine.headers[b"x-ouf-delegation"]
    assert CONFIRM not in token(proof)["scope"]
    assert engine.headers[b"x-ouf-granted-scopes"].decode() == token(proof)["scope"]
    cap = PREFIX + mode
    contract = capability_contracts()[cap]
    e = dict(envelope(), CapabilityID=cap, GatewayBindingRef=contract["gatewayBindingRef"],
             Owner="onboarding", OperationClass=contract["operationClass"])
    if mode != "list":
        e["Arguments"] = dict(noticeId="ref")
    if mode.endswith("prepare"):
        e["IdempotencyKey"] = str(uuid4())
        e["Arguments"].update(expectedRevision=1, commandKey=str(uuid4()) if wrong_key else e["IdempotencyKey"])
    validator = Draft202012Validator(contract["inputSchema"])
    validator.validate(e["Arguments"])
    assert not validator.is_valid(dict(e["Arguments"], decision="APPROVED"))
    headers = {"X-OUF-Delegation":proof.decode(), "X-Correlation-ID":e["CorrelationID"],
               "Idempotency-Key":e["IdempotencyKey"], "X-Tool-Attempt-ID":e["AttemptID"]}
    route = enabled["mcp-updates-"+mode.replace(".", "-")]
    service = dict(workload(), **identity, azp=p["iam"]["workloadClients"]["mcpServer"])
    engine = Engine(service, headers, e, uri=route["uri"])
    ctx = matched_route_context(engine, route)
    if revoked:
        ctx[b"matched_route"][b"value"][b"labels"][b"ouf-update-reader"] = b"changed"
    for lua in route["plugins"]["serverless-post-function"]["functions"]:
        engine.lua.execute(lua.encode())(None, ctx)
    receipt = token(engine.headers[b"x-ouf-managed-file-receipt"])
    assert receipt["idempotencyKey"] == e["IdempotencyKey"]
    assert receipt["path"] == route["plugins"]["proxy-rewrite"]["uri"]
    assert receipt["bodyHash"] == hashlib.sha256(engine.body).hexdigest()
    assert route["upstream"]["retries"] == 0
    return receipt


def test_lua_delegates_read_only_and_rechecks_role(enabled):
    for mode in ("list", "read", "review.prepare"):
        receipt = dispatch(enabled, mode)
        assert receipt["scope"] == receipt["capability"] == READ
    for changes in (dict(externalRoleRefs=[]), dict(scope="mcp.connect operations.incident.read"),
                    dict(tenant_id="other"), dict(ouf_actor_type="SERVICE")):
        with pytest.raises(Denied):
            dispatch(enabled, "list", changes)
    with pytest.raises(Denied):
        dispatch(enabled, "review.prepare", wrong_key=True)
    with pytest.raises(Denied):
        dispatch(enabled, "read", revoked=True)


def test_restart_interruption_escalation_and_treatment(tmp_path, monkeypatch):
    args = SimpleNamespace(tenant="tenant", installation="site", store=tmp_path/"store",
                           status=tmp_path/"status", max_age=600, uid=1, gid=1)
    now = 1000000
    rows = [dict(dedupKey="private-"+s, severity=s, firstSeenAt=now, treatmentVerified=False)
            for s in ("LOW", "MEDIUM", "HIGH", "CRITICAL")]
    status = dict(schema="ouf.update-incident-status.v1", tenantId=args.tenant, installationRef=args.installation,
                  generation=1, checkedAt=now, complete=True, items=rows)
    monkeypatch.setattr(collector, "_read_status", lambda *_: status)
    monkeypatch.delenv("UPDATE_INCIDENT_COLLECTOR_ENABLED", raising=False)
    assert collector.updates_probe(args, now=now) == 0 and not args.store.exists()
    monkeypatch.setenv("UPDATE_INCIDENT_COLLECTOR_ENABLED", "true")
    def probe(t=now):
        return collector.updates_probe(args, now=t)
    # Simulate a crash after the first write, before the checkpoint.
    with monkeypatch.context() as patch:
        original = SQLiteOperationalIncidentStore.open_incident
        def interrupted(store, **kwargs):
            original(store, **kwargs)
            raise RuntimeError("interrupted")
        patch.setattr(SQLiteOperationalIncidentStore, "open_incident", interrupted)
        with pytest.raises(RuntimeError):
            probe()
    before = SQLiteOperationalIncidentStore(args.store)
    assert not before.active_incident_keys()
    before.close()
    assert probe() == probe() == 0
    db = SQLiteOperationalIncidentStore(args.store)
    def active():
        return [r for r in db.list_incidents(lifecycle_state="OPEN") if r.event_type == "UPDATE_REQUIRED"]
    assert len(active()) == 2 and all(r.occurrence_count == 1 for r in active())
    ids = {r.incident_id for r in active()}
    assert "private-" not in json.dumps(db.incident_page({}, "reader"))
    assert probe(now+36000) == 1
    assert probe(now+36001) == 1
    assert len(db.active_incident_keys()) == 3
    assert len(db.list_incidents()) == 3
    assert all(r.occurrence_count == 1 for r in db.list_incidents())
    status.update(generation=2, checkedAt=now+86400)
    assert probe(status["checkedAt"]) == 0
    assert sum(r.error_code == "UPDATE_OVERDUE" for r in active()) == 1
    assert ids == {r.incident_id for r in active()}
    status.update(generation=3, checkedAt=now+7*86400)
    assert probe(status["checkedAt"]) == 0
    assert all(r.error_code == "UPDATE_OVERDUE" for r in active())
    status.update(generation=4, items=[])
    assert probe(status["checkedAt"]) == 0 and len(active()) == 2
    for row in rows:
        row["treatmentVerified"] = True
    status.update(items=rows)
    assert probe(status["checkedAt"]) == 1 and len(active()) == 2
    status.update(generation=5)
    assert probe(status["checkedAt"]) == 0 and not db.active_incident_keys()
    status.update(generation=1)
    assert probe(status["checkedAt"]) == 1 and not active()
    db.close()


@pytest.mark.parametrize("change", [{"tenantId":"other"}, {"complete":False}, {"noticeId":"private"},
                                   {"items":[{"reviewUrl":"private"}]}, {"items":[None]}])
def test_closed_status(change):
    s = dict(schema="ouf.update-incident-status.v1", tenantId="t", installationRef="i",
             generation=1, checkedAt=100, complete=True, items=[])
    with pytest.raises(ValueError):
        collector.update_changes(dict(s, **change), "t", "i", 100, 10)
