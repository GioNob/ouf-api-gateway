"""Pinned MCP inputs must survive APISIX validation without widening the boundary."""
import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from tests.test_execute_delegation import envelope, runtime
from tools.materialize_permission_proposals import materialize
from tools.materialize_trusted_human_authorization_runtime import authorization_guard
from tools.mcp_dispatch_contract import capability_contracts, envelope_refs

ROOT = Path(__file__).resolve().parents[1]
READ = 'authorization.permissions.read'
PROPOSE = 'authorization.permissions.propose'

def role_change():
    return {'operation': 'REPLACE_ROLES', 'reason': 'Assign reviewed viewer role',
            'roleCatalogue': {'issuer': 'https://iam.example/realms/ente',
                'roles': [{'roleId': 'viewer', 'displayName': 'Viewer',
                           'permissions': [{'capabilityId': 'ouf.system.status'}]}],
                'assignments': [{'assignmentId': 'nominal', 'roleId': 'viewer',
                    'subjectId': 'human-a', 'validFrom': '2026-09-20T00:00:00Z',
                    'validUntil': '2027-09-20T00:00:00Z'}]}}

def csv_policy(count=1):
    entries = []
    for index in range(count):
        key = 'grant-' + str(index)
        grant = dict(grantId=key, capabilityId='ouf.read.' + str(index), servicePrincipalId='onboarding',
                     tenantId='ente', validFrom='2027-01-01T00:00:00Z', validUntil='2028-01-01T00:00:00Z')
        entries.append(dict(operation='UPSERT', grantId=key, grant=grant, reason='Read rows'))
    return dict(operation='INSTALL_CSV_POLICY', reason='Install CSV', entries=entries)


def cases():
    values = [(READ, {'subjectId': 'human-a', 'limit': 100}, True),
              (READ, {'view': 'GRANTS', 'subjectId': 'human-a', 'limit': 100}, True),
              (READ, {'view': 'GRANTS', 'externalRoleRef': 'ente:staff'}, True),
              (READ, {'view': 'ROLES'}, True),
              (READ, {'view': 'CAPABILITIES'}, True),
              (READ, {'view': 'CAPABILITIES', 'limit': 1}, False),
              (READ, {'view': 'ROLES', 'subjectId': 'human-a'}, False),
              (READ, {'view': 'ADMIN'}, False),
              (READ, {'subjectId': 'human-a', 'externalRoleRef': 'ente:staff'}, False),
              (READ, {'view': 'GRANTS'}, False),
              (READ, {'view': 'ROLES', 'confirm': True}, False),
              (PROPOSE, role_change(), True)]
    organizational = role_change()
    assignment = organizational['roleCatalogue']['assignments'][0]
    del assignment['subjectId']
    assignment['externalRoleRef'] = 'ente:staff'
    values.append((PROPOSE, organizational, True))
    for end, allowed in [('UNTIL_REVOKED', True), ('2028-01-01T01:00:00+01:00', True),
                         ('FOREVER', False), ('until_revoked', False), ('UNTIL_REVOKED ', False),
                         ('2028-01-01', False), (None, False), (123, False)]:
        policy = csv_policy()
        grant = policy['entries'][0]
        grant['grant']['validUntil'] = end
        nominal = role_change()
        external = copy.deepcopy(organizational)
        for change in (nominal, external):
            change['roleCatalogue']['assignments'][0]['validUntil'] = end
        policy['entries'].extend([nominal, external])
        for change in (grant, nominal, external, policy):
            values.append((PROPOSE, change, allowed))
    invalid_start = csv_policy()['entries'][0]
    invalid_start['grant']['validFrom'] = 'UNTIL_REVOKED'
    values.append((PROPOSE, invalid_start, False))
    for age in (86400, 86401):
        limited = csv_policy()['entries'][0]
        limited['grant'].update(validUntil='UNTIL_REVOKED', constraints={'maxAuthenticationAgeSeconds': age})
        values.append((PROPOSE, limited, age == 86400))
    for kind in ('both_selectors', 'no_selector', 'confirm', 'extra_grant', 'nested_unknown'):
        bad = role_change()
        a = bad['roleCatalogue']['assignments'][0]
        if kind == 'both_selectors': a['externalRoleRef'] = 'ente:staff'
        if kind == 'no_selector': del a['subjectId']
        if kind == 'confirm': bad['confirm'] = True
        if kind == 'extra_grant': bad['grantId'] = 'unrelated'
        if kind == 'nested_unknown': a['superadmin'] = True
        values.append((PROPOSE, bad, False))
    values.append((PROPOSE, {'operation': 'PUBLISH', 'reason': 'forbidden'}, False))
    for count in (0, 1, 32, 33):
        values.append((PROPOSE, csv_policy(count), 1 <= count <= 32))
    for entry in (role_change(), csv_policy(), dict(operation='REVOKE', grantId='a', reason='remove'),
                  dict(csv_policy()['entries'][0], comment='untrusted')):
        values.append((PROPOSE, dict(csv_policy(), entries=[entry]), entry == role_change()))
    values.append((PROPOSE, dict(csv_policy(), feedback={'entry': 1, 'comment': 'untrusted'}), False))
    return values

def dispatch(capability, arguments):
    value = envelope()
    value.update(CapabilityID=capability, GatewayBindingRef='capability://'+capability,
                 Owner='authorization', OperationClass='READ' if capability == READ else 'COMMAND',
                 Arguments=copy.deepcopy(arguments))
    return value

def test_gateway_inputs_match_pinned_mcp_manifest():
    schemas = json.loads((ROOT/'schemas/mcp-gateway-permissions-dispatch-v1.json').read_text())['oneOf']
    for schema in schemas:
        cap = schema['properties']['CapabilityID']['const']
        assert schema['properties']['Arguments'] == envelope_refs(capability_contracts()[cap]['inputSchema'])


def test_trusted_human_csv_guard_uses_the_same_permission_end_rules():
    embedded = authorization_guard().split('cjson.decode([==[', 1)[1].split(']==])', 1)[0]
    validator = Draft7Validator(json.loads(embedded))
    for _, arguments, allowed in cases():
        if arguments.get('operation') == 'INSTALL_CSV_POLICY':
            assert validator.is_valid({'Arguments': arguments}) is allowed


@pytest.fixture(scope='module')
def permission_validators():
    doc = materialize(runtime(), '$ENV://OIDC_SECRET', 'DELEGATION_KEY', 'OWNER_KEY')
    return {r['id']: Draft7Validator(r['plugins']['request-validation']['body_schema'])
            for r in doc['routes'] if r['id'] in ('mcp-permissions-read', 'mcp-permissions-propose')}


@pytest.mark.parametrize('capability,arguments,allowed', cases())
def test_materialized_route_accepts_only_valid_inputs(permission_validators, capability, arguments, allowed):
    mode = 'read' if capability == READ else 'propose'
    validator = permission_validators['mcp-permissions-'+mode]
    assert validator.is_valid(dispatch(capability, arguments)) is allowed
