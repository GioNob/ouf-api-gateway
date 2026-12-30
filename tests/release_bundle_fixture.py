"""Independent consumer of the on-disk artifact in the APISIX CI gate."""
import copy
import hashlib
import json
import re
from pathlib import Path

import yaml

from tests.public_mcp_fixture import public_mcp_profile


from tools.oidc_availability import oidc_options
def before_oidc_availability(body):
    """Reconstruct frozen predecessors only after checking the exact OIDC delta."""
    if 'openid-connect' not in body.get('plugins', {}):
        return body
    restored = copy.deepcopy(body)
    oidc = restored['plugins']['openid-connect']
    if restored.get('uri') == '/mcp':
        from tools.public_mcp_scopes import published_tools, scope_guard, supported_scopes
        hooks = restored['plugins']['serverless-post-function']['functions']
        pre = restored['plugins']['serverless-pre-function']['functions']
        added = '"X-OUF-Analysis-Mandate-Authorization",'
        # The source-binding screen can precede the header scrubber.
        assert sum(hook.count(added) for hook in pre) == 1
        pre[:] = [hook.replace(added, '') for hook in pre]
        guard = hooks.pop(0)
        tools = published_tools(row_model_v2='["semantic.discovery.assess"]="ouf.semantic.discovery"' in guard,
                                codelist_doubts='source.values.doubts.read' in guard)
        assert guard == scope_guard('mcp.connect', tools, ['HUMAN', 'AI_AGENT', 'SERVICE'])
        assert oidc.pop('scope').split() == supported_scopes('mcp.connect', tools)
        oidc['required_scopes'] = ['mcp.connect']
    assert oidc.pop('jwk_expires_in') == 900
    hook = oidc['_meta'].pop('pre_function')
    assert hook == oidc_options()['_meta']['pre_function']
    assert oidc.pop('_meta') == {}
    return restored


def before_tls_identity(source):
    """Only for the byte comparisons against releases with DER pins."""
    if 'local function tls_identity(' not in source:
        return source
    from tools.csv_lua import lua_source
    if 'OUF_CODELIST_CLIENT_CERT' in source:
        client = lua_source('codelist_client.lua').rstrip()
        assert source.count(client) == 1
        source = (source.replace(client, client.splitlines()[0])
                  .replace('local leaf = tls_identity(pem)', 'local leaf = pem and tls_identity(pem)')
                  .replace('if not leaf then return reply(503)', 'if not leaf or not key then return reply(503)'))
    helper = lua_source('tls_identity.lua') + '\n'
    assert source.count(helper) == 1
    source = source.replace(helper, '')
    if 'pins[identity]' in source:
        return (source.replace('if ngx.var.ouf_source_api_tls_verified', "local ssl = require('ngx.ssl')\nif ngx.var.ouf_source_api_tls_verified")
                .replace('local identity = tls_identity(', 'local der = ssl.cert_pem_to_der(')
                .replace('if not identity then', 'if not der then').replace('pins[identity]', 'pins[digest(der)]')
                .replace('tls_identity(pem)', 'ssl.cert_pem_to_der(pem)').replace('..leaf then', '..digest(leaf) then'))
    return source.replace("""local identity = tls_identity(ngx.var.ssl_client_raw_cert)
if not identity or certs[identity]""", """local der = require('ngx.ssl').cert_pem_to_der(ngx.var.ssl_client_raw_cert)
local digest = der and require('resty.openssl.digest').new('sha256')
local hash = digest and digest:final(der)
if not hash or certs[require('resty.string').to_hex(hash)]""")


def before_outbound_tls(route_id, hook):
    """Undo only the verified connection changes from tasks 815 and 847."""
    if route_id == 'mcp-generic-recovery':
        start = hook.index('local options = {scheme=upstream.scheme')
        end = hook.index('    return unavailable()\nend\nlocal response', start)
        assert sha256(hook[start:end].encode()) == '8be434212f6aa37a9b164d50a60e5a5e95459da73840d10c77b5b7eac4da46f7'
        previous = 'if not client:connect({scheme=upstream.scheme, host=node.host, port=node.port, ssl_verify=true}) then\n'
    else:
        assert route_id in ('row-model-pin', 'row-model-source', 'row-model-create', 'row-model-propose',
                            'row-model-read', 'row-model-reconcile')
        start = hook.index('do\n    local reply = unavailable')
        end = hook.index('local response = client:request(request)', start)
        assert sha256(hook[start:end].encode()) == '09bb3e5cb3d513000191db937a61704f165c0a42166f8d947c33f754c93bc370'
        previous = ("if not client:connect({scheme='https', host=node.host, port=node.port, ssl_verify=true}) then\n"
                    "    return unavailable()\nend\n")
    return hook[:start] + previous + hook[end:]


def before_permission_validity(change):
    """Undo only the D-244 alternative in the frozen, date-only proposal."""
    assert sha256(canonical_json(change)) == 'd9f383ae1e4cdf395ca628055cc2147287ee1f9d8a357cb69f14ce6879415073'
    for branch in [change, *change['oneOf']]:
        fields = branch['properties']
        assignment = fields['roleCatalogue']['properties']['assignments']['items']
        for item in [fields['grant'], assignment, *assignment['oneOf']]:
            properties = item['properties']
            date, literal = properties['validUntil']['oneOf']
            assert literal == {'const': 'UNTIL_REVOKED'}
            properties['validUntil'] = date
    return change


def before_recoveries(route_id, body):
    """Verify the new response phase before comparing the old four routes and page."""
    from tools.release_family_ths_owner_api import recovery_filter, STRIP_HEADERS, REQUIRE_HUMAN
    if route_id not in OLD_RECOVERY_IDS and route_id != 'trusted-human-onboarding-review':
        return body
    restored = copy.deepcopy(body)
    plugins = restored['plugins']
    if route_id == 'trusted-human-onboarding-review':
        assert plugins.pop('serverless-post-function') == recovery_filter(browser=True)
    else:
        assert restored['upstream'].pop('retries') == 0
        assert plugins['serverless-pre-function'] == recovery_filter()
        functions = plugins['serverless-post-function']['functions']
        assert functions[-2:] == [STRIP_HEADERS, REQUIRE_HUMAN]
        plugins['serverless-pre-function'] = {'phase': 'rewrite', 'functions': functions[:-1]}
        del functions[:-1]
    return restored


def before_target_stop(body):
    """Project the previous CSV wire contract only for the frozen release comparisons."""
    from tools.release_family_codelist import literal
    from tools.release_family_row_model import STOP_ARGUMENTS, STOP_RESPONSE

    def previous(graph):
        if 'propose' in graph:
            fields = graph['propose']['properties']
            fields['Arguments'], stop = fields['Arguments']['oneOf']
            assert stop == STOP_ARGUMENTS
        if 'proposed' in graph:
            assert graph['proposed']['oneOf'].pop() == STOP_RESPONSE

    def restore(match):
        graph = json.loads(match[1])
        for item in graph if isinstance(graph, list) else [graph]:
            previous(item)
        return 'local defs = json.decode(' + literal(graph) + ')'

    plugins = body.get('plugins', {})
    schema = plugins.get('request-validation', {}).get('body_schema', {})
    if body.get('name') == 'row-model-propose' and 'oneOf' in schema:
        fields = schema['oneOf'][1]['properties']
        fields['Arguments'], stop = fields['Arguments']['oneOf']
        assert stop == STOP_ARGUMENTS
    for phase in ('serverless-pre-function', 'serverless-post-function'):
        hooks = plugins.get(phase, {}).get('functions', [])
        for i, hook in enumerate(hooks):
            if 'TARGET_STOPPED' in hook:
                hook = re.sub(r'local defs = json.decode\(\[==\[(.*?)\]==\]\)', restore, hook)
            hook = re.sub(r"if route.name == 'row-model-propose' and args.targetStop .*?elseif route.name",
                          'if route.name', hook, flags=re.S)
            hook = re.sub(r"local stopping = kind == 'propose'.*?if headers\['idempotency-key'\] ~= \(stopping and a.IdempotencyKey or ",
                          "if headers['idempotency-key'] ~= (", hook, flags=re.S)
            hook = re.sub(r"    if (?:kind == 'propose' and \(stopping|answer == 'proposed' and \(args.targetStop).*?\n    end\n",
                          '', hook, flags=re.S)
            hook = re.sub(r"if answer == 'proposed' and args.targetStop then request.headers.*\n", '', hook)
            hook = hook.replace(' and e.Arguments.targetStop == nil then', ' then').replace(
                "elseif kind == 'propose' and not stopping then", "elseif kind == 'propose' then")
            if body.get('name') == 'mcp-generic-recovery':
                from tools.csv_lua import lua_source
                helper = lua_source('owner_exit.lua')
                if helper in hook:
                    assert hook.count(helper) == hook.count('ngx.status = owner_exit_status(status)') == 1
                    hook = hook.replace(helper, '').replace('ngx.status = owner_exit_status(status)', 'ngx.status = status')
                    hook = hook.replace('ngx.exit(ngx.status)', 'ngx.exit(status)')
                hook = re.sub(r'if not response then return unavailable\(\) end\nlocal status = response.status.*?if status ~= 200 then',
                              'if not response or response.status ~= 200 then', hook, flags=re.S)
            hook = hook.replace(
                '-- Preserve the owner status even on the original exchange profile.\n'
                'if includes(policy.transient,status) or status == 425 or status >= 500 then',
                '-- A temporary failure stays temporary. An unusable delay is dropped, an unlisted 5xx becomes 503.\n'
                'if includes(policy.transient,status) or status >= 500 then').replace(
                    "return reply(status,nil,{['Retry-After']=positive(after)",
                    "return reply(includes(policy.transient,status) and status or 503,nil,{['Retry-After']=positive(after)")
            hooks[i] = hook.replace("if probing and status >= 500 and not positive(after) then return reply(status,nil,{['Retry-After']='5'}) end",
                                    "if probing and status >= 500 and not positive(after) then return waiting() end")
    return body


def before_owner_limits(route_id, body):
    """Restore the frozen transport only in historical fingerprint comparisons."""
    from tools.csv_lua import lua_source
    source = {'$installation': 'gateway.sourceApi.readTimeoutSeconds'}
    prior = {
        35: 'codelist-verify',
        3: 'execute-urban-object-search mcp-related-search semantic-proposal-create semantic-proposal-validate '
           'semantic-proposal-review mcp-semantic-discovery-adopt row-model-adopt',
        8: 'mcp-source-api-prepare mcp-source-api-collections-read mcp-source-api-registration-prepare row-model-project row-model-read row-model-propose row-model-reconcile',
        10: 'trusted-human-semantic-review trusted-human-managed-file-upload trusted-human-managed-file-actions-post onboarding-managed-file-read '
            'r4a-udp-runtime-lake-write mcp-managed-file-review-prepare row-model-create row-model-managed-review-prepare',
        30: 'trusted-human-managed-file-picker mcp-managed-file-upload',
        'source': 'row-model-assess row-model-codelist row-model-pin row-model-source row-model-csv-evidence '
                  'codelist-open codelist-pin-csv codelist-source-chat codelist-propose',
    }
    for old, names in prior.items():
        if route_id in names.split() and 'timeout' in body.get('upstream', {}):
            body['upstream']['timeout']['read'] = source if old == 'source' else old
    if route_id == 'codelist-probe-snapshot':
        assert body['labels']['ouf-owner-response-limit'] == '65536'
        body['labels']['ouf-owner-response-limit'] = '2097152' if 'ouf-contract-v1-sha256' in body['labels'] else '4096'
    helper = lua_source('retry_after.lua').rstrip()
    hooks = body.get('plugins', {}).get('serverless-post-function', {}).get('functions', [])
    for i, hook in enumerate(hooks):
        if route_id == 'codelist-probe-snapshot':
            previous = iter([4096, 2097152, 2097152])
            hook = re.sub(r'"limit":65536(?=,"request":"probeSNAPSHOT")',
                          lambda _: '"limit":' + str(next(previous)), hook)
        hook = hook.replace(helper + "\nlocal after = retry_after(h['Retry-After'])", "local after = h['Retry-After']")
        hook = hook.replace("if status < 400 and h['Retry-After'] and", "if status < 400 and after and")
        hook = hook.replace("    ROW_STALE_VERSION=true, ONB_COMMAND_KEY_CONFLICT=true, SERVICE_CREDENTIAL_REJECTED=true, INVALID_TOKEN=true,\n", "")
        if 'INVALID_OWNER_EVIDENCE' in hook:
            hook = hook.replace('        ' + helper + '\n', '').replace(
                "retry_after(after, '5')", "type(after) == 'string' and after:match('^[1-9]%d*$') or '5'")
            hook = hook.replace('status == 400 or status == 403 or status == 409', 'status == 400 or status == 409')
        hooks[i] = hook
    return body


def before_ths_queries(route_id, body):
    """Undo fingerprinted additions for byte comparisons with frozen releases."""
    body = before_route_exposure(route_id, before_recoveries(route_id, body))
    if route_id == 'row-model-discovery-assess':
        body = copy.deepcopy(body)
        args = body['plugins']['request-validation']['body_schema']['properties']['Arguments']
        for variant in args.get('oneOf', [args]):
            proof = variant['properties'].pop('previousProof')
            assert proof == json.loads((Path(__file__).parents[1] / 'schemas/semantic-table-assess-v1.json')
                                       .read_bytes())['properties']['Arguments']['properties']['previousProof']
        labels = body.get('labels', {})
        if 'ouf-schema-semantic-table-assess-v1' in labels:
            labels['ouf-schema-semantic-table-assess-v1'] = (
                '4a53c438155447faccc7b19a363981b80f94b862f236483fcb8e5c7aac001d3e')
            labels['ouf-schema-semantic-table-assess-v2'] = (
                '3512ac8cd665d24e2d6ca56bfdf8acb8431e664ca77ebb2d67f994cd59b26f9a')
    if route_id in ('semantic-proposal-create', 'mcp-semantic-create'):
        # Reconstruct the frozen pre-D-219 input only after comparing the
        # whole projected schema with the independently pinned MCP delivery.
        from tools.mcp_dispatch_contract import MANIFEST, envelope_refs
        from tools.apisix_request_schema import inline_dispatch_schema
        body = copy.deepcopy(body)
        args = body['plugins']['request-validation']['body_schema']['properties']['Arguments']
        if 'allOf' in args:
            del args['allOf']
            fields = args['properties']['definition']['anyOf'][1]['properties']
            del fields['unit'], fields['notation']
            owner = next(row for row in json.loads(MANIFEST.read_bytes())['capabilities']
                         if row['capabilityId'] == 'ouf.semantic.propose')
            assert args == inline_dispatch_schema({'properties': {
                'Arguments': envelope_refs(owner['inputSchema'])}})['properties']['Arguments']
    if route_id == 'authorization-ths-page':
        body = copy.deepcopy(body)
        assert body['uris'].pop() == '/trusted-human/authorization/session.js'
    if route_id.startswith('trusted-human-authorization-') and 'serverless-post-function' in body['plugins']:
        from tools.materialize_trusted_human_authorization_runtime import authorization_guard
        body = copy.deepcopy(body)
        assert body['plugins'].pop('serverless-post-function') == {'phase': 'access', 'functions': [authorization_guard()]}
    if route_id.startswith('mcp-permissions-'):
        body = copy.deepcopy(body)
        plugins = body['plugins']
        if route_id == 'mcp-permissions-propose':
            fields = plugins['request-validation']['body_schema']['properties']
            fields['Arguments'] = before_permission_validity(fields['Arguments']['$defs']['singleChange'])
        if 'serverless-post-function' in plugins:  # Added during materialization.
            hooks = plugins['serverless-post-function']['functions']
            hooks[0] = hooks[0].replace("local body = require('apisix.core').request.get_body(65536)",
                                        "ngx.req.read_body()\nlocal body = ngx.req.get_body_data()")
    body = before_target_stop(before_owner_limits(route_id, copy.deepcopy(before_oidc_availability(body))))
    for phase in ('serverless-pre-function', 'serverless-post-function'):
        hooks = body.get('plugins', {}).get(phase, {}).get('functions', [])
        for i, hook in enumerate(hooks):
            if 'local reply = unavailable' in hook and 'INVALID_OWNER_EVIDENCE' in hook:
                body = copy.deepcopy(body)
                body['plugins'][phase]['functions'][i] = before_outbound_tls(route_id, hook)
            if 'local function tls_identity(' in hook:
                body = copy.deepcopy(body)
                body['plugins'][phase]['functions'][i] = before_tls_identity(hook)
    if route_id not in {
        'authorization-ths-api', 'trusted-human-ingestion-run-recovery', 'trusted-human-managed-file-picker',
        'trusted-human-onboarding-review', 'trusted-human-semantic-review', 'trusted-human-resolution-review',
        'trusted-human-published-data', 'trusted-human-published-data-post',
    }:
        return body
    restored = copy.deepcopy(body)
    hooks = restored['plugins']['serverless-pre-function']['functions']
    if route_id == 'authorization-ths-api':
        assert restored['uris'][1:] == ['/trusted-human/authorization/api/permissions',
                                       '/trusted-human/authorization/api/revocations']
        del restored['uris'][1:]
        assert sha256(hooks.pop().encode()) == 'df3e118936ac3dc233866f89b9cf2de3051cd3ddb73bee2fa9a39004f70fd623'
    else:
        from tools.ths_browser import onboarding_selector, session_guard
        profiles = [dict(source=source, rows=rows, csv=csv, meanings=meanings)
                    for source in (False, True) for rows, csv, meanings in (
                        (False, False, False), (True, False, False), (True, True, False), (True, True, True))]
        if route_id == 'trusted-human-onboarding-review':
            selector = restored.pop('vars')
            profiles = [profile for profile in profiles if onboarding_selector(**profile) == selector]
        else:
            profiles = [dict(recoveries=False)]
        variants = {session_guard(**profile) for profile in profiles}
        index, = (i for i, hook in enumerate(hooks) if hook in variants)
        hooks[index] = ("return function() for k,_ in pairs(ngx.req.get_headers(0)) do "
                        "local n=k:lower(); if n:sub(1,6)=='x-ouf-' or n=='authorization' "
                        "then ngx.req.clear_header(k) end end end")
        if route_id == 'trusted-human-published-data':
            assert sha256(hooks.pop(-2).encode()) == '2add91e4df6a50180eb5d543db831d5f01ca81098376b96508af7e0b287e26cd'
    return restored


def without_source_pages(body):
    """The onboarding route also names the pages of the conversation. Nothing else may depend on it."""
    from inspect import signature
    from itertools import product
    from tools.ths_browser import onboarding_selector, session_guard, session_paths
    # A new page switch must reach this comparison without another list to update.
    names = signature(session_paths).parameters.keys() - {'source', 'recoveries'}
    for values in product((False, True), repeat=len(names)):
        profile = dict(zip(names, values))
        if body['vars'] == onboarding_selector(source=True, **profile):
            body = copy.deepcopy(body)
            body['vars'] = onboarding_selector(**profile)
            hooks = body['plugins']['serverless-pre-function']['functions']
            hooks[hooks.index(session_guard(source=True, **profile))] = session_guard(**profile)
            return body
    return body


def before_csv_policy(source):
    """Remove the task 1055 and 769 additions from the frozen compiler input."""
    assert source.count(b'import copy\nimport json\n') == 1
    source = source.replace(b'import copy\nimport json\n', b'import json\n')
    for start, end, expected in (
        (b'def permission_change_schema', b'def opaque_cursor',
         '799134eaa705a040e4e03c47f17c79134e608e24eecd23a6cbf6b8a8d899c020'),
        (b'def install_csv_policy', b'def opaque_cursor',
         '2499619220cc7ce9d71d18c8d8c49d44838e3c0345ba30f7ebee78517fd95c36'),
        (b"    if capability == 'authorization.permissions.propose':", b"    if capability == 'ouf.operations.incidents':",
         '7497ae311afe1190778b37d9ec478c8c01a1d65746377f1bcf3d5fa5dbb68cc6'),
    ):
        left = source.index(start)
        right = source.index(end, left)
        assert sha256(source[left:right]) == expected
        source = source[:left] + source[right:]
    return source


def before_response_alignment(hook, *, codelist):
    """Reverse only the task 777 error handling for frozen bundles."""
    if codelist:
        start = hook.index('    -- A broken member')
        summary = hook[start:hook.index('    -- A valid pin', start)]
        assert sha256(summary.encode()) == 'b5b47a4b9e6b8270b602f7e4fb4f57770dead5a3df07fc0043b408338686d117'
        changes = (
            ("""    if not body and (status >= 500 or status == 408 or status == 425 or status == 429) then
        ngx.header['Retry-After'] = '5'
    end
""", ''),
            ('local invalid_summary, summary_ordinal = false, nil', 'local invalid_summary = false'),
            ("""        for i,s in ipairs(b.codelistSummaries) do
            if seen[s.field] then summary_ordinal = i - 1; return false end""",
             """        for _,s in ipairs(b.codelistSummaries) do
            if seen[s.field] then return false end"""),
            ('-- Only classify an incompatible document after the entire body has arrived.',
             '-- A malformed 200 from a v2 service is a wait at the caller, not a drift verdict.'),
            ("length ~= '0' and not positive(length)", 'not positive(length)'),
            (summary, ''),
            ("""    local failure = matched and not invalid_summary and invalid_status or malformed_status
    if failure == 502 then
        ctx.ouf_response_invalid = true
        return reply(502,canonical({code='CODELIST_RESPONSE_INVALID',summaryOrdinal=summary_ordinal}))
    end
    return reply(failure)""", '    return reply(matched and not invalid_summary and invalid_status or malformed_status)'),
        )
    else:
        changes = (
            ("local function unavailable()\n    ngx.header['Retry-After'] = '5'", "local function unavailable()"),
            ("""    if status == 408 or status == 425 or status == 429 or status >= 500 then
        local after = h['Retry-After']
        ngx.header['Retry-After'] = type(after) == 'string' and after:match('^[1-9]%d*$') or '5'
    end""", "    ngx.header['Retry-After'] = h['Retry-After']"),
            ("""local length = h['Content-Length']
if status ~= 200 or length == '0' then return reply(502, '{"code":"INVALID_OWNER_EVIDENCE"}') end
if not response.body_reader then return unavailable() end""",
             """if status ~= 200 or not response.body_reader then return reply(502, '{"code":"INVALID_OWNER_EVIDENCE"}') end
local length = h['Content-Length']"""),
            ("if size ~= tonumber(length) then return unavailable() end",
             "if size ~= tonumber(length) then return size_error() end"),
        )
    for current, previous in changes:
        assert hook.count(current) == 1
        hook = hook.replace(current, previous)
    return hook


def historical_ths_bundle(files):
    """Check current integrity before reconstructing the earlier bundle and its manifest."""
    if isinstance(files, Path):
        files = {p.name: p.read_bytes() for p in files.iterdir()}
    bundle, manifest = (json.loads(files[name]) for name in ('bundle.json', 'manifest.json'))

    def serialize():
        manifest['resourcesSha256'] = bundle['resourcesSha256'] = sha256(canonical_json(bundle['resources']))
        payload = canonical_json(bundle)
        manifest['bundleSha256'] = sha256(payload)
        metadata = canonical_json(manifest)
        sums = f'{sha256(payload)}  bundle.json\n{sha256(metadata)}  manifest.json\n'.encode()
        return {'bundle.json': payload, 'manifest.json': metadata, 'SHA256SUMS': sums}

    assert serialize() == files
    bundle['resources'] = [r for r in bundle['resources'] if r['id'] not in LATER_THS_IDS]
    for row in bundle['resources']:
        row['body'] = before_ths_queries(row['id'], row['body'])
        labels = row['body'].get('labels', {})
        hooks = row['body'].get('plugins', {}).get('serverless-post-function', {}).get('functions', [])
        if row['id'].startswith('codelist-') and 'ouf-contract-v1-sha256' in labels:
            hooks[-1] = before_response_alignment(hooks[-1], codelist=True)
        elif labels.get('ouf-action') in ('pin', 'source') and hooks and 'INVALID_OWNER_EVIDENCE' in hooks[-1]:
            hooks[-1] = before_response_alignment(hooks[-1], codelist=False)
    return serialize()


def pre_request_alignment(route_id, body):
    """Remove only task 145 additions when verifying the historical bundle hashes."""
    body = before_ths_queries(route_id, body)
    if route_id == 'row-model-get':
        restored = copy.deepcopy(body)
        functions = restored['plugins'].get('serverless-post-function', {}).get('functions')
        if not functions:  # The compiled configuration precedes the generated signer.
            return body
        purpose = "purpose='semantic-row-model-read-owner'"
        assert functions[-1].count(purpose) == 1
        functions[-1] = functions[-1].replace(purpose, "purpose='semantic-read-owner'")
        return restored
    discovery = route_id in ('mcp-semantic-discovery-request', 'mcp-semantic-discovery-status',
                             'mcp-semantic-discovery-candidates')
    if not discovery and route_id not in ('mcp-ingestion-status', 'execute-urban-object-search',
                                             'r4a-mcp-object-search'):
        return body
    restored = copy.deepcopy(body)
    plugins = restored['plugins']
    args = plugins['request-validation']['body_schema']['properties']['Arguments']
    functions = plugins.get('serverless-post-function', {}).get('functions', [])
    if discovery:
        if route_id == 'mcp-semantic-discovery-request':
            for name in ('description', 'rowClass', 'sampleValues'):
                del args['properties'][name]
        if functions:
            functions[0] = functions[0].replace('["description"]=true,', '').replace(
                ',["rowClass"]=true,["sampleValues"]=true', '')
    else:
        if 'oneOf' in args:  # CSV search retains the second branch.
            args = args['oneOf'][0]
        del args['anyOf']
        if route_id == 'mcp-ingestion-status':
            del args['properties']['publicationId']
        else:
            del args['properties']['publicationRef'], args['properties']['practiceRef']
            if not functions:
                return restored
            start = functions[-1].index('for k,_ in pairs(a) do\n')
            end = functions[-1].index('    then return fail(400) end\nend\n', start)
            end += len('    then return fail(400) end\nend\n')
            old = "for k,_ in pairs(a) do if k ~= 'type' and k ~= 'pageSize' and k ~= 'cursor' then return fail(400) end end\n"
            functions[-1] = functions[-1][:start] + old + functions[-1][end:]
    return restored


def before_request_alignment(resources):
    return [dict(row, body=pre_request_alignment(row['id'], row['body']))
            for row in resources if row['id'] not in LATER_THS_IDS]


def pre_geopackage_route(route_id, body):
    """Undo the F3 additions for comparisons against frozen predecessor digests."""
    body = pre_request_alignment(route_id, body)
    if route_id not in ('mcp-managed-file-preview', 'mcp-managed-file-review-prepare'):
        return body

    restored = copy.deepcopy(body)
    plugins = restored['plugins']
    args = plugins['request-validation']['body_schema']['properties']['Arguments']
    if route_id == 'mcp-managed-file-preview':
        args['properties']['view']['enum'].remove('GEOMETRY')
        geometry, = (branch for branch in args['oneOf']
                     if branch['properties'].get('view', {}).get('const') == 'GEOMETRY')
        args['oneOf'].remove(geometry)
    else:
        del args['allOf']
        del args['$defs']['managedUnitSpatial']
        _, managed = args['properties']['executionProposal']['oneOf']
        udp = managed['properties']['udp']
        del udp['allOf']
        del udp['properties']['spatial']
        materialization = udp['properties']['materialization']['properties']
        mapping = materialization['properties']['items']['properties']
        mapping['datatype']['enum'].remove('http://www.opengis.net/ont/geosparql#geoJSONLiteral')

        if 'serverless-post-function' in plugins:
            functions = plugins['serverless-post-function']['functions']
            guard = (Path(__file__).resolve().parents[1] / 'tools/lua/managed_file_spatial_review.lua').read_text()
            assert functions[0].count(guard) == 1
            functions[0] = functions[0].replace(guard, '', 1)
    return restored


def pre_geopackage_resources(resources):
    return [dict(row, body=pre_geopackage_route(row['id'], row['body']))
            for row in resources if row['id'] not in LATER_THS_IDS]


# Closed inventory of release 3d69cb4, independent of future families.
BASE_3D69CB4 = frozenset({
    'mcp-ingestion-run-recovery-link',
    'mcp-managed-file-create',
    'mcp-managed-file-handoff',
    'mcp-managed-file-handoff-issue',
    'mcp-managed-file-preview',
    'mcp-managed-file-review-prepare',
    'mcp-managed-file-review-read',
    'mcp-semantic-discovery-adopt',
    'mcp-semantic-discovery-candidates',
    'mcp-semantic-discovery-request',
    'mcp-semantic-discovery-status',
    'mcp-semantic-review-link',
    'mcp-semantic-search',
    'mcp-semantic-search-batch',
    'mcp-source-revision-prepare',
    'r2b-publication-resolution',
    'r2b-semantic-reference',
    'r2b-semantic-reference-batch',
    'r4a-onboarding-runtime-publications-list',
    'r4a-udp-runtime-handoff-write',
    'r4a-udp-runtime-lake-write',
    'semantic-human-terms',
    'semantic-proposal-create',
    'semantic-proposal-read',
    'ths-resolution-package-confirm',
    'ths-resolution-package-read',
    'trusted-human-ingestion-run-abort',
    'trusted-human-ingestion-run-read',
    'trusted-human-ingestion-run-recovery',
    'trusted-human-ingestion-run-resume',
    'trusted-human-resolution-review',
})

# Closed inventory of the 60u release (5ed88c8, PR #119), independent of later families.
BASE_5ED88C8 = frozenset({
    'authorization-ths-api',
    'authorization-ths-login',
    'authorization-ths-page',
    'execute-ouf-ingestion-acquisition-read',
    'execute-ouf.gateway.operations.incidents',
    'execute-ouf.gateway.operations.summary',
    'execute-ouf.ingestion.operations.incidents',
    'execute-ouf.ingestion.operations.summary',
    'execute-ouf.operations.incidents',
    'execute-ouf.operations.summary',
    'execute-urban-acquisition-read',
    'execute-urban-object-search',
    'mcp-authorization-policy-bundle-read',
    'mcp-generic-execution',
    'mcp-ingestion-run-recovery-link',
    'mcp-ingestion-status',
    'mcp-managed-file-create',
    'mcp-managed-file-handoff',
    'mcp-managed-file-handoff-issue',
    'mcp-managed-file-preview',
    'mcp-managed-file-profile',
    'mcp-managed-file-review-prepare',
    'mcp-managed-file-review-read',
    'mcp-managed-file-upload',
    'mcp-permissions-propose',
    'mcp-permissions-read',
    'mcp-permissions-status',
    'mcp-semantic-discovery-adopt',
    'mcp-semantic-discovery-candidates',
    'mcp-semantic-discovery-request',
    'mcp-semantic-discovery-status',
    'mcp-semantic-get',
    'mcp-semantic-review-link',
    'mcp-semantic-search',
    'mcp-semantic-search-batch',
    'mcp-source-revision-prepare',
    'mcp-source-revision-read',
    'public-mcp-endpoint',
    'public-mcp-oauth-protected-resource',
    'r2b-publication-resolution',
    'r2b-semantic-reference',
    'r2b-semantic-reference-batch',
    'r4a-ingestion-human-quarantine-read',
    'r4a-ingestion-human-quarantine-retry',
    'r4a-onboarding-runtime-publications-list',
    'r4a-udp-human-materialization-retry',
    'r4a-udp-human-materialization-review',
    'r4a-udp-runtime-handoff-write',
    'r4a-udp-runtime-lake-write',
    'semantic-human-card',
    'semantic-human-decision',
    'semantic-human-publish',
    'semantic-human-terms',
    'semantic-proposal-create',
    'semantic-proposal-read',
    'semantic-proposal-review',
    'semantic-proposal-validate',
    'ths-identity-preflight-create',
    'ths-identity-preflight-read',
    'ths-resolution-package-confirm',
    'ths-resolution-package-read',
    'trusted-human-authorization-get',
    'trusted-human-authorization-post',
    'trusted-human-ingestion-onboarding-readiness',
    'trusted-human-ingestion-run-abort',
    'trusted-human-ingestion-run-read',
    'trusted-human-ingestion-run-recovery',
    'trusted-human-ingestion-run-resume',
    'trusted-human-managed-file-picker',
    'trusted-human-onboarding-approvals-get',
    'trusted-human-onboarding-approvals-post',
    'trusted-human-onboarding-review',
    'trusted-human-resolution-review',
    'trusted-human-semantic-review',
})

R2B_ROUTE_IDS = (
    'r2b-publication-resolution', 'r2b-semantic-reference', 'r2b-semantic-reference-batch',
    'r4a-onboarding-runtime-publications-list', 'r4a-udp-runtime-handoff-write', 'r4a-udp-runtime-lake-write',
)

DISCOVERY_REVIEW_IDS = [
    'mcp-managed-file-review-prepare', 'mcp-semantic-discovery-adopt', 'mcp-semantic-discovery-candidates',
    'mcp-semantic-discovery-request', 'mcp-semantic-discovery-status',
]

SEARCH_IDS = ('mcp-semantic-search', 'mcp-semantic-search-batch')
SEMANTIC_MCP_IDS = ('mcp-semantic-get', 'semantic-proposal-validate', 'semantic-proposal-review')

BASELINE_3D69CB4_IDS = BASE_3D69CB4  # alias kept for the 60b family tests

ONBOARDING_IDS = ('mcp-managed-file-upload', 'mcp-managed-file-profile', 'mcp-source-revision-read',
                  'mcp-permissions-read', 'mcp-permissions-propose', 'mcp-permissions-status',
                  'mcp-authorization-policy-bundle-read')

BASELINE_51M_IDS = BASE_3D69CB4  # alias kept for the 60d family tests

REMOVED_BY_60U = frozenset({'ouf-5708b3900d0f-001', 'ouf-6f5155e48422-001'})


def inventory_after_60u(exported):
    inventory = exported.copy()
    for route_id in REMOVED_BY_60U:
        del inventory[route_id]
    return inventory


READ_OPERATIONS_IDS = (
    'mcp-related-search', 'mcp-operations-explain',
    'mcp-generic-execution', 'mcp-ingestion-status', 'mcp-ingestion-history', 'execute-ouf-ingestion-acquisition-read',
    'execute-urban-acquisition-read', 'execute-urban-object-search', 'execute-ouf.operations.incidents',
    'execute-ouf.operations.summary', 'execute-ouf.gateway.operations.incidents', 'execute-ouf.gateway.operations.summary',
    'execute-ouf.ingestion.operations.incidents', 'execute-ouf.ingestion.operations.summary',
)
READ_BACKENDS = ('ingestion-acquisition-reader', 'udp-acquisition-reader', 'ouf-mcp-server',
                 'mcp-operational-aggregate', 'ouf-gateway-control-plane')
READ_KEYS = {'gateway.ingestionReadOwnerKeyEnv': 'OWNER_KEY', 'gateway.udpReadOwnerKeyEnv': 'UDP_KEY',
             'gateway.gatewayOperationalOwnerKeyEnv': 'GATEWAY_SUMMARY_RECEIPT_KEY',
             'gateway.ingestionOperationalOwnerKeyEnv': 'INGESTION_SUMMARY_RECEIPT_KEY'}

THS_PAGES_IDS = (
    'trusted-human-onboarding-review', 'trusted-human-semantic-review', 'trusted-human-managed-file-picker',
    'trusted-human-onboarding-approvals-get', 'trusted-human-onboarding-approvals-post',
    'authorization-ths-login', 'authorization-ths-page', 'authorization-ths-api', 'authorization-ths-logout',
    'trusted-human-authorization-get', 'trusted-human-authorization-post',
    'trusted-human-authorization-put', 'trusted-human-authorization-delete',
)

ONBOARDING_REST_IDS = (
    'trusted-human-managed-file-actions-post', 'trusted-human-managed-file-preview-get',
    'trusted-human-managed-file-upload', 'trusted-human-installation-get', 'trusted-human-installation-post',
    'trusted-human-onboarding-lifecycle-get', 'trusted-human-onboarding-lifecycle-post',
    'trusted-human-onboarding-lifecycle-put', 'trusted-human-onboarding-sources-get',
    'trusted-human-onboarding-sources-post',
)

MODULE_API_QUOTAS = ('moduleApiOnboarding', 'moduleApiPreflight', 'semanticRestApi')

MODULE_API_IDS = (
    'onboarding-managed-file-read', 'onboarding-identity-preflight-read',
    'r4a-onboarding-ingestion-compatibility', 'r4a-onboarding-ingestion-compatibility-read',
    'r4a-onboarding-ingestion-configuration-read', 'semantic-approval-request', 'semantic-artifact-propose',
    'semantic-artifact-search', 'semantic-rdf-import', 'semantic-revision-validate',
)

HUMAN_COMMAND_IDS = tuple('semantic-human-proposal-' + suffix for suffix in ('create', 'validate', 'review', 'read'))
RELEASE_ROUTE_IDS = sorted([
    *HUMAN_COMMAND_IDS,
    *ONBOARDING_REST_IDS,
    *MODULE_API_IDS,
    *ONBOARDING_IDS,
    'mcp-managed-file-create', 'mcp-managed-file-handoff', 'mcp-managed-file-handoff-issue',
    'mcp-managed-file-preview', 'mcp-managed-file-review-read',
    'mcp-source-revision-prepare',
    'public-mcp-endpoint', 'public-mcp-oauth-protected-resource',
    *R2B_ROUTE_IDS, 'semantic-human-terms', 'semantic-proposal-create',
    'semantic-proposal-read', 'ths-resolution-package-confirm', 'ths-resolution-package-read',
    'trusted-human-ingestion-run-abort', 'trusted-human-ingestion-run-read',
    'trusted-human-ingestion-run-recovery', 'trusted-human-ingestion-run-resume',
    'trusted-human-resolution-review', *DISCOVERY_REVIEW_IDS, *SEARCH_IDS, *SEMANTIC_MCP_IDS, *READ_OPERATIONS_IDS,
    *THS_PAGES_IDS,
])
THS_RATE_CLASSES = ('thsApprovals', 'thsAuthorization', 'thsOnboardingRest', 'thsInstallation')

BASE_3D69CB4_IDS = BASE_3D69CB4  # alias kept for the 60h family tests

THS_OWNER_IDS = ('semantic-human-card', 'semantic-human-decision', 'semantic-human-publish',
                 'trusted-human-ingestion-onboarding-readiness', 'ths-identity-preflight-read',
                 'ths-identity-preflight-create')
OLD_RECOVERY_IDS = ('r4a-ingestion-human-quarantine-read', 'r4a-ingestion-human-quarantine-retry',
                    'r4a-udp-human-materialization-review', 'r4a-udp-human-materialization-retry')
NEW_RECOVERY_IDS = ('r4a-ingestion-human-quarantine-list', 'r4a-udp-human-materialization-list',
                    'semantic-discovery-operations-read', 'semantic-discovery-operations-resume')
THS_RECOVERY_IDS = OLD_RECOVERY_IDS + NEW_RECOVERY_IDS
TABLE_REVIEW_IDS = tuple('ths-table-review-' + action for action in ('read', 'patch', 'submit', 'confirm'))
LATER_THS_IDS = ('authorization-ths-logout', *HUMAN_COMMAND_IDS, *NEW_RECOVERY_IDS)
RELEASE_ROUTE_IDS = sorted({*RELEASE_ROUTE_IDS, *THS_OWNER_IDS, *THS_RECOVERY_IDS})
THS_QUOTAS = ('thsSemantic', 'thsIngestionReadiness', 'thsIdentityPreflight')

RATE_CLASSES = ('r2bLakeWrite', 'r2bHandoffWrite', 'r2bSemanticGet', 'r2bSemanticBatch', 'r2bPublication',
                'semanticSearch', 'semanticSearchBatch')

def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('utf-8')


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def load_release_routes(directory, commit, workflow_path, run_id, profile):
    assert {p.name for p in directory.iterdir()} == {'bundle.json', 'manifest.json', 'SHA256SUMS'}
    payload = (directory / 'bundle.json').read_bytes()
    manifest_payload = (directory / 'manifest.json').read_bytes()
    assert (directory / 'SHA256SUMS').read_bytes() == (
        f'{sha256(payload)}  bundle.json\n{sha256(manifest_payload)}  manifest.json\n'.encode('ascii')
    )
    manifest = json.loads(manifest_payload)
    bundle = json.loads(payload)
    assert manifest_payload == canonical_json(manifest)
    assert payload == canonical_json(bundle)
    assert set(manifest) == {'schema', 'sourceRepository', 'sourceCommit', 'workflowPath', 'runId',
                             'bundleSha256', 'resourcesSha256', 'retiredSha256', 'placeholders'}
    assert set(bundle) == {'schema', 'sourceRepository', 'sourceCommit', 'resources',
                           'placeholders', 'resourcesSha256', 'retired', 'retiredSha256'}
    assert manifest['schema'] == 'ouf.gateway-release-manifest.v3'
    assert bundle['schema'] == 'ouf.gateway-release-bundle.v3'
    assert bundle['sourceRepository'] == manifest['sourceRepository'] == 'GioNob/ouf-api-gateway'
    assert re.fullmatch(r'[0-9a-f]{40}', commit)
    assert bundle['sourceCommit'] == manifest['sourceCommit'] == commit
    assert manifest['workflowPath'] == workflow_path
    assert re.fullmatch(r'\.github/workflows/[^/]+\.yml', workflow_path)
    assert manifest['runId'] == run_id
    assert re.fullmatch(r'[0-9]+', run_id)
    assert manifest['bundleSha256'] == sha256(payload)
    assert isinstance(bundle['retired'], list)
    assert bundle['retiredSha256'] == manifest['retiredSha256'] == sha256(canonical_json(bundle['retired']))
    resources = bundle['resources']
    assert isinstance(resources, list)
    assert {e['id'] for e in bundle['retired']}.isdisjoint(item['id'] for item in resources)
    assert bundle['resourcesSha256'] == manifest['resourcesSha256'] == sha256(canonical_json(resources))
    assert isinstance(bundle['placeholders'], list)
    placeholder_types = {}
    for entry in bundle['placeholders']:
        assert set(entry) == {'name', 'type'}
        assert re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,127}', entry['name'])
        assert entry['type'] in {'string', 'url', 'secret', 'integer'}
        placeholder_types[entry['name']] = entry['type']
    used = set()

    def resolve(value):
        if isinstance(value, list):
            return [resolve(item) for item in value]
        if isinstance(value, dict):
            if '$installation' in value:
                assert set(value) == {'$installation'}
                name = value['$installation']
                assert re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,127}', name)
                expected_type = placeholder_types[name]
                replacement = profile[name]
                if expected_type == 'integer':
                    assert type(replacement) is int, f'{name}: expected integer'
                else:
                    assert isinstance(replacement, str), f'{name}: expected string'
                used.add(name)
                return replacement
            return {key: resolve(item) for key, item in value.items()}
        return value

    routes = []
    for item in resources:
        assert set(item) == {'kind', 'id', 'body'} and item['kind'] == 'routes'
        assert re.fullmatch(r'[A-Za-z0-9._-]{1,64}', item['id'])
        assert isinstance(item['body'], dict) and not {'id', 'create_time', 'update_time'} & item['body'].keys()
        assert item['body']['labels']['ouf-exposure'] in ('public', 'internal'), item['id']
        routes.append(dict(resolve(item['body']), id=item['id']))
    assert [r['id'] for r in routes] == sorted({r['id'] for r in routes})
    assert [entry['name'] for entry in bundle['placeholders']] == manifest['placeholders'] == sorted(used) == sorted(profile)
    return routes


def development_upload_media_types():
    path = Path(__file__).resolve().parents[1] / 'config/environments/dev.yaml'
    return yaml.safe_load(path.read_bytes())['values']['gateway.managedUploadMediaTypes']


CODELIST_IDS = {'codelist-' + suffix for suffix in (
    'open', 'project', 'catalog', 'pin-csv', 'source-chat', 'verify', 'propose', 'summary',
    'check-i', 'check-u', 'preflight', 'artifact-i-receipt', 'manifest-i', 'first-lot',
    'recheck', 'read', 'snapshot', 'mandate', 'ready-first-lot', 'ready-verify',
    'probe-recheck', 'probe-read', 'probe-mandate', 'probe-snapshot')}


# Closed delta for historical release comparisons. Keep existing exposure labels in the digests.
BROWSER_ROUTES = {
    'authorization-ths-api', 'authorization-ths-login', 'authorization-ths-logout', 'authorization-ths-page',
    'trusted-human-managed-file-picker', 'trusted-human-onboarding-review', 'trusted-human-semantic-review',
    'trusted-human-ingestion-run-recovery', 'trusted-human-resolution-review',
    'trusted-human-published-data', 'trusted-human-published-data-post',
    'trusted-human-open-data', 'trusted-human-open-data-post',
    'trusted-human-codelist-doubts', 'trusted-human-codelist-doubts-approve',
}
EXPOSURE_ADDITIONS = BROWSER_ROUTES | CODELIST_IDS | {
    *THS_PAGES_IDS, *THS_OWNER_IDS, *THS_RECOVERY_IDS, *ONBOARDING_REST_IDS,
    'trusted-human-ingestion-run-read', 'trusted-human-ingestion-run-resume', 'trusted-human-ingestion-run-abort',
    'mcp-ingestion-run-recovery-link', 'mcp-managed-file-review-read', 'mcp-semantic-review-link',
    'mcp-source-revision-prepare', 'onboarding-identity-preflight-read',
    'semantic-approval-request', 'semantic-artifact-propose', 'semantic-artifact-search', 'semantic-rdf-import',
    'semantic-revision-validate', 'semantic-human-terms', 'semantic-proposal-create', 'semantic-proposal-read',
    'source-api-fetch', 'source-api-control-confirm', 'source-api-control-quota', 'source-api-control-resolve',
    'source-api-schema-notice', 'ths-codelist-doubts-approve', 'ths-codelist-doubts-read',
    'ths-open-data-preview', 'ths-published-data-read', 'ths-resolution-package-confirm', 'ths-resolution-package-read',
}


def before_route_exposure(route_id, body):
    if route_id not in EXPOSURE_ADDITIONS or 'x-ouf-policy' in body:
        return body  # Compiled RouteBindings precede APISIX materialization.
    restored = dict(body, labels=body['labels'].copy())
    expected = 'public' if route_id in BROWSER_ROUTES else 'internal'
    assert restored['labels'].pop('ouf-exposure') == expected, route_id
    if not restored['labels']:
        del restored['labels']
    return restored


CSV_AUTHORITY_PROFILE = {
    'gateway.rowModel.onboardingDelegationKeyEnv': 'ONBOARDING_DELEGATION_KEY',
    'gateway.rowModel.csvDifferencesReceiptKeyEnv': 'OWNER_KEY',
}


def row_model_profile(*, v2, exchange, lot_bulk=True):
    profile = {'gateway.rateLimits.rowModel.count': 12, 'gateway.rateLimits.rowModel.timeWindowSeconds': 60}
    if not v2:
        return {**profile, 'gateway.rowModel.catalogMethod': 'GET'}
    profile['iam.thsClientId'] = 'cometa-ths_2.demo'
    profile['gateway.rowModel.semanticOriginUrl'] = 'https://trusted.invalid:9443'
    profile['gateway.rowModel.exchangeHost'] = 'exchange.invalid'
    roles = ['onboarding', 'semantic', 'mcp', 'ingestion', 'udp']
    if exchange:
        profile['iam.workloadClients.authorization'] = 'test-authorization'
        if lot_bulk:
            profile.update({'gateway.rateLimits.lotBulk.count': 12, 'gateway.rateLimits.lotBulk.timeWindowSeconds': 60})
        roles.append('authorization')
    for role in roles:
        profile['gateway.rowModel.clientCertSha256.' + role] = sha256(role.encode())
    return profile


def source_api_profile(port):
    return {
        'gateway.sourceApi.internalHost': '127.0.0.1', 'gateway.sourceApi.fetchScope': 'ouf.source.api.fetch',
        'gateway.sourceApi.receiptKeyEnv': 'SOURCE_FETCH_KEY', 'gateway.sourceApi.readTimeoutSeconds': 25,
        'gateway.rateLimits.sourceApiFetch.count': 12, 'gateway.rateLimits.sourceApiFetch.timeWindowSeconds': 60,
        'services.bindings.ouf-source-api-adapter': '127.0.0.1', 'services.ports.ouf-source-api-adapter': port,
    }


OPEN_DATA_PROFILE = {
    'gateway.rateLimits.openData.count': 60,
    'gateway.rateLimits.openData.timeWindowSeconds': 60,
    'gateway.rateLimits.openData.downloadsPerAddress': '2',
    'gateway.rateLimits.openData.downloadsTotal': '4',
    'gateway.rateLimits.openData.maxDurationSeconds': '60',
}


def ci_profile(installation, port):
    return {
        'gateway.rateLimits.semanticMcp.count': 12, 'gateway.rateLimits.semanticMcp.timeWindowSeconds': 60,
        **READ_KEYS, **{'services.bindings.' + name: '127.0.0.1' for name in READ_BACKENDS},
        **{'services.ports.' + name: port for name in READ_BACKENDS},
        'gateway.rateLimits.readOperationsMcp.count': 60, 'gateway.rateLimits.readOperationsMcp.timeWindowSeconds': 60,
        **public_mcp_profile(installation, port),
        'installationId': installation['installationId'], 'revision': str(installation['revision']),
        'iam.workloadClients.onboarding': 'test-managed-file-consumer',
        **{f'gateway.rateLimits.{group}.{field}': value for group in MODULE_API_QUOTAS
           for field, value in [('count', 60), ('timeWindowSeconds', 60)]},
        'iam.workloadClients.sourceOnboarding': 'test-preflight-consumer',
        'iam.workloadClients.semantic': installation.get('semanticServiceIdentity', 'test-semantic'),
        **{f'gateway.rateLimits.{group}.{field}': value for group in ('onboardingMcp', 'authorizationPolicyRead')
           for field, value in [('count', 60), ('timeWindowSeconds', 60)]},
        'gateway.requiredAudience': installation['gatewayAudience'],
        'gateway.managedUploadMediaTypes': development_upload_media_types(),
        'gateway.publicApiHost': '127.0.0.1',
        'gateway.issuerUrl': installation['issuerUrl'],
        'iam.workloadClients.mcpServer': installation['mcpServiceIdentity'],
        'iam.workloadClients.ingestion': installation.get('ingestionServiceIdentity', 'test-ingestion'),
        'iam.workloadClients.udp': installation.get('udpServiceIdentity', 'test-udp'),
        **{f'gateway.rateLimits.{group}.{field}': value for group in THS_RATE_CLASSES
           for field, value in [('count', 12), ('timeWindowSeconds', 60)]},
        **{f'gateway.rateLimits.{group}.{field}': value for group in RATE_CLASSES
           for field, value in [('count', 12), ('timeWindowSeconds', 60), ('key', 'remote_addr')]},
        **{f'gateway.rateLimits.{group}.{field}': value for group in THS_QUOTAS
           for field, value in [('count', 12), ('timeWindowSeconds', 60)]},
        'gateway.delegationKeyEnv': 'DELEGATION_KEY', 'gateway.sourceRevisionOwnerKeyEnv': 'OWNER_KEY',
        'gateway.semanticProposalOwnerKeyEnv': 'OWNER_KEY', 'gateway.semanticDiscoveryOwnerKeyEnv': 'DISCOVERY_KEY',
        'gateway.semanticReadOwnerKeyEnv': 'READ_KEY',
        'caddy.oidcDiscoveryUrl': f'http://127.0.0.1:{port}/discovery',
        'gateway.oidcClientSecretRef': '$ENV://OIDC_SECRET',
        'services.bindings.ouf-semantic-registry': '127.0.0.1', 'services.ports.ouf-semantic-registry': port,
        'services.bindings.ouf-onboarding': '127.0.0.1', 'services.ports.ouf-onboarding': port,
        'services.bindings.ouf-ingestion-runtime': '127.0.0.1', 'services.ports.ouf-ingestion-runtime': port,
        'services.bindings.ouf-udp-object-resolution': '127.0.0.1', 'services.ports.ouf-udp-object-resolution': port,
    }
