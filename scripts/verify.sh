#!/usr/bin/env bash
set -euo pipefail
python3 -m pytest -q
python3 -m compileall -q tools tests
python3 tools/compile_config.py --output generated/apisix-routes.json
python3 -m json.tool generated/apisix-routes.json >/dev/null
python3 -m json.tool schemas/gateway-publication-manifest-v1.json >/dev/null
python3 -m json.tool schemas/mcp-gateway-dispatch-v1.json >/dev/null
python3 -m json.tool schemas/mcp-gateway-recovery-v1.json >/dev/null
grep -q '"configurationSha256"' generated/apisix-routes.json
grep -q '"x-ouf-recovery-binding"' generated/apisix-routes.json
# Pin the southbound provider grammar while checking for domain/storage logic.
# canonicalType is only the closed selector of the CSV search and of the published-data page. Its value stays opaque here.
# semanticMapping appears only to check that CHECK and INSTALL name the same opaque types.
# live_gate.py keeps only local call counters and pauses, never catalogue answers or requests.
allowed=$(cat <<'EOF'
tools/live_gate.py:            db.execute('DELETE FROM calls WHERE started<=?', (now - 60,))
tools/live_gate.py:            pause = db.execute('SELECT until,status FROM pause WHERE catalog=?', (key,)).fetchone()
tools/live_gate.py:                'SELECT count(*), min(started), count(*) FILTER (WHERE active_until>?), '
tools/live_gate.py:            token = db.execute('INSERT INTO calls(catalog,started,active_until) VALUES(?,?,?)',
tools/live_gate.py:            changed = db.execute('UPDATE calls SET active_until=NULL WHERE id=? AND catalog=? AND active_until>?',
tools/live_gate.py:                    db.execute('DELETE FROM pause WHERE catalog=? AND until<=?', (catalog.id, now))
tools/live_gate.py:            row = db.execute('SELECT level,until FROM pause WHERE catalog=?', (catalog.id,)).fetchone()
tools/live_gate.py:            db.execute('INSERT OR REPLACE INTO pause VALUES(?,?,?,?)', (catalog.id, level, until, status))
tools/live_http.py:                    db.execute('SELECT catalog FROM pause LIMIT 1')
tools/lua/admit_row_model_service.lua:        local source_type, object_type = pub.semanticMapping.sourceType, pub.objectTypes[1]
tools/lua/admit_row_model_service.lua:            or not matches(pub.semanticMapping) or not matches(evidence.manifest)
tools/lua/execute_object_search.lua:if type(a) == 'table' and a.canonicalType ~= nil then
tools/lua/execute_object_search.lua:    local allowed = {sourceId=true, canonicalType=true, publicationRef=true, practiceRef=true, limit=true}
tools/lua/execute_object_search.lua:    for _, key in ipairs({'sourceId','canonicalType','publicationRef','practiceRef'}) do
tools/lua/execute_related_search_explain.lua:if continuation ~= nil and (CAPABILITY ~= 'urban.object.related_search' or e.Arguments.canonicalType ~= nil
tools/lua/filter_related.lua:if a.canonicalType then
tools/lua/filter_related.lua:for _, hit in ipairs(doc.hits) do if not includes(a.targetTypeCodes,hit.canonicalType) then return end end
tools/release_family_read_operations_mcp.py:    hit = closed(relationshipId=ID, urbanObjectId=ID, canonicalType=props['anchorTypeCode'])
tools/release_family_row_model.py:    publication = native('source', 'semanticMapping', 'objectTypes',
tools/release_family_row_model.py:                         semanticMapping=native('sourceType', sourceType=typed),
tools/release_family_ths_owner_api.py:              for key in ('sourceId', 'canonicalType', 'publicationRef', 'cursor')}
tools/release_family_ths_owner_api.py:                        'required': ['sourceId', 'canonicalType', 'publicationRef', 'practiceRef']},
tools/semantic_provider_boundary.py:HEAD = 'SELECT DISTINCT ?resource ?label WHERE { '
tools/semantic_provider_boundary.py:_HL_SELECT = 'SELECT ?resource ?t ?p ?label ?rng ?score WHERE {\n'
tools/semantic_provider_boundary.py:_PROFILE_SELECT = 'SELECT ?p ?t (MIN(?hop) AS ?h)\n'
tools/semantic_provider_boundary.py:_CLASSES_SELECT = 'SELECT ?k (GROUP_CONCAT(DISTINCT STR(?l); separator=" || ") AS ?labels)\n'
tools/semantic_provider_boundary.py:_VALUES_SELECT = 'SELECT ?x ?kind ?scheme ?lab ?ct WHERE {\n'
tools/semantic_provider_boundary.py:_STANDALONE_SELECT = 'SELECT DISTINCT ?resource ?label ?descriptionMatchCount'
tools/semantic_provider_boundary.py:    'ontologia ontologie ontology ontologies ontopia vocabolario vocabolari vocabulary vocabularies '
tools/semantic_provider_boundary.py:               f' OPTIONAL {{ SELECT ?resource {hits} WHERE {{ {resource_scope} {_DESCRIPTION}'
tools/semantic_provider_boundary.py:    if query.accept(' OPTIONAL { SELECT ?resource (MAX(?fullTextScore) AS ?providerScore)'):
schemas/mcp-gateway-object-search-dispatch-v1.json:            "canonicalType",
schemas/mcp-gateway-object-search-dispatch-v1.json:            "canonicalType": {
EOF
)
if matches=$(rg --sort path --no-line-number --with-filename --no-heading --color never --path-separator '\x2f' '(jdbc:|SELECT |INSERT |UPDATE |DELETE FROM|canonicalType|semanticMapping|ontology)' tools ouf-config schemas); then
  if [[ "$matches" != "$allowed" ]]; then
    printf '%s\n' "$matches" >&2
    echo "Domain/storage logic leaked into Gateway configuration" >&2
    exit 1
  fi
else
  status=$?
  if [[ "$status" != 1 ]]; then exit "$status"; fi
fi
