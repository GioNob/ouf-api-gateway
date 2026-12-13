# Private API schema discovery

The Gateway signs the HUMAN start and mediates calls between owners. MCP must obtain an active mandate for its batch before projecting a new, eligible practice. MCP checks mandate state, expiration, version, policy epoch and revocation. Each owner rechecks current authority and source policy. Only THS can promote a candidate. The Gateway neither approves a model nor starts ingestion.

## Configuration register (D-065)

| Setting | Default and use |
|---|---|
| `OUF_GATEWAY_INCLUDE_ROW_MODEL` | Unset. Only the literal `true` passes `--include-row-model` to the release generator. |
| `OUF_GATEWAY_INCLUDE_ROW_MODEL_V2` | Unset. Literal `true` adds `--include-row-model-v2` for dual private mediation. It grants no start authority. |
| `OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE` | Non-secret CI string. Unset, empty or literal `false` leaves exchange off. Literal `true` passes `--include-row-model-exchange` and requires v2. Any other value fails packaging. |
| `OUF_GATEWAY_INCLUDE_PERIODIC_LOTS` | Non-secret CI string. Unset, empty or literal `false` leaves the scheduler routes out. Only literal `true` passes `--include-periodic-lots`. Other values fail packaging. Both v2 and exchange must already be selected. |
| `--include-row-model` | Off. The bundle adds seven private routes and enables the signed start on authenticated MCP ingress. The standalone execute materializer supports the ingress portion with `--analysis-start-key-env`. Fetch and D-109 conversation have independent release flags. |
| `rowModelEnabled` | Optional boolean, false in the absence of a setting in `ouf.analysis.batch.installation.v2`. Controls new starts and fresh issue proofs. |
| `gateway.rowModel.catalogMethod` | The v1-only installation selects GET or POST. Use POST with an empty body for Semantic. The dual profile fixes POST. |
| `gateway.rateLimits.rowModel.count`, `gateway.rateLimits.rowModel.timeWindowSeconds` | Required installation integers for the independent limit on each private route. |

| Archive or binding | Type, contents and secrets | Capture and restore |
|---|---|---|
| D-081 candidate bundle with exchange selected | Existing `bundle.json`, `manifest.json` and `SHA256SUMS`. Includes 18 private routes and the private binding of the existing RAW route. Contains route policies and installation placeholders, including secret reference placeholders. Contains no secret values. | Preserve the three files together with the source commit, workflow run and trusted bundle digest. Verify the saved candidate offline before handing it to Deploy. Restore from the saved predecessor bundle and its matching profile through the approved Deploy process. Drain or isolate pending work first. |
| Exchange switch and private installation bindings | CI boolean string and profile values for private host, upstream hosts and ports, issuer, audience, discovery, workload clients, DER certificate pins and quotas. Includes the existing OIDC secret reference. | Record the switch with the build provenance and capture the versioned profile and certificate pins in installation custody. Restore the matching profile with current trust evidence and resolve the OIDC reference from custody. Require the complete profile and current IAM grants before admitting traffic. |
| Periodic overlay on the D-081 archive and exchange bindings | Eight POST policies and two restricted GET policies in the same three files. These policies and the optional fetch route check `gateway.sourceApi.fetchScope` against all ten C1 scopes. The archive contains placeholders, including the OIDC reference, and no secret values, jobs or proofs. | Capture all three switches, the separate fetch selection, archive, trusted digest, inventory and matching profile version. Stop new slots, drain or isolate pending work and preserve revocation, ACK and reconciliation before restoring the predecessor with its profile. Recheck current trust and IAM before reopening. |

Use the existing installation's internal source host, issuer, audience, OIDC discovery, workload clients, independent signing key references and owner service bindings and ports. Require three distinct client identities from `iam.workloadClients.onboarding`, `iam.workloadClients.semantic` and `iam.workloadClients.mcpServer`. Restrict access to the private data plane. Use the verified HTTPS upstream profile from [source API mediation](SOURCE_API_ADAPTER.md) with trust covering both owners and matching service names. The guard requires the NGINX TLS verification marker. Never derive it from a client header.

Keep the flags off until the owner contracts, service scopes, TLS, per-source eligibility and IAM grants are qualified. To withdraw, disable new starts and remove the private routes through the installed release process. Retain the listener and valid verification keys for reconciliation, revocation and expiry of existing mandates. No database migration or new job store is involved.

## Private calls

| Path under the indicated owner | Caller | Scope or delegated capability |
|---|---|---|
| Onboarding v2 `/project`, `/propose` | MCP with HUMAN delegation | `ouf.source.api.prepare` |
| Onboarding v2 `/read` | MCP with HUMAN delegation | `ouf.source.api.read` |
| Semantic v1 `/catalog` | Onboarding SERVICE | `ouf.semantic.row-model.read` |
| Semantic v1 `/assess` | Onboarding SERVICE | `ouf.semantic.row-model.assess` |
| Onboarding v2 `/attest` | Semantic SERVICE | `ouf.onboarding.row-model.attest` |
| Onboarding v2 `/catalog-changed` | Semantic SERVICE | `ouf.onboarding.row-model.invalidate` |

Paths use `/api/internal/v2/onboarding/row-model` and `/api/internal/v1/semantic/row-model`. All calls use POST except the separately bound catalog method. HUMAN calls use closed execute envelopes. The Gateway verifies workload, delegation, identity and scope, then signs the exact POST path, body digest and capability in `X-OUF-Source-Api-Receipt`. The external source API schemas remain unchanged. The read envelope caps `MaxResultBytes` at 1 MiB. Onboarding and MCP enforce the actual response limit. The Gateway passes the body without truncation.

SERVICE calls use distinct Client Credentials. OIDC and the access guard check the caller and scope before forwarding its bearer for native authorization. The Gateway removes caller-supplied identity headers. The POST ceiling is 2 MiB. Onboarding and Semantic own generation checks, deduplication, catalog and manifest verification, and invalidation. The Gateway has zero upstream retries. Durable pause, finite budgets and reconciliation remain with the originating owners. Never reissue a mutation after an uncertain result without the owner's reconciliation or proven idempotency.

## Wave 2 private release

`OUF_GATEWAY_INCLUDE_ROW_MODEL_V2` is unset by default. Only literal `true` adds
`--include-row-model-v2`. This release option stages the seven private routes above
and the seventeen below. It leaves the signed
start and listener switches independent. Keep the owner flags off until the complete
profile has been qualified. There is no public MCP manifest change, automatic run,
ITEMS request, database migration or Gateway retry queue.

| Method and path | Admitted caller | Required scope |
|---|---|---|
| POST `/api/internal/v1/semantic/row-model/codelist` | Onboarding | `ouf.semantic.row-model.assess` |
| POST `/api/internal/v2/onboarding/row-model/csv-evidence` | Semantic | `ouf.onboarding.row-model.evidence.read` |
| POST `/api/internal/v2/onboarding/row-model/reconcile` | MCP with HUMAN delegation | `ouf.source.api.read` plus original `ouf.source.api.prepare` |
| POST `/internal/capabilities/v1/execute/managed.file/review-prepare` | MCP with HUMAN delegation | `ouf.managed-source.onboarding.review.prepare` |
| POST `/trusted-human/v1/semantic/row-model/catalog-changed/retry` | HUMAN | `ouf.semantic.row-model.retry` |
| GET `/api/onboarding/v1/runtime/publications/resolve` | Ingestion or UDP | `ouf.onboarding.configuration.read` |
| GET `/api/onboarding/v1/runtime/publications/{sourceId}/active` | Ingestion or UDP | `ouf.onboarding.configuration.read` |
| GET `/api/internal/v1/onboarding/mapping-bundles/resolve` | Ingestion or UDP | `ouf.onboarding.configuration.read` |
| GET `/api/internal/v1/onboarding/mapping-evidence/resolve` | Ingestion | `ouf.onboarding.mapping-evidence.read` |
| POST `/api/internal/v1/ingestion/mapping-compatibility` | Onboarding | `ouf.ingestion.mapping.check` |
| POST `/api/internal/v1/udp/mapping-compatibility` | Onboarding | `ouf.udp.mapping.check` |
| POST `/api/internal/v1/ingestion/lot-distinct/resolve` | Onboarding | `ouf.ingestion.lot-distinct.read` |
| POST `/api/internal/v1/onboarding/lot-outcomes` | Ingestion | `ouf.onboarding.lot-outcome.write` |
| POST `/api/internal/v1/udp/lot-outcomes` | Ingestion | `ouf.udp.lot-outcome.write` |
| POST `/api/internal/v1/udp/lot-handoffs` | Ingestion | `udp.candidate.write` |
| GET `/api/internal/v1/handoff-outcomes` | Ingestion | `udp.candidate.write` |
| GET `/api/internal/v1/handoffs/{handoffId}` | Ingestion | `udp.candidate.write` |

The dual profile fixes `/catalog` to POST with an empty body. It accepts both model
versions on `/assess`, `/attest` and `/read`. Only the v2 read branch admits the
contract's table references. Onboarding checks the version pinned at opening. The
existing private MCP envelope is limited to 65536 bytes. The exact path, capability
and bytes are bound by the Source API receipt. PROJECT reconciliation uses the model
UUID. PROPOSE uses the original command key. The intent hash in Arguments is distinct
from the envelope and receipt digests. MCP must remain paused on UNKNOWN or PENDING.
Onboarding owns the durable index and checks the original grant on each lookup.
Onboarding and MCP enforce the v2 command receipt ceiling of 65536 bytes and
the 1 MiB read ceiling. A pending review can return without a verified model.

On `gateway.sourceApi.internalHost` use the managed review URI above for new
enabled CSV units. Its higher priority binding requires the existing `sourceId`,
`onboardingVersionId`, `expectedVersion`, `commandKey`, the complete `unitProfileRef`
for `table:0` and `rowModelBinding` containing only `contract` (`ouf.row-model.v2`),
`batchId` (64 lowercase hex digits) and `analysisId` (UUID). The managed signer
binds the screened bytes to `/api/internal/v1/onboarding/managed-file-mcp/review-prepare`
in `X-OUF-Managed-File-Receipt`. Onboarding checks eligibility and immutable selection
on every call. Keep legacy file traffic on its original host, with its original schema
and 3 MiB ceiling. Verify host separation and priority before enabling the dual profile.

## Private exchange (decision 40)

The [43-channel matrix](../tests/fixtures/row-model-exchange.json) covers the 24
dual routes, 18 exchange routes and the **existing** lake write. The generator
rejects `--include-row-model-exchange` without `--include-row-model-v2`.
Both are off by default. The release workflow passes the exchange switch only
when its repository variable is `true`. The generator independently checks for
v2. The signed start, source API, conversation and handoff outcome options keep
their existing controls. The periodic-lot profile is a separate opt-in in C7.
Keep the profile closed until the installed artifact and owner grants are verified.

### Periodic private calls (C1–C5, C7)

For the periodic candidate, append `--include-periodic-lots` to the v2 and
exchange generation command below. Run the same `verify-exchange` command.
Expect 26 inventory entries plus the existing RAW binding. With the switch
off expect 18 plus RAW. The eight additions are POSTs under `/api/internal/v1/`.

| Relative path | SERVICE caller | Only token scope | Max request bytes |
|---|---|---|---:|
| `udp/mapping-compatibility/installed/ONBOARDING` | Onboarding | `ouf.udp.lot.onboarding.installed.read` | 4096 |
| `udp/mapping-compatibility/installed/AUTHORIZATION` | Authorization | `ouf.udp.lot.authorization.installed.read` | 4096 |
| `udp/lot-head/INGESTION` | Ingestion | `ouf.udp.lot.ingestion.head.read` | 4096 |
| `udp/lot-head/ONBOARDING` | Onboarding | `ouf.udp.lot.onboarding.head.read` | 4096 |
| `udp/lot-head/AUTHORIZATION` | Authorization | `ouf.udp.lot.authorization.head.read` | 4096 |
| `ingestion/lot-preflights` | Onboarding | `ouf.ingestion.lot-preflight.write` | 65536 |
| `onboarding/lot-grants` | Ingestion | `ouf.onboarding.lot-grant.request` | 65536 |
| `onboarding/source-api/run-receipts/{sourceId}` | Ingestion | `ouf.source.api.run-receipt.report` | 65536 |

Use the existing private host and six distinct exchange workload identities
and certificate pins. Source fetch keeps its own scope and release switch.
When periodic lots are enabled, the resolved `gateway.sourceApi.fetchScope`
must differ from all eight POST and both GET scopes. A collision stops all
ten channels and the bundled fetch, if present, with 503 before forwarding.
Restore a distinct scope and matching IAM configuration before resuming.
The periodic option alone grants no fetch, start or public MCP access.
Use these channels only for an authorized API_SCHEMA, PULL, v2, FULL_SNAPSHOT
practice. Owners verify eligibility, installation, time and live authority.
The Gateway compares the incoming DER certificate to the caller pin. Ingestion
separately verifies the Gateway certificate named in the preflight against
its authenticated connection. The receipt carries its source on the path.
Onboarding must resolve its publication and verify tenant and source.

POSTs have no query. The five UDP reads carry no idempotency key. For
INSTALLED send tenant, sourceId, bundleRef, candidateHash and the UDP
attestationRef UUID. Both callers independently require those five fields
and `state: "INSTALLED"` in the authenticated reply. CHECK, INSTALL ACK and
event lookup do not prove installation. For head, request scope and
partitionKey. An unavailable or denied head never proves sequence zero.

The three writes require `Idempotency-Key` equal to the RowJson hash of
the closed request. The Gateway restores the original bytes. Owners retain
logical slot deduplication and reconcile uncertain commits. Ingestion reads
both existing decision GETs with one exact scope each and the same literal
`scopeHash` (64 lowercase hex digits, no prefix). It must verify the two
producers, current vetoes and the same immutable grant hash before use.
Keep those checks active through checkpoint reconciliation.

As for exchange, `ouf-owner-response-limit` declares the owner bound.
Onboarding enforces 1 MiB before returning the grant, receipt or either
decision. Require explicit 413 on overflow and a bounded reader. Gateway
passes status, body and Retry-After with no cache or upstream retry. It
does not validate proofs or buffer response bodies to enforce the owner
limit. Leave the feature off until the composed exercise demonstrates
those controls, including current authority after an outage. No Gateway
SQL migration, durable retry worker or new incident store is involved.

### Offline packaging and inventory

From one checkout, use the same release options for both directories, then add
only exchange to the second command. This example keeps the existing CI batch
option and stages v2 in both bundles to isolate the exchange difference. Use
an unset v2 option as well to reproduce the original default CI profile.

```bash
python -B -m tools.gateway_release_bundle --output "$BUNDLE_WITHOUT_EXCHANGE" \
  --workflow-path .github/workflows/ci.yml --run-id "$RUN_ID" \
  --include-analysis-batch-start --include-row-model-v2
python -B -m tools.gateway_release_bundle --output "$BUNDLE_WITH_EXCHANGE" \
  --workflow-path .github/workflows/ci.yml --run-id "$RUN_ID" \
  --include-analysis-batch-start --include-row-model-v2 --include-row-model-exchange
python -B -m tools.gateway_release_bundle verify-exchange "$BUNDLE_WITH_EXCHANGE" \
  --expected-bundle-sha256 "$TRUSTED_BUNDLE_SHA256" > "$EXCHANGE_INVENTORY"
```

The generator checks the staged files before replacing the output. For task 67,
run `verify-exchange` with the trusted source checkout for the artifact and the
`bundleSha256` from release provenance obtained separately from the directory
being checked. It checks the on-disk hashes, manifest and placeholders, then
matches the private v2 and exchange resources and RAW binding against the local
route family. It rejects competing routes whose methods and `uri` or `uris`
overlap an exchange or RAW binding, including trailing wildcards. Omitted
methods match all methods. A different host cannot rule out a conflict while
the private host is an installation placeholder.
The expected digest binds the complete `bundle.json`. The offline
report does not authenticate the CI run or establish installed readiness.

The JSON inventory lists the 8 deliveries, 8 lookups, 2 GETs and any selected
periodic POSTs sorted by route ID, plus a separate `raw` entry with its negotiated header. It includes the source
commit, digests of the bundle, manifest and resource list, and a digest for each
listed resource. `exchangeSha256` is SHA-256 over the canonical Gateway JSON of
the object containing `routes` and `raw`. The per-resource digest uses the full
canonical `{kind,id,body}`. All digests are lowercase hex. The inventory is written
to stdout, outside the existing three-file archive format.

| Method and path under `/api/internal/v1/` | Caller | Scope |
|---|---|---|
| POST `{recipient}/row-model/onboarding/withdrawals` | Onboarding | `ouf.{recipient}.onboarding.withdrawals.write` |
| POST `{recipient}/row-model/{producer}/decisions` | Onboarding or Authorization per URI | `ouf.{recipient}.{producer}.decisions.write` |
| POST `udp/lot-control/ONBOARDING/install` | Onboarding | `ouf.udp.lot.onboarding.install` |
| POST `udp/lot-control/AUTHORIZATION/decision` | Authorization | `ouf.udp.lot.authorization.decision` |
| GET `{producer}/ingestion-decision?scopeHash={hash}` | Ingestion | `ouf.{producer}.ingestion-decision.read` |
| POST `lake/objects` | Ingestion | `datalake.write` |

Recipients are `ingestion` and `udp`. Producers are `onboarding` and
`authorization`. The two GETs terminate at the Onboarding service under
different paths and scopes. Use one lowercase 64-hex scopeHash. The eight
control POSTs each have a POST `/lookup` with the original caller, target,
scope and Idempotency-Key equal to eventId. Forward only the original bytes.
Lookup fields are eventId, tenant, sourceId and bodyHash. The producer must
verify the authenticated response against the original request before any
resend. An ambiguous result remains paused. Only exact ABSENT and current
authority permit replay. A stale positive stays superseded. No retries here.

Control requests allow 64 KiB, install 2 MiB and lookup 4096 bytes. The
`ouf-owner-response-limit` label records the owner's bound (4096 for control
and lookup, 2 MiB for CSV evidence). Owners enforce response size before
success. Require 413 for a read above 1 MiB. The proxy preserves ACK, ABSENT,
429 and Retry-After. It never truncates the entity to claim success.

Configure inbound workload mTLS on the private host. Dual routes require
`ssl_client_verify=SUCCESS` and a unique SHA-256 pin of the DER leaf from
`ssl_client_raw_cert`. Bind `gateway.rowModel.clientCertSha256.{role}` to
`iam.workloadClients.{role}` for onboarding, semantic, ingestion, udp and mcp
(client key mcpServer). Exchange also needs authorization. Use lowercase
hexadecimal, distinct clients and distinct pins. Drain before rotating the
single pin per role. Validate upstream TLS separately. The certificate must
match the same azp or client_id authenticated by OIDC. If both occur they
must agree. Source operations require tenant_id and source_id, including
opaque selectors. The owner resolves the reference and checks tenant, source,
run and current grant before use. Delegated calls retain the signed HUMAN
context and native owner authorization. Catalog and catalog invalidation
are tenant-wide.

Before retry the trusted Semantic GET issues `__Host-OUF-SEM-XSRF`.
Set `gateway.rowModel.semanticOriginUrl` to its exact HTTPS origin without
a path. The POST requires that Origin, a scoped HUMAN bearer and a single
matching `X-XSRF-TOKEN`. Reject `X-CSRF-TOKEN`, repeated headers, mismatches
and duplicate cookies. Only the XSRF cookie is forwarded. Any front-end
session stays at the front end. Semantic verifies the pair, tenant and
exhausted event, and owns the new finite budget and audit. Only a UUID
eventId and a nonblank reason of 1-512 characters within 8192 bytes are
admitted. The GET is outside the 43 routes. Onboarding THS remains separate.

The dual profile caps `csv-evidence` and `catalog-changed` at 65536 request bytes.
Other nonempty SERVICE POSTs allow 2 MiB. CODELIST keeps ten fields, with PAIR
descriptions in values and the attested relationship outside the command.
Compatibility consumers validate the native candidate, frozen configuration and
proofs and issue separate attestations. The Gateway checks explicit tenant and
source consistency and preserves the candidate bytes. Preflight requires
exactly publication, mapping and evidence without attestations. SCHEMA
requires the THS version and configuration hash. CSV uses the native decision
ID and hash without version. Install requires both distinct consumer proofs,
plus asset for CSV. Native validation and INSTALLED remain owner evidence. Only Ingestion can resolve
the full archive. The distinct lookup binds the lot and outcome hash to a field,
distinct reference and hash, criterion and period. The owners enforce the current
grants, coverage, proof availability and authorization to disclose values.

Each publication or mapping resolver query carries only the opaque `bundleRef`. The feed requires
`sourceId`, UUID `ingestionRunId`, integer `after` starting at 0 and `limit` from
1 to 200 once each. The two higher priority private GET selectors preserve the
source or API handoff ID (`api:` plus 64 lowercase hex digits) without query
overrides. UDP resolves the original source and run before returning conclusions.
Restrict legacy ingress at deployment too. Onboarding resolves
the authorized frozen CSV snapshot and denies SCHEMA. Each receiver checks source
and run grants, current pins, native payloads and idempotency before effect. The
Gateway requires one `Idempotency-Key` per handoff and a closed `payload.lotOccurrence`.
It preserves the original lot bytes and key. UDP binds the key, item, payload hash,
RAW proof and receipt durably. Outcome POSTs use outcomeHash as the key.
API handoffs use handoffId. Only CSV carries X-OUF-File-Hash and a
`handoff:` key with a 64-hex technical suffix. The owner must recompute the
technical key and verify the whole file. Exchange binds the existing RAW
route to the private host and HTTPS upstream, with the original 10 MiB
encoded limit. Only RAW may negotiate X-OUF-Lake-Receipt with value
`ouf.raw-receipt.v2`. Without it the owner returns the historical three fields.
Require pack and segment proof for COMPACTED at the owner. A lost ACK never triggers an automatic resend here.

`tests/test_row_model_v2_gateway.py` checks the 51 pinned JSON fingerprints before
exercising the generated release with Lua and simulated owners. The offline checks
do not qualify live IAM, APISIX schema handling, mTLS, CSRF, effective response size,
durable owner state or latency. Drain or isolate pending work before removing the
optional routes through approved Deploy. Keep the previous profile for v1.

## PET 1.5 traceability (D-082)

| Gateway responsibility, sections referenced at lines 25 and 1203 | Implementation | Offline evidence in `tests/test_row_model_gateway.py` |
|---|---|---|
| Signed HUMAN context and closed plan | `issue_analysis_batch_start.lua`, `analysis_batch_protocol.py` | Disabled, partial, mixed, duplicate, non-integer, wrong actor and altered proof cases |
| M8 mandate and owner evidence | `analysis_batch_mandate.py`, `analysis_batch_service.py` | In-memory HTTP handler, pinned peer simulation, issue, three-hour clock advance, restart, replay, cancellation, revocation, denied dispatch and historical CSV/XLSX |
| Private mediation | `release_family_row_model.py`, `screen_row_model.lua`, `admit_row_model_service.lua`, existing source API receipt | Generated bundle, Lua execution, tampered delegation, tenant and client denials, revisions 1 through 3 with catalog, hashes and four deferred obligations |
| Authenticated SCHEMA transport | Existing `source_api_adapter.py` | Two SCHEMA responses, exact bytes, fixed native READY pin, different projection hashes and denied altered request |

The tests use synthetic peers and the shared [contract](../contracts/ouf.row-model.v1/CONTRATTO.md). They do not establish live APISIX, IAM, certificate, owner persistence or end-to-end outage behavior. No ITEMS call or run belongs to this flow.

For task 56, run `python -B -m pytest -p no:cacheprovider tests/test_row_model_periodic.py`.
The [synthetic C8 fixture](../tests/fixtures/row-model-periodic.json) supplies
30 independent expected digests. The suite checks private routing, caller and
certificate swaps, exact scopes and nested identity (PET-gateway-005),
original requests and zero proxy retries (PET-gateway-043), and rejection of
HUMAN credentials on scheduler routes (PET-gateway-047). The offline proxy
fixture dispatches the grant POST and both GETs through the packaged Lua
to synthetic peers. It compares status and bytes, then checks the two replies
against the grant on the consumer side. Set
`OUF_APISIX_LIVE_TEST=1` with the local APISIX test image to include the
two isolated routing cases. They use no network outside container loopback
and check denial without upstream trust and absence on a second host.
They cannot establish authenticated success. Supply the actual run ID,
candidate digest and exercise results to the matrix coordinator before
claiming qualification.

| PET ID | CI or offline evidence | Exercise or operational evidence still needed |
|---|---|---|
| PET-gateway-005 | `python -B -m pytest -p no:cacheprovider tests/test_row_model_packaging.py tests/test_row_model_qualification.py tests/test_row_model_probe.py` checks packaged private bindings, synthetic certificate and client denials, and mTLS loopback. | Positive control and denied client on the installed APISIX profile. Verify certificate pins, current IAM and owner authorization with 56 and 67. |
| PET-gateway-043 | `python -B -m pytest -p no:cacheprovider tests/test_mcp_dispatch.py -k retry_after` checks Problem Details, `Retry-After` and one dispatch. `tests/test_row_model_probe.py` covers the loopback transport with no retry. | Observe the 429 and count calls on the composed exchange path. |
| PET-gateway-047 | `python -B -m pytest -p no:cacheprovider tests/test_row_model_v2_gateway.py tests/test_row_model_probe.py` exercises synthetic HUMAN, origin and XSRF denials. | Capture the THS exercise with a real front-end session, the Semantic owner checks and HUMAN-only decisions. |
