# Private API schema discovery

The Gateway signs the HUMAN start and mediates calls between owners. MCP must obtain an active mandate for its batch before projecting a new, eligible practice. MCP checks mandate state, expiration, version, policy epoch and revocation. Each owner rechecks current authority and source policy. Only THS can promote a candidate. The Gateway neither approves a model nor starts ingestion.

## Configuration register (D-065)

| Setting | Default and use |
|---|---|
| `OUF_GATEWAY_INCLUDE_ROW_MODEL` | Unset. Only the literal `true` passes `--include-row-model` to the release generator. |
| `--include-row-model` | Off. The bundle adds seven private routes and enables the signed start on authenticated MCP ingress. The standalone execute materializer supports the ingress portion with `--analysis-start-key-env`. Fetch and D-109 conversation have independent release flags. |
| `rowModelEnabled` | Optional boolean, false in the absence of a setting in `ouf.analysis.batch.installation.v2`. Controls new starts and fresh issue proofs. |
| `gateway.rowModel.catalogMethod` | The v1-only installation selects GET or POST. Use POST with an empty body for Semantic. The dual profile fixes POST. |
| `gateway.rateLimits.rowModel.count`, `gateway.rateLimits.rowModel.timeWindowSeconds` | Required installation integers for the independent limit on each private route. |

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
`--include-row-model-v2`. The joint contract specifies no Gateway flag. This release
option stages the seven private routes above and the ten below. It leaves the signed
start and listener switches independent. Keep the owner flags off until the complete
profile has been qualified. There is no public MCP manifest change, automatic run,
ITEMS request, database migration or Gateway retry queue.

| Method and path | Admitted caller | Required scope |
|---|---|---|
| POST `/api/internal/v1/semantic/row-model/codelist` | Onboarding | `ouf.semantic.row-model.assess` |
| POST `/api/internal/v2/onboarding/row-model/csv-evidence` | Semantic | `ouf.onboarding.row-model.evidence.read` |
| POST `/api/internal/v2/onboarding/row-model/reconcile` | MCP with HUMAN delegation | `ouf.source.api.read` plus original `ouf.source.api.prepare` |
| POST `/trusted-human/v1/semantic/row-model/catalog-changed/retry` | HUMAN | `ouf.semantic.row-model.retry` |
| GET `/api/onboarding/v1/runtime/publications/resolve` | Ingestion or UDP | `ouf.onboarding.configuration.read` |
| GET `/api/internal/v1/onboarding/mapping-bundles/resolve` | Ingestion or UDP | `ouf.onboarding.configuration.read` |
| POST `/api/internal/v1/onboarding/lot-outcomes` | Ingestion | `ouf.onboarding.lot-outcome.write` |
| POST `/api/internal/v1/udp/lot-outcomes` | Ingestion | `ouf.udp.lot-outcome.write` |
| POST `/api/internal/v1/udp/lot-handoffs` | Ingestion | `udp.candidate.write` |
| GET `/api/internal/v1/handoff-outcomes` | Ingestion | `udp.candidate.write` |

The dual profile fixes `/catalog` to POST with an empty body. It accepts both model
versions on `/assess`, `/attest` and `/read`. Only the v2 read branch admits the
contract's table references. Onboarding checks the version pinned at opening. The
existing private MCP envelope is limited to 65536 bytes. The exact path, capability
and bytes are bound by the Source API receipt. PROJECT reconciliation uses the model
UUID. PROPOSE uses the original command key. The intent hash in Arguments is distinct
from the envelope and receipt digests. MCP must remain paused on UNKNOWN or PENDING.
Onboarding owns the durable index and checks the original grant on each lookup.

On the dedicated private host, configure inbound mTLS for workloads. The guard
requires NGINX `ssl_client_verify=SUCCESS` in addition to verified upstream TLS.
Provide distinct `iam.workloadClients.ingestion` and `iam.workloadClients.udp`
alongside the three existing client identities. Include UDP in the upstream trust
profile. The HUMAN retry uses a scoped HUMAN bearer and forwards the session cookie,
origin, referer and `X-CSRF-TOKEN` to Semantic. Semantic must bind the CSRF proof to
the session, authorize the operator, and persist the new finite budget for that event.
Confirm this header/session convention before enabling. The request ceiling follows
the existing 65536-byte THS profile. SERVICE POSTs retain the 2 MiB limit.

The resolver query carries only `bundleRef`. The feed requires `sourceId`,
`ingestionRunId`, `after` and `limit` once each. Keep legacy publication and handoff
routes separate. Restrict legacy ingress at deployment too. Onboarding resolves
the authorized frozen CSV snapshot and denies SCHEMA. Each receiver checks source
and run grants, current pins, native payloads and idempotency before effect. The
Gateway preserves the original lot bytes and handoff idempotency key. A lost ACK
never triggers an automatic resend here.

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
