# Private API schema discovery

The Gateway signs the HUMAN start and mediates calls between owners. MCP must obtain an active mandate for its batch before projecting a new, eligible practice. MCP checks mandate state, expiration, version, policy epoch and revocation. Each owner rechecks current authority and source policy. Only THS can promote a candidate. The Gateway neither approves a model nor starts ingestion.

## Configuration register (D-065)

| Setting | Default and use |
|---|---|
| `OUF_GATEWAY_INCLUDE_ROW_MODEL` | Unset. Only the literal `true` passes `--include-row-model` to the release generator. |
| `--include-row-model` | Off. The bundle adds seven private routes and enables the signed start on authenticated MCP ingress. The standalone execute materializer supports the ingress portion with `--analysis-start-key-env`. Fetch and D-109 conversation have independent release flags. |
| `rowModelEnabled` | Optional boolean, false in the absence of a setting in `ouf.analysis.batch.installation.v2`. Controls new starts and fresh issue proofs. |
| `gateway.rowModel.catalogMethod` | No default. Project one method agreed with Semantic. The service guard accepts GET or POST. The offline fixture exercises GET. |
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

## PET 1.5 traceability (D-082)

| Gateway responsibility, sections referenced at lines 25 and 1203 | Implementation | Offline evidence in `tests/test_row_model_gateway.py` |
|---|---|---|
| Signed HUMAN context and closed plan | `issue_analysis_batch_start.lua`, `analysis_batch_protocol.py` | Disabled, partial, mixed, duplicate, non-integer, wrong actor and altered proof cases |
| M8 mandate and owner evidence | `analysis_batch_mandate.py`, `analysis_batch_service.py` | In-memory HTTP handler, pinned peer simulation, issue, three-hour clock advance, restart, replay, cancellation, revocation, denied dispatch and historical CSV/XLSX |
| Private mediation | `release_family_row_model.py`, `screen_row_model.lua`, `admit_row_model_service.lua`, existing source API receipt | Generated bundle, Lua execution, tampered delegation, tenant and client denials, revisions 1 through 3 with catalog, hashes and four deferred obligations |
| Authenticated SCHEMA transport | Existing `source_api_adapter.py` | Two SCHEMA responses, exact bytes, fixed native READY pin, different projection hashes and denied altered request |

The tests use synthetic peers and the shared [contract](../contracts/ouf.row-model.v1/CONTRATTO.md). They do not establish live APISIX, IAM, certificate, owner persistence or end-to-end outage behavior. No ITEMS call or run belongs to this flow.
