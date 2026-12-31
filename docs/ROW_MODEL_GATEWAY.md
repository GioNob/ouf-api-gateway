# Private API and CSV discovery

The Gateway signs the HUMAN start and mediates calls between owners. MCP must obtain an active mandate for its batch before projecting a new, eligible practice. MCP checks mandate state, expiration, version, policy epoch and revocation. Each owner rechecks current authority and source policy. Only THS can promote a candidate. The Gateway neither approves a model nor starts ingestion.

The [codelist exchange](CODELIST_GATEWAY.md) uses the private exchange host and the existing exchange release option.

## Configuration register (D-065)

| Setting | Default and use |
|---|---|
| `publishedData` | Boolean, default false. Only literal `true` in CI variable `OUF_GATEWAY_INCLUDE_PUBLISHED_DATA` passes `--publishedData`. Regenerate and publish the bundle to change the routes. Enables the published-data session and HUMAN read. With private exchange enabled it also adds both visibility POSTs. Independent of CSV start flags. |
| `OUF_GATEWAY_INCLUDE_ROW_MODEL` | Unset. Only the literal `true` passes `--include-row-model` to the release generator. |
| `OUF_GATEWAY_INCLUDE_ROW_MODEL_V2` | Unset. Literal `true` adds `--include-row-model-v2` for dual private mediation and CSV column access. Requires the site's `iam.thsClientId`. It grants no start authority. |
| `--include-row-model` | Off. The bundle adds seven private routes and enables the signed start on authenticated MCP ingress. The standalone execute materializer supports the ingress portion with `--analysis-start-key-env`. Fetch and D-109 conversation have independent release flags. |
| `rowModelEnabled` | Optional boolean, false in the absence of a setting in `ouf.analysis.batch.installation.v2`. Controls new starts and fresh issue proofs. |
| `rowModelV2Enabled` | Optional listener boolean, false by default. Both listener flags and both row-model bundle flags are needed for a new six-operation table mandate. |
| `gateway.rowModel.catalogMethod` | The v1-only installation selects GET or POST. Use POST with an empty body for Semantic. The dual profile fixes POST. |
| `gateway.rowModel.exchangeHost` | Required for v2, including profiles without the optional exchange routes. Dedicated private hostname for the row-model handoff point read. No default. |
| `gateway.rateLimits.rowModel.count`, `gateway.rateLimits.rowModel.timeWindowSeconds` | Required installation integers for the independent limit on each private route. |

Use the existing installation's internal source host, issuer, audience, OIDC discovery, workload clients, independent signing key references and owner service bindings and ports. Require three distinct client identities from `iam.workloadClients.onboarding`, `iam.workloadClients.semantic` and `iam.workloadClients.mcpServer`. Restrict access to the private data plane. Use the verified HTTPS upstream profile from [source API mediation](SOURCE_API_ADAPTER.md) with trust covering both owners and matching service names. The guard requires the NGINX TLS verification marker. Never derive it from a client header.

Keep the flags off until the owner contracts, service scopes, TLS, per-source eligibility and IAM grants are qualified. To withdraw, disable new starts and remove the private routes through the installed release process. Retain the listener and valid verification keys for reconciliation, revocation and expiry of existing mandates. No database migration or new job store is involved.

## Published data (ouf.published-data.v1)

Under `/trusted-human/published-data/`, GET matches the root, `review.js`,
`review.css`, `api/rows`, `api/visibility?practice={id}` and `api/publications`.
A separate POST route matches only `api/visibility`, `api/visibility/decide`,
`api/visibility/confirm`, `api/visibility/seen` and `api/withdraw` with a 262144-byte body ceiling.
Both preserve cookies and XSRF and strip Authorization and X-OUF headers.
Onboarding validates the command, session and XSRF and deduplicates by
`commandId`. For the published rows read, Onboarding checks
the session, resolves the practice version and supplies the person's bearer
token to POST `/api/udp/v1/objects/published`. The Gateway checks OIDC,
audience, HUMAN and `urban.object.search`. UDP rechecks visibility on every
page. Only enable after both owner flags and installation log redaction are
qualified. Disable both owners and withdraw the three routes and both private visibility routes if enabled to roll back.

GET rejects declared bodies and transfer encoding with a 1 KiB transport
ceiling. The HUMAN UDP POST accepts a closed JSON selector up to 64 KiB, page size 1–100
(default 50). All three routes use no-store, zero upstream retries and a 4 MiB
in-memory response limit per request. Above the limit the filter emits no
body, including for chunked responses. Headers have already been sent so
callers must reject empty responses even with status 200. Preserve upstream
Retry-After. No route logger or cache is installed. Exclude query strings,
credentials and bodies from installation access logs and tracing.

Offline evidence in `tests/test_published_data.py` covers the original bundle
digests, CSV profile, selectors, request schema and Lua guards. Live APISIX,
global logging, OIDC and owner integration require separate qualification.
There is no Gateway database operation or migration for this read.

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

## CSV table discovery

Enable both row-model release flags and both listener flags together for CSV mandates.
Use the v2 private host for the seven CSV extensions and the dual routes. Do not send legacy calls to this host.
The existing public manifest and the historical dispatch schemas remain unchanged.

On the M8 listener a signed HUMAN start needs `ouf.managed-source.preview` and
`tableDiscoveryVersion=1` for `table:0`. Only the dual signer sets `tableMandate` on a fresh proof.
The listener carries this marker into the opaque binding. A historical proof
cannot acquire new rights during a rollout. Existing compact D-129 bindings retain their four operations.
Authorization stores the discriminator and returns it in mandate views. A mismatch
blocks forwarding. The listener rechecks MCP work and current Authorization admission
on every dispatch. It never keeps a HUMAN bearer for a worker.

| M8 operation | Class | Required HUMAN scope |
|---|---|---|
| `semantic.search.batch` | READ | `ouf.semantic.search` |
| `semantic.discovery.request` | COMMAND | `ouf.semantic.discovery` |
| `semantic.discovery.status`, `semantic.discovery.candidates` | READ | `ouf.semantic.discovery` |
| `semantic.discovery.row-classes` | READ | `ouf.semantic.discovery` |
| `semantic.discovery.assess` | COMMAND | `ouf.semantic.discovery` |

For assessment, MCP sends `tableContext` alongside `arguments`. The signed owner
envelope uses `TableContext` alongside `Arguments`. Only the latter enters
`argumentsHash`. The receipt covers the entire outgoing envelope. The interactive
adoption command carries `assessRef`, `analysisId` and `commandKey`, with the profile
digest, catalog hash and row class in `TableContext`. Only status and candidates
require the prior asynchronous job binding.

Create binds the asset and unit before mapping. The owner resolves the profile
against the token tenant, practice, active version and current rights. The CSV branch of
`/api/internal/v2/onboarding/row-model/propose` requires
`ouf.managed-source.onboarding.review.prepare`, a matching HUMAN delegation and a
certificate-bound workload. It admits a 2 MiB execute envelope with six arguments.
The canonical v2 basis excludes result and requires a CSV unit at `table:0`.
Only column names under `projection.columns` and `observed.columns` are dynamic keys.
The Gateway still scans their values for credentials.

CSV `read` and `reconcile` require `ouf.managed-source.onboarding.read`. Their
request envelopes fit 64 KiB. Both declare at most 2 MiB for the full result.
The read identifies the practice and frozen unit. Reconciliation carries only
`batchId`, `analysisId`, `operation=PROPOSE`, `commandKey` and `requestHash`.
Onboarding resolves that pair to the authorized practice, then matches the
persisted revision by the same key and H(proposal arguments). The API branch
keeps the original rights and result ceilings of 1 MiB and 64 KiB respectively.

By default both GETs require the exact query `profileId=<lowercase UUID>&profileVersion=<positive int32>`
in that order, with no escapes, duplicate parameters or leading zeroes. Semantic
can read only the technical pin. MCP supplies `X-OUF-Delegation` for both reads.
The Gateway verifies the HUMAN proof for the tenant and pin scope, strips
incoming receipts and forwards the service bearer plus its own
`X-OUF-Source-Api-Receipt` using the existing `ouf-source-api-owner-v1` domain.
The signed method is `GET`, `path` includes the literal question mark and raw
query, and `bodyHash` is the SHA-256 hex digest of the empty body. There is no
idempotency key. Onboarding must verify this exact target and current holder.
Onboarding bounds the frozen document at 2 MiB. MCP checks its hash against
the closed pin. Onboarding requests up to 512 distinct release IRIs in UTF-16
order on `terms`. Semantic resolves the whole list or returns 422
`SEM_TERM_NOT_IN_RELEASE`. No partial list is synthesized by the Gateway.

Use one exact SERVICE scope per call between Onboarding and Semantic. Omit
`Idempotency-Key` on these exchanges, on private GETs and on compatibility checks.
Catalog takes zero bytes. Keep release, profile and callback deduplication at the owners.
Offline coverage is in `tests/test_csv_discovery_gateway.py`.

## Wave 2 private release

`OUF_GATEWAY_INCLUDE_ROW_MODEL_V2` is unset by default. Only literal `true` adds
`--include-row-model-v2`. This release option stages the seven private routes above
and the twenty-four below. It leaves the signed
start and listener switches independent. Keep the owner flags off until the complete
profile has been qualified. There is no public MCP manifest change, automatic run,
ITEMS request, database migration or Gateway retry queue.

Set `gateway.values["iam.thsClientId"]` in the executor's private
`/opt/ouf-a2/profile.json` to the THS IAM client ID. The shared CI artifact
contains the installation placeholder. See the [site validation command](GATEWAY_RELEASE_BUNDLE.md#client-ths-per-laccesso-alle-colonne-csv)
for the identifier syntax and `--check-site-profile`.

| Method and path | Admitted caller | Required scope |
|---|---|---|
| GET `/api/internal/v2/onboarding/row-model/pin` | MCP with HUMAN delegation or Semantic | `ouf.onboarding.row-model.pin.read` |
| GET `/api/internal/v2/onboarding/row-model/source` | MCP with HUMAN delegation | `ouf.onboarding.row-model.pin.read` |
| POST `/api/internal/v1/semantic/row-model/terms` | Onboarding | `ouf.semantic.row-model.read` |
| POST `/internal/capabilities/v1/execute/semantic/discovery/assess` | MCP with HUMAN delegation | `ouf.semantic.discovery` |
| POST `/internal/capabilities/v1/execute/managed.file/create` | MCP with HUMAN delegation | `ouf.managed-source.onboarding.create` |
| POST `/internal/capabilities/v1/execute/semantic/discovery/adopt` | MCP with HUMAN delegation | `ouf.semantic.discovery` |
| POST `/internal/capabilities/v1/execute/semantic/get` | MCP with HUMAN delegation | `ouf.semantic.consultation.read` |
| POST `/api/internal/v1/semantic/row-model/codelist` | Onboarding | `ouf.semantic.row-model.assess` |
| POST `/api/internal/v2/onboarding/row-model/csv-evidence` | Semantic | `ouf.onboarding.row-model.evidence.read` |
| POST `/api/internal/v2/onboarding/row-model/meaning-metadata/current` | Semantic service only, with [external discovery V2](CSV_EXTERNAL_DISCOVERY_V2.md) | `ouf.onboarding.row-model.evidence.read` |
| POST `/api/internal/v2/semantic/csv-discovery/proof` | Onboarding service only, with external discovery V2 | `ouf.semantic.row-model.read` |
| POST `/api/semantic/v1/proposal-commands/adopt` | HUMAN via the THS client, with external discovery V2 | `ouf.semantic.discovery` |
| POST `/api/internal/v2/onboarding/row-model/reconcile` | MCP with HUMAN delegation | API requires `ouf.source.api.read` plus `ouf.source.api.prepare`. CSV requires `ouf.managed-source.onboarding.read` |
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

Only the private `row-model-get` route signs the CSV verification receipt with
`purpose=semantic-row-model-read-owner`. It requires `ouf.semantic.consultation.read`.
Ordinary `mcp-semantic-get` keeps `purpose=semantic-read-owner`, including when v2 is enabled.
Both use the same receipt fields, Semantic read key and HMAC domain
`ouf-semantic-read-owner-v1.`. Semantic distinguishes the two on
`/api/internal/v1/semantic/consultation/get` by the signed purpose, independently of TLS.

Provision `gateway.rowModel.exchangeHost` as an exact lowercase private hostname
distinct from `gateway.sourceApi.internalHost` and every historical R2B ingress.
Route only the row-model point read above to this host. Both readers accept the
same GET with an `api:` ID. R2B retains its original selector on historical
hosts and excludes the exchange host whenever v2 is present. Invalid selectors
there cannot fall through to R2B. If the two configured hosts coincide, both
point reads are blocked on that host. Keep the other channels on their existing
hosts. Restrict the exchange listener to its own host and verify client mTLS.

The dual profile fixes `/catalog` to POST with an empty body. It accepts both model
versions on `/assess`, `/attest` and `/read`. Only the v2 read branch admits the
contract's table references. Onboarding checks the version pinned at opening. The
API proposal envelope is limited to 65536 bytes. The exact path, capability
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

The [48-channel matrix](../tests/fixtures/row-model-exchange.json) covers the 24
original dual routes, 18 exchange routes, two optional visibility routes, the **existing** lake write and three optional
[open data channels](OPEN_DATA_GATEWAY.md).
The seven discovery additions bring v2 to 31 routes. Exchange adds the
18 original channels and nine CSV publication and execution routes for
58 row-model routes (60 with `--publishedData`, 63 with both `--publishedData` and `--open-data`), plus the existing lake write and file read. The generator
rejects `--include-row-model-exchange` without `--include-row-model-v2`.
Both are off by default. Exchange also binds two internal routes on
`gateway.publicApiHost` for existing service clients. It adds no start
signature, callback or IAM grant. The release workflow still needs a separate packaging
switch. Keep the profile closed until the installed artifact is verified.

| Method and path under `/api/internal/v1/` | Caller | Scope |
|---|---|---|
| POST `udp/row-model/onboarding/open-data` and `udp/row-model/onboarding/open-data/lookup` | Onboarding | `ouf.udp.onboarding.open-data.write` |
| POST `semantic/row-model/families` | Onboarding | `ouf.semantic.row-model.read` |
| POST `udp/row-model/onboarding/visibility` and `udp/row-model/onboarding/visibility/lookup` | Onboarding | `ouf.udp.onboarding.visibility.write` |
| POST `{recipient}/row-model/onboarding/withdrawals` | Onboarding | `ouf.{recipient}.onboarding.withdrawals.write` |
| POST `{recipient}/row-model/{producer}/decisions` | Onboarding or Authorization per URI | `ouf.{recipient}.{producer}.decisions.write` |
| POST `udp/lot-control/ONBOARDING/install` | Onboarding | `ouf.udp.lot.onboarding.install` |
| POST `udp/lot-control/AUTHORIZATION/decision` | Authorization | `ouf.udp.lot.authorization.decision` |
| GET `{producer}/ingestion-decision?scopeHash={hash}` | Ingestion | `ouf.{producer}.ingestion-decision.read` |
| POST `lake/objects` | Ingestion | `datalake.write` |
| POST `ingestion/lot-preflights` | Onboarding | `ouf.ingestion.lot-preflight.write` |
| POST `udp/mapping-compatibility/installed/{producer}` | ONBOARDING or AUTHORIZATION | `ouf.udp.lot.{producer}.installed.read` |
| POST `udp/lot-head/{reader}` | ONBOARDING, AUTHORIZATION or INGESTION | `ouf.udp.lot.{reader}.head.read` |
| POST `ingestion/operations/quarantines` | Onboarding | `ouf.ingestion.onboarding.quarantines.read` |
| POST `udp/lot-quarantine/ONBOARDING` | Onboarding | `ouf.udp.lot.onboarding.quarantine.read` |
| POST `onboarding/lot-grants` | Ingestion | `ouf.onboarding.lot-grant.request` |

Use uppercase roles in the UDP read paths and lowercase roles in scopes.
For reminders, Onboarding sends only `{"sourceId":"source-a"}` to Ingestion
and the exact lot-head query to UDP. Use the private host, mTLS, the service
bearer and application/json. In both cases the owner, Gateway and caller
budgets are 10, 15 and 20 seconds. Preserve Retry-After on temporary
unavailability and resume the read without treating it as an empty result.
Those reads have a 4096-byte limit and forbid Idempotency-Key. The two
writes allow 65536 bytes and require the canonical SHA-256 of the whole
request as Idempotency-Key. The CSV grant request contains publicationId,
lot, base and commandHash. The latter hashes the object containing only lot.
Retain the original bytes and key for reconciliation at the owner. Never
infer visibility from an installation ACK. Provision a distinct fetch scope.

Recipients are `ingestion` and `udp`. Producers are `onboarding` and
`authorization`. The two GETs terminate at the Onboarding service under
different paths and scopes. Use one lowercase 64-hex scopeHash. The eight original
control POSTs each have a POST `/lookup` with the original caller, target,
scope and Idempotency-Key equal to eventId. Forward only the original bytes.
Lookup fields are eventId, tenant, sourceId and bodyHash. The producer must
verify the authenticated response against the original request before any
resend. An ambiguous result remains paused. Only exact ABSENT and current
authority permit replay. A stale positive stays superseded. No retries here.

Visibility uses the same eventId key and forbids query strings on both POSTs.
Its lookup also requires bundleRef. The event and both owner responses allow
262144 bytes. Lookup requests allow 4096 bytes. UDP owns state hashes and
current visibility, including after a duplicate event. There is no Ingestion route.

Other control requests allow 64 KiB, install 2 MiB and lookup 4096 bytes. The
`ouf-owner-response-limit` label records the owner's bound (4096 for other controls
and their lookups, 2 MiB for CSV evidence). Owners enforce response size before
success. Require 413 for a read above 1 MiB. The proxy preserves ACK, ABSENT,
429 and Retry-After. It never truncates the entity to claim success.

Configure inbound workload mTLS on both private hosts. Dual routes require
`ssl_client_verify=SUCCESS` and a unique SHA-256 pin of the DER leaf from
`ssl_client_raw_cert`. Bind `gateway.rowModel.clientCertSha256.{role}` to
`iam.workloadClients.{role}` for onboarding, semantic, ingestion, udp and mcp
(client key mcpServer). Exchange also needs authorization. Use lowercase
hexadecimal, distinct clients and distinct pins. Drain before rotating the
single pin per role. Validate upstream TLS separately. The certificate must
match the same azp or client_id authenticated by OIDC. If both occur they
must agree. Every v2 SERVICE call requires `tenant_id` and one exact scope.
API sources still require `source_id`, including for opaque selectors.
The optional CSV execution branch below requires a separate owner decision. Catalog, terms and catalog invalidation are tenant-wide.

Under D-147 a workload may omit `source_id` on private CSV draft operations. This covers the table execute bindings, CSV propose/read/reconcile,
pin, source, CSV evidence, counted codelist and v2 CSV assess/attest with
`table:0`. The Gateway checks a supplied claim wherever the request identifies
the source. Counts are necessary for CSV codelist but cannot establish mode.
Semantic must resolve the current CSV pin before accepting a claimless call.
Onboarding and Semantic enforce the live THS rule and any specific DENY on
the resolved source before protected reads or effects. Missing authority or
rule denies access. Neither the service token nor the receipt grants access
on its own.

Before retry the trusted Semantic GET issues `__Host-OUF-SEM-XSRF`.
Set `gateway.rowModel.semanticOriginUrl` to its exact HTTPS origin without
a path. The POST requires that Origin, a scoped HUMAN bearer and a single
matching `X-XSRF-TOKEN`. Reject `X-CSRF-TOKEN`, repeated headers, mismatches
and duplicate cookies. Only the XSRF cookie is forwarded. Any front-end
session stays at the front end. Semantic verifies the pair, tenant and
exhausted event, and owns the new finite budget and audit. Only a UUID
eventId and a nonblank reason of 1-512 characters within 8192 bytes are
admitted. The GET is outside the private exchange. Onboarding THS remains separate.

The dual profile caps `csv-evidence` and `catalog-changed` at 65536 request bytes.
Other nonempty SERVICE POSTs allow 2 MiB. CODELIST keeps ten fields, with PAIR
descriptions in values and the attested relationship outside the command.
Compatibility consumers validate the native candidate, frozen configuration and
proofs and issue separate attestations. The Gateway checks explicit tenant and
source consistency and preserves the candidate bytes. CHECK and INSTALL
bind the semantic source type, single object type and native projection key
to the scope type. Schema and authority policy references must agree. Each
materialization property must include the scope source in its authority
order. Column names and values remain opaque to these checks. CHECK requires
publication, mapping and evidence without attestations. CSV also requires
asset with fileHash, unitProfileRef and parallel rowHashes and rowGroups
arrays. INSTALL repeats the identical asset next to the attested candidate. SCHEMA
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
`ouf.raw-receipt.v2`. This header is mandatory for technical `raw:` keys.
API and CSV share that negotiation. On RAW the object ID is opaque, including
IDs starting with `sha256:`. The CSV identity check applies at handoff and at
the owner.
Historical writes without negotiation retain the three-field receipt.
Require pack and segment proof for COMPACTED at the owner. A lost ACK never triggers an automatic resend here.

## CSV after confirmation (convention 48, pending HUMAN approval)

Only the private v2 exchange profile prepares this transport. No IAM or THS
permission is installed. Keep the profile isolated until **every** receiver
enforces the current `csv-execution-v2` rule for tenant, workload and operation.
The existing `csv-draft-v2` rule cannot authorize execution. A missing rule,
a DENY, revocation or unverified authority precludes reads and effects.
The Gateway has no local THS registry. An authenticated forward is not a
successful authorization. The recipient must pause on transient authority
failure and reconcile ambiguous effects. Proxy retries remain zero.

A valid `source_id` selects API. Missing selects OWNER only on the CSV
entries below. No retry across branches. Empty or malformed claims and
caller-supplied `X-OUF-Source-Binding` are rejected. Source IDs must be
valid UTF-8 within 4096 bytes and any tighter route limits. Unicode whitespace
and control characters are forbidden. With v2 enabled every route rejects the
reserved header before forwarding, including legacy routes without exchange.
Only the Gateway sets `X-OUF-Source-Binding: OWNER` after bearer and
certificate checks. The
recipient resolves opaque selectors (including bundleRef, scopeHash,
publicationId, file ref and run ID), verifies the source mode, current job
and authority before disclosure or effect, and compares any API claim.
No prefix, header, technical key or CSV-shaped body proves approval.

The two Onboarding confirmation POSTs accept at most 4096 bytes, no
Idempotency-Key, and use the same timeout and rate class as lot-head.
Ingestion (preflight and CHECK) and UDP (CHECK and INSTALL) can confirm
candidates. Only UDP can confirm runs. Each caller presents its own workload
identity and matching client certificate.
Candidate accepts exactly `{scope, candidateHash, evidenceHash}`. Run accepts
`{ingestionRunId, sourceId, operation}` for RAW, HANDOFF, OUTCOME or PROMOTE.
Onboarding owns the closed 200 response or uniform 403. The consumer must
verify the echoed selector, CSV mode, contract and APPROVED or ACTIVE state,
including grantHash, publicationId, lotId and bundleRef for runs. Honor
validUntil in UTC milliseconds for at most 30 seconds, bounded by the grant,
the same operation and immediate veto. No Gateway confirmation cache.
Original file access uses `?ref=object://...` and the grant capability
`ouf.object-storage.content.read`. The table gives its single OAuth scope.
Onboarding verifies tenant, file, practice, publication, grant and revocation
before storage access. RAW keeps one binding. The file binding in the table
uses the private host and client mTLS. With exchange enabled, the public API
host also accepts `GET /internal/object-storage/v1/content?ref=object://...`
from `iam.workloadClients.onboarding` alone. This preserves the F7 scope,
quota and target for profiling before a source or practice exists. Onboarding
rejects files already bound to a CSV practice. Never send Ingestion here.

The same exchange profile publishes `POST /internal/capabilities/v1/recovery`
on the public API host for the MCP service with `mcp.attempt.recover`
(64 KiB, 5 seconds, no upstream retries). It is an outcome query with a
matching correlation ID. The only tool with an owner outcome path in the
current registry is `urban.object.related_search` on UDP. Missing bindings
return 404 with `RECOVERY_BINDING_NOT_FOUND`, including the Onboarding create command. An owner contract
and implementation are still required to reconcile an uncertain opening.
The delegated row-model reconcile route covers proposals, not openings.

[Release coverage](../tests/test_csv_release_routes.py) combines the frozen
43 channels with the [additional selectors](../tests/fixtures/csv-gateway-routes.csv)
from the MCP HTTP client and installation projection, Onboarding file and
row-control clients, Semantic callbacks, Ingestion execution and publication
clients, and UDP lot and publication APIs. Keep both inventories independent
of generated output. `shared` identifies historical routes without a host
restriction. The batch listener and direct owner calls are outside APISIX.

The optional `row-model-meaning-current` selector is checked with the discovery
switch enabled in [the service tests](../tests/test_gateway_1298.py). It has
no source selector and uses the tenant of the authenticated Semantic service.
The [1302 tests](../tests/test_gateway_1302.py) cover the reverse proof read,
THS adoption and the supplementary CSV proposal on both hosts. Reconciliation
retains the original `PROPOSE` operation and its canonical request hash.
The base profile below keeps external discovery V2 off.

The [offline matrix](../tests/test_csv_source_binding.py) verifies this
inventory against the generated profile and exercises all four claim cases.
CSV denotes execution only. D-147 denotes the existing draft paths, including
counted codelists. The alternatives separated by / are individual callers
or individual scopes. MCP dispatch still requires HUMAN delegation.

<!-- source-branches -->
| Branch | Method and path | Caller | OAuth scope |
|---|---|---|---|
| D-147 | POST `/internal/capabilities/v1/execute/semantic/discovery/adopt` | mcp | `ouf.semantic.discovery` |
| API + D-147 | POST `/api/internal/v1/semantic/row-model/assess` | onboarding | `ouf.semantic.row-model.assess` |
| API + D-147 | POST `/api/internal/v2/onboarding/row-model/attest` | semantic | `ouf.onboarding.row-model.attest` |
| API + CSV | GET `/api/internal/v1/authorization/ingestion-decision` | ingestion | `ouf.authorization.ingestion-decision.read` |
| Tenant | POST `/api/internal/v1/semantic/row-model/catalog` | onboarding | `ouf.semantic.row-model.read` |
| Tenant | POST `/api/internal/v2/onboarding/row-model/catalog-changed` | semantic | `ouf.onboarding.row-model.invalidate` |
| HUMAN | POST `/trusted-human/v1/semantic/row-model/catalog-changed/retry` | human | `ouf.semantic.row-model.retry` |
| API + D-147 | POST `/api/internal/v1/semantic/row-model/codelist` | onboarding | `ouf.semantic.row-model.assess` |
| D-147 | POST `/internal/capabilities/v1/execute/managed.file/create` | mcp | `ouf.managed-source.onboarding.create` |
| D-147 | POST `/api/internal/v2/onboarding/row-model/csv-evidence` | semantic | `ouf.onboarding.row-model.evidence.read` |
| D-147 | POST `/internal/capabilities/v1/execute/semantic/discovery/assess` | mcp | `ouf.semantic.discovery` |
| API + CSV | GET `/internal/object-storage/v1/content` | ingestion / onboarding (API) | `ouf.internal.object-storage.read` |
| D-147 | POST `/internal/capabilities/v1/execute/semantic/get` | mcp | `ouf.semantic.consultation.read` |
| API | GET `/api/internal/v1/handoff-outcomes` | ingestion | `udp.candidate.write` |
| API | GET `/api/internal/v1/handoffs/{handoffId}` | ingestion | `udp.candidate.write` |
| API + CSV | POST `/api/internal/v1/ingestion/row-model/authorization/decisions` | authorization | `ouf.ingestion.authorization.decisions.write` |
| API + CSV | POST `/api/internal/v1/ingestion/row-model/authorization/decisions/lookup` | authorization | `ouf.ingestion.authorization.decisions.write` |
| API + CSV | POST `/api/internal/v1/ingestion/mapping-compatibility` | onboarding | `ouf.ingestion.mapping.check` |
| API + CSV | POST `/api/internal/v1/ingestion/row-model/onboarding/decisions` | onboarding | `ouf.ingestion.onboarding.decisions.write` |
| API + CSV | POST `/api/internal/v1/ingestion/row-model/onboarding/decisions/lookup` | onboarding | `ouf.ingestion.onboarding.decisions.write` |
| API + CSV | POST `/api/internal/v1/ingestion/row-model/onboarding/withdrawals` | onboarding | `ouf.ingestion.onboarding.withdrawals.write` |
| API + CSV | POST `/api/internal/v1/ingestion/row-model/onboarding/withdrawals/lookup` | onboarding | `ouf.ingestion.onboarding.withdrawals.write` |
| API + CSV | POST `/api/internal/v1/ingestion/operations/quarantines` | onboarding | `ouf.ingestion.onboarding.quarantines.read` |
| CSV | POST `/api/internal/v1/onboarding/lot-candidates/resolve` | ingestion / udp | `ouf.onboarding.lot-candidate.read` |
| API | POST `/api/internal/v1/ingestion/lot-distinct/resolve` | onboarding | `ouf.ingestion.lot-distinct.read` |
| API + CSV | POST `/api/internal/v1/onboarding/lot-grants` | ingestion | `ouf.onboarding.lot-grant.request` |
| API + CSV | POST `/api/internal/v1/udp/lot-handoffs` | ingestion | `udp.candidate.write` |
| API + CSV | POST `/api/internal/v1/ingestion/lot-preflights` | onboarding | `ouf.ingestion.lot-preflight.write` |
| CSV | POST `/api/internal/v1/onboarding/lot-runs/resolve` | udp | `ouf.onboarding.lot-run.read` |
| D-147 | POST `/internal/capabilities/v1/execute/managed.file/review-prepare` | mcp | `ouf.managed-source.onboarding.review.prepare` |
| API + CSV | GET `/api/internal/v1/onboarding/mapping-bundles/resolve` | ingestion / udp | `ouf.onboarding.configuration.read` |
| API + CSV | GET `/api/internal/v1/onboarding/mapping-evidence/resolve` | ingestion | `ouf.onboarding.mapping-evidence.read` |
| API + CSV | GET `/api/internal/v1/onboarding/ingestion-decision` | ingestion | `ouf.onboarding.ingestion-decision.read` |
| API + CSV | POST `/api/internal/v1/onboarding/lot-outcomes` | ingestion | `ouf.onboarding.lot-outcome.write` |
| D-147 | GET `/api/internal/v2/onboarding/row-model/pin` | mcp / semantic | `ouf.onboarding.row-model.pin.read` |
| API | POST `/api/internal/v2/onboarding/row-model/project` | mcp | `ouf.source.api.prepare` |
| API + D-147 | POST `/api/internal/v2/onboarding/row-model/propose` | mcp | `ouf.source.api.prepare` / `ouf.managed-source.onboarding.review.prepare` |
| API + CSV | GET `/api/onboarding/v1/runtime/publications/resolve` | ingestion / udp | `ouf.onboarding.configuration.read` |
| API + CSV | GET `/api/onboarding/v1/runtime/publications/{sourceId}/active` | ingestion / udp | `ouf.onboarding.configuration.read` |
| API + CSV | POST `/api/internal/v1/lake/objects` | ingestion | `datalake.write` |
| API + D-147 | POST `/api/internal/v2/onboarding/row-model/read` | mcp | `ouf.source.api.read` / `ouf.managed-source.onboarding.read` |
| API + D-147 | POST `/api/internal/v2/onboarding/row-model/reconcile` | mcp | `ouf.source.api.read` / `ouf.managed-source.onboarding.read` |
| D-147 | GET `/api/internal/v2/onboarding/row-model/source` | mcp | `ouf.onboarding.row-model.pin.read` |
| Tenant | POST `/api/internal/v1/semantic/row-model/terms` | onboarding | `ouf.semantic.row-model.read` |
| API | POST `/api/internal/v1/udp/lot-control/AUTHORIZATION/decision` | authorization | `ouf.udp.lot.authorization.decision` |
| API | POST `/api/internal/v1/udp/lot-control/AUTHORIZATION/decision/lookup` | authorization | `ouf.udp.lot.authorization.decision` |
| API + CSV | POST `/api/internal/v1/udp/row-model/authorization/decisions` | authorization | `ouf.udp.authorization.decisions.write` |
| API + CSV | POST `/api/internal/v1/udp/row-model/authorization/decisions/lookup` | authorization | `ouf.udp.authorization.decisions.write` |
| API + CSV | POST `/api/internal/v1/udp/mapping-compatibility/installed/AUTHORIZATION` | authorization | `ouf.udp.lot.authorization.installed.read` |
| API + CSV | POST `/api/internal/v1/udp/mapping-compatibility/installed/ONBOARDING` | onboarding | `ouf.udp.lot.onboarding.installed.read` |
| API + CSV | POST `/api/internal/v1/udp/lot-head/AUTHORIZATION` | authorization | `ouf.udp.lot.authorization.head.read` |
| API + CSV | POST `/api/internal/v1/udp/lot-head/INGESTION` | ingestion | `ouf.udp.lot.ingestion.head.read` |
| API + CSV | POST `/api/internal/v1/udp/lot-head/ONBOARDING` | onboarding | `ouf.udp.lot.onboarding.head.read` |
| API + CSV | POST `/api/internal/v1/udp/lot-outcomes` | ingestion | `ouf.udp.lot-outcome.write` |
| API + CSV | POST `/api/internal/v1/udp/lot-quarantine/ONBOARDING` | onboarding | `ouf.udp.lot.onboarding.quarantine.read` |
| API + CSV | POST `/api/internal/v1/udp/mapping-compatibility` | onboarding | `ouf.udp.mapping.check` |
| API + CSV | POST `/api/internal/v1/udp/row-model/onboarding/decisions` | onboarding | `ouf.udp.onboarding.decisions.write` |
| API + CSV | POST `/api/internal/v1/udp/row-model/onboarding/decisions/lookup` | onboarding | `ouf.udp.onboarding.decisions.write` |
| API + CSV | POST `/api/internal/v1/udp/lot-control/ONBOARDING/install` | onboarding | `ouf.udp.lot.onboarding.install` |
| API + CSV | POST `/api/internal/v1/udp/lot-control/ONBOARDING/install/lookup` | onboarding | `ouf.udp.lot.onboarding.install` |
| API + CSV | POST `/api/internal/v1/udp/row-model/onboarding/withdrawals` | onboarding | `ouf.udp.onboarding.withdrawals.write` |
| API + CSV | POST `/api/internal/v1/udp/row-model/onboarding/withdrawals/lookup` | onboarding | `ouf.udp.onboarding.withdrawals.write` |
<!-- source-branches -->

## CSV visibility

With v2 enabled, the existing `urban.object.search` binding also accepts
sourceId, canonicalType, publicationRef, practiceRef and integer limit 1
together. The access hook checks the complete route schema using APISIX
core before signing the original Arguments bytes with the HUMAN delegation.
The stock request-validation pass is disabled on this binding to prevent
reserialization. The body filter admits only a matching VISIBLE receipt
(publicationRef, lotId, sequenceNo, visibleHash, count, state), within
MaxResultBytes and 4096 bytes. Non-200 replies preserve status without
owner details. An invalid 200 yields an empty body and is never proof of
visibility. The legacy selector retains its own serialization and result.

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

## D-175 typed CSV discovery

The default generator and listener keep the historical wire contract. The private
routes require `--include-row-model-v2`. Select one release mode for a qualified
cohort. The CLI has no effect on a running installation.

| Generator option | New typed create | Typed assess and bounded pin/source reads |
| --- | --- | --- |
| Neither | Closed | Closed to typed assess, historical GET rules |
| `--csv-reader-proofs` | Explicit `readerProofsContract`, `ouf.csv-reader-proofs.v1`, `.v2` or `.v3` | Enabled |
| `--csv-reader-drain` | Closed, including typed create replays | Enabled |

[Version 2](../contracts/ouf.csv-reader-proofs.v2/CONTRATTO.md) adds the Italian
dates `DATE_DMY_V1` (`gg/mm/aaaa`) and `DATE_DMY_DASH_V1` (`gg-mm-aaaa`) with
their `ambiguousCount`. It stands beside version 1, which stays unchanged. The
Gateway has no switch for it: MCP asks for a version when it opens a practice,
and every later document states its own contract. `READER_PROOFS` in
`tools/mcp_dispatch_contract.py` is the only table of contracts, readers, types
and counters. Schemas, listener and Lua guards derive from it. The ordinary host
and the codelist exchange admit the same versions, both only in a release with
the readers. The pinned exchange packages stay as published and are extended in
memory. A proof under the other version's name, a missing or extra reader and
counts that contradict each other are rejected on both hosts. An ambiguous column
is valid and passes with its count, because the person decides. The Gateway does
not know the practice of an assess message, so Semantic rejects an Italian reader
on a version 1 practice.

[Version 3](../contracts/ouf.csv-reader-proofs.v3/CONTRATTO.md) keeps the
readers of version 2 and admits a few unreadable cells (D-191). It requires
`partialRule` in the proof and the boolean `partial` in every column and in the
`readers` of a column search. `PARTIAL_PROOFS`, beside the table, marks the
contracts that carry them. The other versions reject both fields. A search names
no contract, so with the Italian readers `partial` alone tells version 3 from
version 2. The Gateway does not recompute `partial`, because it never sees the
cells: Onboarding decides it and Semantic counts the cells again.

In enabled and drain modes, GET `/source` keeps the two default selectors.
GET `/pin` requires exactly this order for MCP and Semantic:
`profileId=...&profileVersion=...&practiceRef=...&batchId=...&analysisId=...&expectedRevision=...`.
Profile, practice and R1 analysis identifiers are canonical lowercase UUIDs.
The batch is the 64 lowercase hex digits of the discovery analysis identifier.
Version and revision use canonical decimal int32 values, positive for version
and nonnegative for revision. Invalid queries return 400 before signing.
The MCP receipt covers the complete raw target.

Both modes also forward these private HEAD requests over the same authenticated
routes with the same workload certificate checks, limits and HTTPS upstreams.

| Owner | Path | OUF-Ready-Cause | Required scope |
| --- | --- | --- | --- |
| Onboarding | `/pin` | `PIN` | `ouf.onboarding.row-model.pin.read` |
| Onboarding | `/csv-evidence` | `EVIDENCE` | `ouf.onboarding.row-model.evidence.read` |
| Onboarding | `/attest` | `ATTEST` | `ouf.onboarding.row-model.attest` |
| Semantic | `/catalog` | `CATALOG_UNAVAILABLE` or `SOURCE_UNAVAILABLE` | `ouf.semantic.row-model.read` |
| Semantic | `/assess` | `SOURCE_UNAVAILABLE` | `ouf.semantic.row-model.read` |

Each probe carries one cause and one `OUF-Ready-Scope` (`sha256:` followed by
64 lowercase hex digits), without body or idempotency key. HEAD /pin
requires the same six ordered query parameters as GET /pin in both modes.
MCP supplies a valid HUMAN delegation for either method. Semantic uses its
service identity. The other four probes reject all queries. The proxy
preserves HEAD and returns headers only with `Cache-Control: no-store`.
The caller accepts only 204 with matching scope and cause, `OUF-Ready-Profile`
equal to `ouf.csv-reader-proofs.v1` and a positive int64 `OUF-Ready-Epoch`.
That value names the probe protocol, for practices of either version.
Execution still requires current authority.

Set the batch listener boolean `csvReaderProofsEnabled` only with
`rowModelEnabled` and `rowModelV2Enabled`. Retain the listener during drain.
Resolve ambiguous opens under the original command key before closing create.
Stop issuing new typed intents at MCP first. Isolate remaining work durably
before restoring a predecessor. The owner fences claims and retains history.
The historical three-element tuple and SPARQL admission remain unchanged.

MCP must reuse the frozen practice choice, include the proof contract in the new
create intent and supply H(transport) as proofHash. Only the readers
of the table, at transform version 1, with at least one valid value enter typed
assess. The message carries the true `invalidCount`, which must be lower than
`nonNullCount`. It names neither the version nor the rule, so Semantic rejects
invalid values in a column that its proof does not mark as partial.
The Gateway checks structure, ordinal, subject, reader/type, target digest and
request hash. The worker also binds analysis and native profile to the mandate.
A well-formed proof hash identifies the entire transport. Semantic must reread
the current authorized pin, verify the proof, counts, column, identifier rules,
range and receipt binding. A different well-formed hash with a fresh RequestHash
cannot be authenticated from the assess message alone.

Typed create and assess require a single Content-Length equal to the original
UTF-8 byte count before validation can re-encode the request. The typed fields
exclude C0, DEL and C1 controls. The 2048-character references count Unicode
code points. The worker uses the v2 schema and the interactive guard also
checks context strings outside the request hash.

Onboarding must return uncompressed, length-delimited JSON on successful
pin/source reads. MCP pin allows 65536 bytes. Semantic pin and MCP source allow
2097152 bytes, including at most 262144 bytes for readerProofs. The final access
hook reads once from the configured HTTPS node after quota and authorization.
It buffers the response before sending headers, checks the closed envelope and
the embedded Onboarding transport schema, and verifies ordinals and counts.
An invalid document returns 502 with INVALID_OWNER_EVIDENCE. Invalid framing
returns 413. Owner error bodies are suppressed. Only status and Retry-After
survive an owner error. Qualify the outbound TLS trust chain, route quotas,
framing and actual APISIX schema validator before activation.

The Gateway makes one attempt under fresh authority and forwards Retry-After.
No retry queue or wait is introduced. D-155/D-174 recovery belongs to the job
owner. Preserve the operation key, reconcile ambiguous effects and keep the
incident open after exhaustion. Only a positive hourly probe of the failed
dependency can open another finite session. Restart alone cannot renew it.

### Local qualification

`evidence/csv-reader-proofs-v1.json` records SHA-256 of authority inputs with LF,
the shared bytes, canonical route bodies and generated manifests. The enabled
and drain assess routes carry the per-schema SHA-256 labels checked against
schemasLF by the CI suite. The disabled bundle carries none of these labels. Use the fixture
commit of forty ones, workflow `.github/workflows/ci.yml`, run 11, and
`--include-analysis-batch-start --include-row-model --include-row-model-v2`
with each mode above. The archive digest is produced separately by image CI.
The reader tests exercise the in-memory listener, Lua hooks, four hours of
simulated unavailability, restart and revocation. They do not qualify owner
budgets, end-to-end admission, actual Semantic-generated queries or deployment.
For the optional read-only PostgreSQL test use `OUF_TEST_READER_DSN` and
`OUF_TEST_READER_PRACTICE` for an isolated Onboarding V85 practice created
from the shared CSV with a version 1 pin. No Gateway database migration is needed.

## D-187 column search

The CSV release can accept `ouf.semantic.published-batch.v2` alongside v1 on
`POST /internal/capabilities/v1/execute/semantic/consultation/search-batch`.
Both use `ouf.semantic.search.batch`, delegated HUMAN identity and the
`ouf.semantic.search` scope. The existing quota, 65,536-byte request ceiling,
three-second upstream timeouts and zero upstream retries remain in force.

Enable the ordinary route with `--column-meaning` and `--include-row-model-v2`.
CI selects it only when `OUF_GATEWAY_COLUMN_MEANING` is exactly `true`.
For private dispatch enable `columnMeaningEnabled` in the analysis authority
installation together with `rowModelEnabled` and `rowModelV2Enabled`.
Only a current CSV table mandate can use v2. Both switches default to off.
Coordinate activation with the live publication catalog and Semantic's
`ouf.semantic.column-meaning-enabled`, then enable MCP last. Disable MCP first
when rolling back. Reader proof admission and vocabulary versions remain
independent.

[The contract](../contracts/semantic-search-batch-v2.json) defines the closed
`inputSchema` for Arguments and `outputSchema` for the successful owner body.
[Shared examples](../tests/fixtures/semantic-search-batch-v2.json) cover one
proposal and one complete empty result. Send at most eight intents with
mandatory summaries and optional counts from the readers of one proof contract:
the two of version 1, all four of version 2, or the same four with `partial` in
version 3. Never include samples, values, extrema or frequency tables. Reader counts apply to at most 10,000 rows, or 1,000,000 with `--csv-max-rows`. The
readers' matches are disjoint. A hit names `IDENTITY` or a reader of the same
contract. Without counts, version 1 applies.

The Gateway signs the original validated envelope on the ordinary route and
the canonical envelope for a mandate. It checks publication identity, one
result per intent in order, and up to five hits within the requested depth
and limit. A hit is unique by path and revision within its intent. Hits sort
by decreasing score, increasing path length and then IRI sequence.
The Gateway checks the entire v2 success body before returning 200 and
rejects malformed or oversized results with 502. The byte ceiling is the
lower of 262,144 and the negotiated limit. Callers split oversized batches
explicitly. Semantic retains authority over publication membership, visibility
and revisions. Owner errors and Retry-After pass through to the caller.
A proposal still requires assessment and HUMAN confirmation.

The offline tests in `tests/test_search_batch_v2.py` compare the three
release files in filename order against SHA-256 baselines from `93f9f1e`
for the base and three vocabulary profiles. For the optional PostgreSQL
test use the isolated reader practice described above. With
`OUF_APISIX_LIVE_TEST=1`, run `test_apisix_batch_schemas` in the same file.
For HTTP qualification also set `OUF_GATEWAY_COLUMN_MEANING_TEST=1` and run
`tests/test_execute_apisix_live.py::test_real_apisix_oidc_delegation_and_execute`
with a freshly generated test release.

## New attestation of an expired lot (D-166)

After a long failure UDP asks `lot-candidates/resolve` for a new attestation of one effect, `INSTALL` or `PROMOTE:<outcomeHash>`,
with `ouf.lot-recheck.v1`. The Gateway admits the ten members written by UDP `LotRecheck`, at most 4096 bytes, only from the UDP
workload. The first confirmation (`scope`, `candidateHash`, `evidenceHash`) is unchanged for Ingestion and UDP. Onboarding decides:
its answer, positive or not, returns byte for byte, like `503` with `Retry-After`.

## CSV files above 10,000 rows

`--csv-max-rows N` (CI variable `OUF_GATEWAY_CSV_MAX_ROWS`, runtime name `csvMaxRows`) goes from 10,000, the default, to
146,800 and needs `--include-row-model-v2`. Use the same number as Onboarding, which by itself accepts up to 1,000,000: a larger
number there lets a person approve a file that the compatibility check then refuses. With the default the bundle is byte for byte
the previous one. The pinned contracts and their hashes never change: `tools/large_files.py` widens the compiled routes.

| What | Above the default |
|---|---|
| Counts of rows decided by Onboarding (`rowCount`, reader counts, search receipt) | Up to 1,000,000, whatever N is |
| `asset.rowHashes` and `asset.rowGroups` of a candidate | Up to N |
| Body of the two mapping compatibility checks, on both doors | 16 MiB instead of 2 MiB |
| Body of the UDP installation, which carries the asset twice | 32 MiB instead of 2 MiB |
| Pages, distinct observations, local maps and every other body | Unchanged |

A list above N or a larger body receives 400 or 413 before the owner is called.

The most rows come from the 16 MiB of the check: 2 MiB for the rest of the candidate and 100 bytes for each row. But the
length of the group names has a lower ceiling, and it is in UDP. A row weighs 77 + L bytes: its hash and a group name of L
bytes, as written in JSON. The check carries the rows once, the installation twice. R is everything else in the body. Every
step of the chain must hold it:

| Step | Body allowed for N rows | Longest group name, N = 100,000 | N = 146,800 |
|---|---|---|---|
| Onboarding, check | 3 MiB for each 10,000 rows, rounded up | 216 | 230 |
| Gateway, check | 16 MiB | 69 | 23 |
| Ingestion, check | 16 MiB (`max-check-bytes`) | 69 | 23 |
| UDP, check | 200 bytes for each row | 102 | 108 |
| Onboarding, installation | 3 MiB for each 10,000 rows, rounded up | 69 | 76 |
| Gateway, installation | 32 MiB | 80 | 30 |
| **UDP, installation** | **200 bytes for each row** | **12** | **15** |

The names are computed with R = 2 MiB. **The installation in UDP decides:** L is at most 23 - R / (2 x N), so a name of 23 bytes
never passes, whatever N is, and UDP answers 413 after the approval. The proposals name the only group `all`: 40 bytes a row
are left for R, that is 4 MB with 100,000 rows. Up to 10,485 rows UDP keeps its 2 MiB, and so does the Gateway without the
option. N must be the same number in the Gateway, in Onboarding (`csv-max-rows`) and in UDP (also `csv-max-rows`), and not above
`max-rows` of Ingestion, 100,000 by default. More rows need a larger body in all four.

### Checks that give way

Above 10,000 rows, `--csv-concurrency` (CI variable `OUF_GATEWAY_CSV_CONCURRENCY`) admits 1 or 2 checks per
worker, default 2. All requests on the five routes share the same slots, including small candidates, because admission
precedes reading the body. A full worker yields every 50 ms for up to about 5 seconds, then returns 503 with
`Retry-After: 5`. The caller retains its retry budget and idempotency key. APISIX releases the slot in the log phase,
including on rejection, timeout or disconnect. At 10,000 rows the setting has no effect on generated routes.

Set `nginx_config.worker_processes` explicitly. Reserve at least 768 MiB per worker, including when sizing the
container for multiple workers. With one worker and 768 MiB use `worker_processes: 1`. Each additional worker
has its own limit and memory requirements.

A Gateway worker runs one Lua coroutine at a time. With `--csv-max-rows` the three checks of the candidate (repeated members,
schema, hashes) call `ngx.sleep(0)` every 1,000 steps, in `source_api_json.lua` and `codelist_schema.lua`, only on the five
routes of the table above and only in the rewrite and access phases. The other requests pass in between, and the clock of the
worker stays current: a check in one breath made its own connection time out (504) as soon as it lasted longer than the 3
seconds allowed to connect. Every value of a check belongs to one request. What cannot be divided remains: reading and
validating the JSON in one call. More large checks together share the worker, so each takes longer and holds its own memory.
