# Gateway mandate for the first round of BATCH_V1

Run the packaged Gateway listener with `analysis-batch` and set `OUF_ANALYSIS_BATCH_PROFILE` to the absolute path of the installation profile. The equivalent module command is `python -m tools.analysis_batch_service --profile <installation-profile>`. Materialize the authenticated MCP ingress with `--analysis-start-key-env <name>` and mount that key on APISIX and the listener. The interactive delegation remains valid for at most 60 seconds.

The listener validates the peer certificate chain and pins distinct MCP and HUMAN relay leaf certificates per installation. Authorization authenticates the Gateway's separate outbound mTLS identity and owns the mandate registry, current rights, admission audit, revocation and deadline. Gateway replicas can use distinct local filesystems.

## Gateway ingress

Use JSON POST under `/internal/analysis-batch/v1/`. The mandate view contains `mandateRef`, `generation`, `version`, `state`, `analysisId` and `expiresAtMs`. UUIDs and hashes use lowercase. The analysis ID and policy epoch use MCP's batch encodings.

| Command | Peer | Exact request fields |
|---|---|---|
| `prepare` | MCP | `startProof` from the Gateway's `X-OUF-Analysis-Batch-Start` on the same authenticated HUMAN `source.analysis.plan(BATCH_V1)` |
| `issue` | MCP | `mandateRef` (the pending start reference), `generation`, `commandKey`, `analysisId`, `policyEpoch`, `startBinding`, and optional `startProof` |
| `dispatch` | MCP | `mandateRef`, `generation`, `analysisId`, `mandateBinding`, `operation`, `arguments`, `attemptId`, `correlationId` |
| `csv-target` | MCP | `mandateRef`, `generation`, `mandateBinding`, `analysisId`, `practiceRef`, `serial`, `revision` and optional `requestId` |
| `expire` | MCP | `mandateRef`, `generation`, `expectedVersion`, `mandateBinding` |
| `read` | MCP | `mandateRef`, `generation`, `mandateBinding` |
| `mine` | HUMAN relay or MCP | HUMAN chatbot bearer in `Authorization`, JSON `{}` or `after` and `expiry` |
| `revoke` | HUMAN relay or MCP | `mandateRef`, `generation`, `expectedVersion` and a HUMAN bearer in `Authorization` |

APISIX signs the plan after IAM verification, including the verified OIDC `auth_time` claim. `prepare` derives a stable UUIDv4-shaped start reference from installation, issuer, tenant, subject and command key, and signs the original plan binding as `startBinding`. The pending view uses version 0 and shows the start proof deadline. MCP persists the pending reference, signed binding and original policy epoch with the analysis. After its durable commit, MCP calls `issue` in the same HUMAN plan using the original, unexpired start proof. Gateway verifies fresh MCP work evidence and attests to Authorization with a validity of at most 30 seconds. Start proofs and bearer tokens stay request-local.

The start proof accepts closed `BATCH_V1` plans. A legacy file plan carries `mode`, `assetId`, `profileId`, the bare `schemaHash` and `commandKey`. A historical API plan carries `mode`, `unitProfileRef` and `commandKey`. A [row-model start](../docs/ROW_MODEL_GATEWAY.md) requires exactly those fields plus `discoveryKind="API_SCHEMA"` and integer `discoveryVersion=1`. All unit references carry `profileId`, `profileVersion`, `unitRef` and `schemaHash` (`sha256:` followed by 64 lowercase hex digits). The API unit is `collection:0`. File-unit plans select `table:0` for CSV or `sheet:0` through `sheet:9999` for XLSX. MCP supplies the file's `assetId` as a UUID and APISIX includes it in the signed start proof. A file-unit plan with `tableDiscoveryVersion:1` can omit the top-level `profileId` and bare `schemaHash`. A supplied `profileId` must match `unitProfileRef.profileId`. A supplied `schemaHash` must match `unitProfileRef.schemaHash` with the `sha256:` prefix removed.

`prepare` verifies the start proof and returns a pending binding. It preserves the signed file asset UUID and derives the profile ID and bare digest from the verified unit reference. Before asking Authorization to create a mandate, `issue` requires fresh MCP evidence of the immutable profile for the bound tenant and subject, including the concrete asset for file plans.

For API starts the signed bindings and Authorization `issue` payload retain the complete `unitProfileRef`, with an empty `assetId` and the derived top-level `profileId` and bare `schemaHash`. This API payload requires Authorization support for the API reference in registry persistence, replay comparison and current rights checks. For row-model starts both signed bindings, MCP state evidence requests and Authorization commands for `issue` and `expire` also carry the two discovery fields. The MCP request still uses the normalized profile ID and bare digest. The Gateway denies Semantic dispatch for these mandates. Historical starts omit both fields.

MCP repeats the identical issue fields with the same key to reconcile an ambiguous response. It can omit `startProof` for replay, including after the original evidence expires. Authorization can return an already committed state and requires fresh proof to create a mandate. A successful active issue returns Authorization's reference, distinct from the pending start reference, and a signed `mandateBinding`. MCP persists both for work and reconciliation. The signed bindings carry context across replicas. Every dispatch still needs a fresh Authorization admission. This ingress supports the first generation.

With LOCAL Authorization, `mine` lists up to 50 active mandates of the authenticated holder across conversations. Authorization derives the identity from the chatbot bearer. The page has `items`, `truncated` and `canWrite=false` (no operator privileges). When truncated, send the last item's `id` and `expiresAtMs` as `after` and `expiry`. To revoke, map `id` to `mandateRef`, keep `generation` and map `version` to `expectedVersion`. The registry checks the bearer again.

To end the first round, close or cancel, MCP durably fences work, exposes its phase and calls `expire`. Gateway also sends expiry when dispatch observes a terminal phase. Authorization materializes absolute expiry during its commands. `read` retrieves the primary view for reconciliation. Gateway forwards the bearer only on `mine` and `revoke`. After an ambiguous revocation it reads the owner for local reconciliation and reports uncertainty to the caller. A valid MCP reconciliation request can retrieve the current state through `read`.

## Work proof, admission and Semantic

Gateway exchanges nonce-bound JSON with the configured MCP state endpoint over mTLS with hostname verification. The response must bind `requestHash` to SHA-256 of the exact request and supply `clockSynchronized: true`, `observedAtMs`, and `validUntilMs`. Evidence is valid for at most 30 seconds. Gateway checks round-trip uncertainty and wall-clock drift, including after the admission response.

The context contains `contract` (`ouf.analysis.batch.mandate.v1`), `action`, `installation`, `version`, `issuer`, `tenant`, `subject`, `client`, `workload`, `analysisId`, `generation`, `startRef` and the original `mode`, `assetId`, `profileId`, `schemaHash`, `commandKey` and `scope` array. Dispatch adds `operation`, `argumentsHash`, `attemptId` and `requestId` for discovery status and candidates. The arguments hash uses the 67a canonical JSON encoding with sorted keys, ASCII escapes and compact separators.

- **MCP state** returns `bound`, `analysisId`, `policyEpoch`, and `phase` (`FIRST_ROUND`, `FIRST_ROUND_COMPLETE`, `CLOSED`, `CANCELLED`). It attests the durable analysis, verified profile, start command and fenced attempt with the exact arguments. Discovery also supplies the stable SHA-256 `workRef` and the durable `discoveryArgumentsHash` for the creation arguments. MCP persists the `X-OUF-Analysis-Discovery-Binding` returned with a successful Semantic creation response and supplies it as `discoveryBinding` in status/candidates evidence. Gateway verifies that the signature binds the Semantic request UUID to the installation, analysis, mandate, generation, work reference and create digest. The same human's different analyses receive separate Semantic idempotency keys, even if the original keys match. A retry derives the same Semantic key for the same work and relies on Semantic's atomic deduplication.
- **Authorization** receives one mTLS POST to `/api/internal/v1/authorization/analysis-mandates/admit` immediately before each Semantic dispatch that passes work validation. This includes retries using the same attempt ID and both discovery reads. The request includes the mandate reference and generation, expected version, analysis, policy epoch, pinned MCP workload, operation, arguments hash and attempt/correlation UUIDs. Discovery reads include the bound request UUID. The hash covers the canonical `Arguments` sent to Semantic, including the derived discovery `idempotencyKey`, and is reused as Semantic's `RequestHash`. The MCP work proof continues to verify the original arguments.
- A committed `admit` 200 includes the mandate view and a `receiptContext` object with `issuer`, `tenant`, `subject`, `client`, `workload`, `actorType` (`HUMAN`), `decisionRef`, `acr`, `scope` and `roles` arrays, and `validUntilMs` in epoch milliseconds. Authorization returns the identity and claims verified by that admission and the deadline for using them. Gateway checks the identity and scope against the mandate, uses these claims to build the Semantic envelope and receipt, and bounds receipt expiry by the admission evidence, mandate and MCP work proof. A call admitted before revocation commits can finish. Gateway preserves bounded `Retry-After` from recognized transient errors. MCP owns the durable retry and reconciliation budget.

## Ripresa CSV dopo la sessione

Il listener privato accetta `POST /internal/analysis-batch/v1/csv-target` solo da MCP con mTLS,
senza bearer. Il corpo è chiuso. `serial` è un intero int64 non negativo e `revision` è un int64
positivo. Per osservare la scheda prima di una richiesta esplicita, MCP omette `requestId`.
Quando presente, deve essere l'UUID della richiesta corrente. La chiusura della conversazione
lascia invariata la scadenza del mandato. Sono ammessi solo mandati CSV tabellari attivi nel
primo turno di analisi. Il comando non invoca mai `issue` o `expire`.

### Estensioni necessarie per l'integrazione

1. Il produttore di stato MCP deve accettare `action=csv-target` nel contesto ordinario con
   `mandateRef`, `practiceRef`, `serial`, `revision` e l'eventuale `requestId`. La prova con nonce
   e `requestHash` deve verificare identità, mandato, pratica e ultimo checkpoint sotto il vincolo
   della prenotazione persistente. Restituisce `bound`, fase, analisi, epoca e tempi ordinari,
   più `turnRef` (UUIDv4 della prenotazione), `publicationSetId` atteso e `currentPublicationSetId`
   verificato presso il titolare del catalogo. Il Gateway rifiuta prove incomplete o cataloghi diversi.
2. Authorization deve ammettere `operation=csv-target` tramite `admit`, controllando diritti attuali,
   versione e revoca. `attemptId` è `turnRef`. `argumentsHash` copre il JSON canonico della richiesta
   senza `mandateBinding`, con `turnRef` e `publicationSetId`. Il registro deve garantire atomicamente
   una sola ammissione per mandato, generazione e turno anche tra repliche. Un duplicato restituisce
   409 `CSV_TARGET_ALREADY_ADMITTED`. Oltre alla vista e a `receiptContext` occorre l'oggetto chiuso
   `authentication` con `turnRef`, `authTime` originario in secondi e `amr` ordinati. In caso di esito
   incerto MCP deve riconciliare il turno prima di procedere con una nuova prenotazione.
3. Il 200 contiene il selettore, turno e catalogo, `purpose=csv-target`, identità HUMAN del mandato
   (`servicePrincipalId=client`), claims, ambiti, installazione, workload, versione, epoca ed `exp`.
   `delegation` firma questi campi con `v=1`, `purpose=mcp-execute` e `targetPurpose=csv-target`
   nel dominio separato `ouf-analysis-csv-target-v1` (v2 per il profilo locale). La validità termina
   alla prima scadenza tra prova MCP, ammissione e mandato, arrotondata per difetto al secondo.
   MCP riserva 20 secondi per la chiamata. Il Gateway attende se il margine è insufficiente.
   Il consumatore deve verificare turno, serie e revisione, limitare le operazioni alla pratica e
   invalidare la prova alla fine del turno. È vietato inserirla nella coda HUMAN.

Il produttore MCP attuale accetta solo `issue`, `dispatch` ed `expire` e risponde 400 alla nuova
richiesta di stato. Il Gateway nega la ripresa. Il worker attuale non confronta serie, revisione
e prenotazione nella risposta. Le rotte di esecuzione interattive verificano un altro dominio
(`ouf-mcp-delegation-v1`). Occorre un verificatore dedicato prima dell'uso reale. Le prove locali
simulano stato e ammissione, senza qualificare il consumo distribuito.

Il listener usa la capacità dati e la scadenza complessiva di dispatch. È una porta di controllo
privata, esclusa dai profili APISIX di `deadlines.json`. Per 408, 425, 429 e 5xx transitori il
Gateway conserva `Retry-After` normalizzato secondo `retrySeconds` o indica 5 secondi.
MCP persiste l'attesa e riprova entro il mandato. Il Gateway non introduce contatori di tentativi.

Per `semantic.discovery.assess` entrambe le versioni accettano in `Arguments` l'oggetto facoltativo
chiuso `previousProof` con `assessRef` UUID minuscolo e `bindingHash` di 64 cifre esadecimali
minuscole. La prova entra nell'hash degli argomenti. La risposta `reuse` di Semantic transita
inalterata, senza prolungare la validità della valutazione.

## Installation profile v2 (default)

Set `contract` to `ouf.analysis.batch.installation.v2` and provide `installationId`, `issuer`, `audience` and `workload`. For each of `startKey`, `bindingKey`, `semanticReadKey` and `semanticDiscoveryKey`, configure exactly one `File` or `Env` suffix. A `File` field takes an absolute path to a mounted credential file. An `Env` field takes the name of an environment variable. Supply distinct 64-character hexadecimal values. Listeners in the same installation use the same binding key while issued work remains eligible for dispatch or reconciliation. This key also derives Semantic idempotency keys for discovery. Fence active work before changing it.

Each of `authorization`, `rights`, `mcpState` and `semantic` provides `url`, `caFile`, `certFile` and `keyFile`. Authorization and Semantic take HTTPS origins. Gateway uses the `rights` endpoint for `action: "clock"` readiness evidence. Configure Authorization with the installation's trusted CA and Gateway leaf pin for the client certificates used by its replicas. Supply `host`, `port`, `caFile`, `certFile`, `keyFile`, `mcpCertSha256` and `humanRelayCertSha256` under `listen`.

Set `clockSkewMs`, `timeoutSeconds`, `readinessSeconds`, `dispatchCapacity` and `maxResultBytes`. The per-listener concurrency limit protects ingress and reserves capacity for control commands. The profile leaves installation-wide rate policy to the owner. The optional `store` points to a local Gateway operations DB for redacted audit. Legacy SQLite mandates, bindings and rate counters have no effect on admission. Liveness observes the listener. Readiness checks the Authorization TLS connection and synchronized clock evidence. Each command still fails closed when Authorization cannot complete its registry decision.

## Installation profile v3 (option 47, HELD pending HUMAN approval)

Keep v2 in service. No workflow enables v3. To prepare an offline candidate for Deploy, remove the entire
`rights` member from the listener profile, then overlay the [site-independent fragment](../deploy/authority/analysis-batch-v3.fragment.json).
Keep all other required v2 fields, including the three remaining mTLS destinations and the four independent key references.
The listener rejects mixed profiles, unknown fields and a missing clock configuration. The row-model switches are independent.
Authorization must support v3 proof validation, current IAM checks, ACTIVE policy evaluation and its own time checks.
Gateway never substitutes local policy or a cached admission for Authorization.

Generate the matching candidate with the existing bundle arguments plus
`--include-analysis-batch-start --analysis-batch-contract ouf.analysis.batch.installation.v3`.
The direct execute materializer accepts the same contract with `--analysis-start-key-env`.
Omitting the contract preserves v2 Lua, including CSV selection. A v3 listener accepts only start proof
`v=2` under `ouf-analysis-batch-start-v2`. The prepared, mandate and discovery HMAC domains also end in
`-v2`. The endpoint, MCP evidence contract, Semantic receipts, admission and `receiptContext` stay unchanged.

After OIDC verification APISIX binds `auth_time`, `acr` and `amr` from the consenting HUMAN.
ACR is 1–512 printable non-space ASCII characters. Missing AMR becomes `[]`. An explicit AMR must be an
array of at most 16 distinct methods of 1–64 printable non-space ASCII characters. APISIX sorts the methods
before signing. The listener rejects noncanonical signed arrays, missing fields and substitution between
prepare and issue. The fresh `issue.proof` adds `acr` and `amr` alongside `authenticatedAtMs`.
Proofless reconciliation retains the original issuance key and cannot establish new consent.
V3 also inserts the installation contract immediately before the command key in the `startRef` hash input.
Authorization includes this reference in its replay comparison, so the same command cannot retrieve a
mandate issued under the other profile. The signed prepared binding includes a hash of the consent context.

### Time and recovery

- The only supported `localClock.mode` is `linux-adjtimex` on 64-bit Linux LP64. The read-only query checks
  the kernel state, STA_UNSYNC and the kernel maximum error in microseconds. Configure integer
  `maxErrorMs` from 1 through `clockSkewMs` (100–10000 ms). Qualify the UTC source and actual node offsets
  separately. A common clock error on both nodes can escape these comparisons.
- Optional `localClock.holdoverMs` is an integer from 0 to 30000 ms. Omission or zero requires
  synchronization on every check. Enable it only for measured brief STA_UNSYNC intervals on a
  qualified clock. Choose the shortest window that covers the interval and the time since the
  preceding successful check. During holdover the actual UTC offset may drift undetected within
  the configured bounds, affecting decisions near deadlines.
  The window ends at the configured monotonic age of the last successful synchronized check in
  this process. Holdover checks preserve that reference for both age and wall-versus-monotonic
  skew (`clockSkewMs`). Expiry, regression, excessive skew, invalid kernel readings or an excessive
  maximum error on a synchronized clock require fresh synchronization. With STA_UNSYNC the kernel sets the
  maximum error to a fixed limit that measures nothing, so only the window and the skew bound the loss. Restart clears the proof. The gateway logs changes
  between `SYNCED`, `HOLDOVER` and `UNVERIFIED` without request data.
- The monitor checks Authorization and MCP mTLS reachability and local time. At idle there is no MCP work
  proof. MCP supports only real issue, dispatch and expiry evidence. Each exchange checks nonce-bound bytes,
  synchronization, monotonic round-trip bounds, both ends of the estimated MCP time interval and proof lifetime.
  Any MCP exchange without verifiable time evidence, including HTTP 503, closes readiness until fresh
  valid MCP evidence and a successful dependency probe. Keep the private control path available for recovery.
  Liveness remains independent.
- Unsupported nodes, kernel failures, clock regression, excessive drift and uncertain evidence suspend the
  affected time-sensitive operation with HTTP 503. Admission and forwarding require local time and the
  entire MCP interval to precede the mandate deadline. Absolute expiry requires all three values to have
  reached it. Disagreement suspends both operations.
- After TLS connection setup, immediately before each HTTP request, Gateway checks local time and any
  applicable evidence and deadlines again. These include the issued proof and the signed Semantic
  receipt, whose expiry is in whole seconds. HUMAN revocation and its reconciliation remain available.
  MCP owns bounded retries and reconciliation. The local monotonic history starts anew on process restart.

### D-080 return

Fence new starts and dispatch across replicas. Reconcile ambiguous effects under the original contract,
retain evidence and resolve or revoke outstanding work with the owner. Restore the matching v2 bundle,
listener profile (including `rights`) and compatible Authorization together. Verify readiness before resuming.
Never translate or re-sign pending or active handles across versions. A new consent and command are required
for work changing profiles. Keep M8 HELD until both directions, the real IAM and the Linux clocks are qualified.
