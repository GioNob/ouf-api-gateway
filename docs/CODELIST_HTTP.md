# Pratiche con vocabolari, censimento HTTP

O indica Onboarding, S Semantic, I Ingestion, U UDP, A Authorization, M MCP. Il profilo di release è row-model v2 con exchange. Gli host sono ruoli di configurazione. Nel confronto dei bundle a parità di opzioni cambiano nove delle 183 risorse. Le 24 rotte X del pacchetto, i selettori e gli scope rimangono invariati. Le verifiche sono locali, con il trasporto simulato. «Passa» indica l'ammissione del Gateway, senza implicare un esito applicativo.

## Selezione degli URL

- N è `gateway.sourceApi.internalHost`, X è `gateway.rowModel.exchangeHost`. MC usa `GatewayClient.EnableCodelistGateway` e cambia host sulla corrispondenza di metodo, percorso e scope in `clients.go:415–422`. La proposta API con soli hash e la riconciliazione restano su N. Le chiamate nascono in `csv_owner.go:98–160` e `row_owner.go:39–92`.
- O usa URL distinti sotto `ouf.onboarding.row-model` (RowSemantic). RC indica `ouf.onboarding.row-control.routes-file` con `url` e, per le consegne, `lookupUrl` per produttore, destinatario e operazione (RowControlGateway:307–327,392–425). CHECK e PREFLIGHT negoziati vanno su X. Non c'è ritentativo su host alternativo.
- S usa `ouf.semantic.row-model.remote` (RowModelRemoteProperties:17–33). Impostare pin-uri su X e attest-uri e invalidate-uri su N. csv-evidence è relativo ad attest-uri.
- I usa `ouf.ingestion.activation.gateway-url` su N e `mapping-bundle.exchange-gateway-url` per la lettura puntuale dell'handoff su X. IC indica `ouf.ingestion.codelist-` seguito da first-lot-url per MANDATE, snapshot-url, recovery-url per READ, probe-{mandate,snapshot,read}-url, semantic-index-url o artifact-url (CodelistGateway.post:89–113).
- U usa `ouf.udp.execution.gateway-url` su N e UC `ouf.udp.codelist-gateway-url` su X (PublishedRuntimeConfiguration:28–46,437–461).

## X, scambi del pacchetto

Per ogni riga passano prima e dopo richiesta e risposta del vettore omonimo di Onboarding, con gli schemi indicati di `exchange.schema.json`. Compresi CATALOG_CSV, READ_CLOSED, VERIFY_ABSTAIN e le varianti MIXED. Per PIN_CHAT e SOURCE_CHAT misti si applicano selectorWithReaders → pinChatWithReaders e selector → sourceWithReaders. FIRST_LOT e RECHECK ammettono anche l'attesa 202. READY verifica profilo, scope, causa ed epoch.

| Client e URL | Rotta | Costruzione | Schemi richiesta → risposta |
|---|---|---|---|
| M→O MC | POST `/api/internal/v1/onboarding/managed-file-mcp/create` | csvCreate, csvAttempt | open → opened |
| M→O MC | POST `/api/internal/v2/onboarding/row-model/project` | dispatchRowMutation, rowCall | project → projected |
| O→S catalog-url | POST `/api/internal/v1/semantic/row-model/catalog` | RowSemantic.catalog | vuota → release |
| S→O pin-uri | GET `/api/internal/v2/onboarding/row-model/pin` | RowModelPins.model, RowModelGatewayClient.pinQuery | selectorCsv → pinCsv |
| S→O pin-uri | GET `/api/internal/v2/onboarding/row-model/pin` | RowModelPins.verification, pinQuery | selector → pinApi |
| M→O MC | GET `/api/internal/v2/onboarding/row-model/pin` | csvPin, csvAttempt | selector → pinChat |
| O→S codelist-url | POST `/api/internal/v1/semantic/row-model/codelist` | CodelistPractice.verify | verify → verified |
| O→S codelist-url | POST `/api/internal/v1/semantic/row-model/codelist` | CodelistEvidence.transfer | chunk → ack |
| O→S codelist-url | POST `/api/internal/v1/semantic/row-model/codelist` | CodelistEvidence.transfer | finalize → verified |
| I→S IC | POST `/api/internal/v1/semantic/row-model/codelist/index` | CodelistSemanticClient.read | manifestRequest → manifest |
| I→S IC | POST `/api/internal/v1/semantic/row-model/codelist/index` | CodelistSemanticClient.read | pageRequest → page |
| U→S UC | POST `/api/internal/v1/semantic/row-model/codelist/index` | CodelistArtifacts.indexRequest | manifestRequest → manifest |
| U→S UC | POST `/api/internal/v1/semantic/row-model/codelist/index` | CodelistArtifacts.indexRequest | pageRequest → page |
| O→I first-lot-url | POST `/api/internal/v1/ingestion/codelist/first-lot` | CodelistFirstLot.read | firstLot → firstResult |
| I→O IC | POST `/api/internal/v2/onboarding/row-model/codelist/mandate` | CodelistGateway.command | mandate → current |
| I→SOURCE IC | POST `/api/internal/v1/sources/codelist/snapshot` | CodelistGateway.command | snapshot → snapshotResult |
| U→I UC | POST `/api/internal/v1/ingestion/codelist/recheck` | CodelistRecoveryOutbox.recover | recheck → completion |
| I→U IC | POST `/api/internal/v1/udp/codelist/read` | CodelistGateway.command | read → readResult |
| I→O IC | POST `/api/internal/v2/onboarding/row-model/codelist/probe` | CodelistGateway.command | probeMANDATE → readyMANDATE |
| I→SOURCE IC | POST `/api/internal/v1/sources/codelist/probe` | CodelistGateway.command | probeSNAPSHOT → readySNAPSHOT |
| I→U IC | POST `/api/internal/v1/udp/codelist/probe` | CodelistGateway.command | probeREAD → readyREAD |
| O→I first-lot-url | HEAD `/api/internal/v1/ingestion/codelist/first-lot` | RowSemantic.ready | vuota → 204 con eco |
| O→S codelist-url | HEAD `/api/internal/v1/semantic/row-model/codelist` | RowSemantic.ready | vuota → 204 con eco |
| O→I RC | POST `/api/internal/v1/ingestion/lot-preflights` | RowCsvGrant.preflight, RowPeriodicPreflight | preflight → preflightAck |
| O→I RC | POST `/api/internal/v1/ingestion/mapping-compatibility` | RowCsvCompiler, RowPublication, RowGateway.attest | check → checkINGESTION_RUNTIME |
| O→U RC | POST `/api/internal/v1/udp/mapping-compatibility` | RowCsvCompiler, RowPublication, RowGateway.attest | check → checkUDP |
| M→O MC | POST `/api/internal/v2/onboarding/row-model/read` | csvPracticeVersion, csvAttempt | readSummary → chat |
| I→S IC | POST `/api/internal/v1/semantic/row-model/codelist/artifact` | CodelistSemanticClient.artifact | artifact (receipt) → artifactResult |
| I→S IC | POST `/api/internal/v1/semantic/row-model/codelist/artifact` | CodelistSemanticClient.artifact | artifact (evidence) → artifactResult |
| I→S IC | POST `/api/internal/v1/semantic/row-model/codelist/artifact` | CodelistSemanticClient.artifact | artifact (localMap) → artifactResult |
| U→S UC | POST `/api/internal/v1/semantic/row-model/codelist/artifact` | CodelistArtifacts.request | artifact (receipt) → artifactResult |
| U→S UC | POST `/api/internal/v1/semantic/row-model/codelist/artifact` | CodelistArtifacts.request | artifact (evidence) → artifactResult |
| U→S UC | POST `/api/internal/v1/semantic/row-model/codelist/artifact` | CodelistArtifacts.request | artifact (localMap) → artifactResult |
| M→O MC | GET `/api/internal/v2/onboarding/row-model/source` | csvAttempt | selector → source |
| M→O MC | POST `/api/internal/v2/onboarding/row-model/propose` | csvAttempt | propose → proposed |
| M→O MC | POST `/api/internal/v2/onboarding/row-model/read` | readRow, rowCall | readApi → apiChat |
| U→I UC | POST `/api/internal/v1/ingestion/codelist/probe` | CodelistExchange.probe | probeRECHECK → readyRECHECK |

## N, chiamate ordinarie

Il prefisso E vale `/internal/capabilities/v1/execute/`. I prefissi R, S e V valgono rispettivamente `/api/internal/v2/onboarding/row-model/`, `/api/internal/v1/semantic/row-model/` e `/api/internal/v1/`. Salvo GET e HEAD il metodo è POST. Un solo esito vale per entrambe le versioni. La colonna risposta indica il contenuto inoltrato **senza schema Gateway**, salvo verifica esplicita. Le righe raggruppate applicano la stessa verifica a ogni combinazione indicata. La [matrice completa dei percorsi e degli scope](ROW_MODEL_GATEWAY.md) distingue produttori e destinatari.

| Client e URL | Rotta | Costruzione | Richiesta → risposta | Prima → dopo |
|---|---|---|---|---|
| M→O N | R/project, R/propose API | dispatchRowMutation, proposeArgs | envelope con selettori o hash → stato e ricevuta | passa senza regole |
| M→O N | R/read, R/reconcile | rowCall, csvAttempt | envelope read o operation, commandKey, requestHash → vista o ricevuta | passa, riepiloghi negoziati su X |
| M→O N | R/propose CSV | csvAttempt | envelope e basis CSV storica → ricevuta | proposta di vocabolario su X, qui solo storica |
| M→O N | E/managed.file/create, E/managed.file/review-prepare | csvAttempt | create o preparazione delegata → pratica o link THS | passa per documenti storici |
| M→S N | E/semantic/discovery/assess, E/semantic/discovery/adopt, E/semantic/get | GatewayClient | envelope di scoperta, adozione o lettura → esito, termini | passa per prove lettori |
| O→S catalog-url, terms-url | S/catalog, S/terms | RowSemantic, RowModelService | vuoto o catalog, generation, terms → release o termini | passa |
| O→S codelist-url | S/codelist | RowCodelist.verifyDraft | valori storici → verifica | profilo nuovo su X |
| O→S assess-url | S/assess | RowCsvPractice.assess:970–979, RowModelService.assess:294–302 | semantic_schemas o model v2 senza result → stato, versione, ricevuta | 400 → passa con profilo |
| S→O attest-uri | R/csv-evidence | RowModelCsv.evidence:69–75, collect:93 | v2_schemas, selettore pagina con eventuale profilo e coppia lettori → righe | 400 → passa con profilo |
| S→O attest-uri | R/attest | RowModelRemote.callback:429–442 | semantic_schemas o model v2 con proof.manifest e generation → ricevuta | 400 → passa con profilo |
| S→O invalidate-uri | R/catalog-changed | RowModelGatewayClient.catalogChanged | eventId, catalog, generation → 204 | passa |
| S,M→O N | GET R/pin, R/source (solo M per source) | pinQuery, csvPin, csvAttempt | query profilo → pin o fonte, reader_response_schema se attivo | storici su N, negoziati su X |
| O→S, S→O | HEAD S/catalog, S/assess, R/pin, R/csv-evidence, R/attest | RowSemantic.readerReady, RowModelGatewayClient.readerProbe | vuoto, scope e causa → 204 | sonde ordinarie, invariate |
| O→I RC | V/ingestion/lot-preflights | RowCsvGrant.preflight, RowPeriodicPreflight | csv_lot_resources e, con profilo, preflight → preflightHash | 400 → passa su N, passa su X |
| O→I,U RC | V/{ingestion,udp}/mapping-compatibility | RowCsvExecution:687, RowGateway.attest | candidate_schema e, con profilo, check → attestazione | 400 → passa su N, passa su X |
| O→U RC | V/udp/lot-control/ONBOARDING/install | RowLotCommands.install | candidate e attestazioni, check e checkINGESTION_RUNTIME/UDP → ricevuta | passa |
| A→U RC | V/udp/lot-control/AUTHORIZATION/decision | RowLotCommands | decisione per occorrenza → ricevuta | passa |
| O,A→I,U RC | V/{ingestion,udp}/row-model/{onboarding,authorization}/decisions | RowDelivery.control, RowControlGateway.dispatch | decisione, scope e versione → ricevuta | passa |
| O→I,U RC | V/{ingestion,udp}/row-model/onboarding/withdrawals | RowDelivery, RowControlGateway.dispatch | sequenza e versione → ricevuta | passa |
| Stessi produttori RC | ciascuna delle otto consegne precedenti con /lookup | RowControlGateway.exchange | eventId, tenant, sourceId, bodyHash → ricevuta | passa |
| O,A→U RC | V/udp/mapping-compatibility/installed/{ONBOARDING,AUTHORIZATION} | RowCsvGrant.installedQuery | chiavi candidato, attestazione ed extensions opzionali → stato | passa |
| O,A,I→U RC o N | V/udp/lot-head/{ONBOARDING,AUTHORIZATION,INGESTION} | RowCsvGrant.headQuery, PublicationGatewayClient.lotHead | scope e partizione → testa | passa |
| O→I RC o N | V/ingestion/operations/quarantines | promemoria mensile | sourceId → riepilogo per fonte e motivo, partial | passa |
| O→U RC o N | V/udp/lot-quarantine/ONBOARDING | promemoria mensile | scope e partizione → riepilogo della generazione corrente | passa |
| I,U→O N | GET /api/onboarding/v1/runtime/publications/{sourceId}/active e /resolve | PublicationGatewayClient.active, PublishedRuntimeConfiguration | fonte o bundleRef → publication | passa |
| I,U→O N | GET V/onboarding/mapping-bundles/resolve | MappingInstallation, PublishedRuntimeConfiguration.readLot | bundleRef → mapping | passa |
| I→O N | GET V/onboarding/mapping-evidence/resolve | MappingInstallation, mappingDocument | bundleRef → proof | passa |
| I,U→O N | V/onboarding/lot-candidates/resolve | PublicationGatewayClient, CsvOwnerClient, LotRecheck | scope e due hash → conferma; solo da U `ouf.lot-recheck.v1` → nuova attestazione (D-166) | passa |
| U→O N | V/onboarding/lot-runs/resolve | CsvOwnerClient | run, fonte e operazione → conferma | passa |
| I→O,A N | GET V/{onboarding,authorization}/ingestion-decision | MappingDecisions.gateway | scopeHash → decisione | passa |
| I→O N | V/onboarding/lot-grants | PublicationGatewayClient.grant | grant_request o periodic → grant con extensions e prove | passa |
| I→O,fonte,U N | GET /internal/object-storage/v1/content, /internal/sources/v1/fetch, V/lake/objects | ExecutionGatewayClient | ref, richiesta fetch, RAW → byte, pagina, ricevuta | ammessi nei rispettivi profili |
| I→U N | V/udp/lot-handoffs | LotHandoff.reconstruct:52–107 | lotHandoff e lotOccurrence, payload nativo con codeResolutions → ricevuta o 202 | passa con lotOccurrence, verifica dei valori al titolare |
| I→U,O N | V/{udp,onboarding}/lot-outcomes | LotQuality.measure:235–241, LotRuntime:459–463 | ouf.lot-outcome.v1 → ack | 400 → passa con pendingSummary, come nello schema del titolare |
| I→U N e X | GET V/handoff-outcomes su N, GET V/handoffs/{handoffId} su X | ExecutionGatewayClient.feedPath:207, exchangeResponse:352 | cursore o ID → esiti | passa |
| O→I RC | V/ingestion/lot-distinct/resolve | RowGateway:80–87 | lotto, campo, impronte, criterio e periodo → distinti | passa |
| I→O N | GET /api/onboarding/v1/runtime/publications | PublicationGatewayClient.discover:105–110 | limit, cursor → pagina | elenco R4A, nessuno schema JSON |
| I→O N | GET V/onboarding/ingestion-configuration, GET e POST V/onboarding/compatibility/ingestion-runtime | PublicationGatewayClient.frozenConfiguration, compatibility, attestCompatibility:222–224 | riferimenti o esito compatibilità → configurazione o ricevuta | R4A, nessuno schema JSON |
| I,U→S N | GET /api/semantic/v1/references:resolve, POST /api/semantic/v1/references:resolve-batch | PublicationGatewayClient.resolveOne, resolveBatch, PublishedRuntimeConfiguration | riferimenti singoli o in gruppo → definizioni | R2B, nessun modello |
| I→O N | V/onboarding/source-api/run-receipts/{sourceId} | PeriodicAssent.receipt:112–121, PublicationGatewayClient:73 | sette campi di conferma → ack | assente nel bundle esaminato |
| I→O N | /api/onboarding/v1/sources/{sourceId}/schema-surveillance | ExecutionGatewayClient:288,307 | notice → ricevuta verificata nel profilo notifiche | famiglia separata |

La rotta THS GET/POST `/trusted-human/onboarding/*` inoltra la revisione HTML e il modulo della decisione senza schema JSON. La revisione THS di O avviene nel servizio (RowModelThs:14–22,136–144, RowExchangeApi:63), con lettura della scheda e decisione umana. La revisione può richiamare assess. Il retry di S passa da `/trusted-human/v1/semantic/row-model/catalog-changed/retry` con eventId e reason. Nessuna approvazione entra nel callback di S.

## Prove

Le richieste di prova partono da `CodelistExchangeTest.java:164–198` di O, dai vettori CHECK_I, CHECK_U, PREFLIGHT, VERIFY e dalla pratica mista di `CodelistMixedTest.java:38–42,130–174`. La copia di vectors.json del Gateway è identica a quelle dei cinque moduli. Il caso prima è identico a quello di S. I selettori delle pubblicazioni e delle risoluzioni sono stati provati con scope e bundleRef di CHECK_I. Per il trasporto di codeResolutions è stato usato il vettore 02 di I, completato con lotOccurrence della proiezione CSV e la relativa impronta. Per assess si sottrae result e per attest si usa la versione precedente alla decisione THS. Le prove API combinano il caso prima di row-model con la regola di VERIFY. Sono prove di forma e trasporto. La coerenza semantica dei dati rimane al titolare.

- **I, O, U**. `ouf.lot-outcome.v1.codelist-v1.schema.json` aggiunge allo schema storico i soli due contatori chiusi di `pendingSummary`, senza `extensions`. Il Gateway segue quello schema. O (`LotOutcome.java`) e U (`LotContract.java`) richiedono `pendingSummary` esattamente quando il bundle contiene vocabolari.

`tests/test_codelist_ordinary.py` esegue le funzioni generate e la convalida dello schema con identità simulate. `tests/test_codelist_exchange.py`, `tests/test_csv_source_binding.py`, `tests/test_csv_local_key.py` e `tests/test_row_model_v2_gateway.py` coprono gli altri scambi, selettori, callback, consegne e lookup. Nessun test qui certifica l'intera pratica su servizi in esecuzione. Nessuna nuova coda, attesa o ripetizione del Gateway.
