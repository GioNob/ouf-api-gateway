# Allineamento delle richieste MCP al Gateway

Confronto offline tra Gateway `0275aed` e MCP `34901b0`, su `internal/manifest/capabilities.json` con SHA-256 `a538747d029cd74d98e804e997aeae4e11c2876e97e6186f9c95cdcf6193f7fd`. Gli identificativi in tabella sono quelli delle capability. Le differenze riguardano `Arguments`, esclusi identità, delega e metadati della busta.

## Campi diversi prima della correzione

| Capability | Solo MCP | Solo Gateway | Verifica e intervento |
|---|---|---|---|
| `ouf.semantic.discovery` | `description`, `rowClass`, `sampleValues` | — | Aggiunti facoltativi. In `wt-128s`, `SemanticDiscoveryMcpApi.create` li inoltra a `SemanticDiscoveryProvider.Context`. Descrizione fino a 500 caratteri, classe da 1 a 512, massimo 8 stringhe da 128. |
| `ouf.ingestion.status` | `publicationId`, `publicationRef`, `runId`, `practiceRef`, `canonicalType`, `pollDeadline` | — | Aggiunto solo `publicationId` UUID minuscolo non nullo, con `sourceId` e senza `limit`. In `wt-128i`, `OperationalAwarenessApi` chiude il deserializzatore e applica queste condizioni in `status`. |
| `urban.object.search` con `type` | `publicationRef`, `practiceRef` | — | Aggiunta la coppia in schema e Lua. In `wt-128u`, `ServingApi` accetta entrambi e richiede il suffisso di pubblicazione `:sha256:` con 64 cifre esadecimali minuscole. Il manifesto impone la presenza reciproca. |
| `ouf.semantic.discovery.candidates` | `analysisId` | `projection`, `limit`, `cursor` | Paginazione già ammessa da `SemanticDiscoveryMcpApi.candidates`. Conservata. |
| `ouf.semantic.discovery.adopt` | `analysisId`, `assessRef` | — | MCP gestisce l'adozione tabellare separatamente in `analysis_table_assess.go`. |
| `ouf.semantic.discovery.status`, `ouf.semantic.search`, `ouf.semantic.consultation.read`, `ouf.semantic.propose`, `ouf.semantic.review.prepare` | `analysisId` | — | Contesto locale rimosso da MCP. Il file statico di consultazione lo contiene ancora, la rotta emessa lo esclude. |
| `ouf.semantic.approval.request`, `ouf.semantic.proposal.read` | `analysisId`, `projection` | — | Proiezione batch in `internal/kernel/analysis_batch_review.go`. |
| `ouf.managed-source.file.profile`, `authorization.permissions.propose` | `commandKey` | — | MCP trasferisce la chiave nel contesto di idempotenza in `kernel.go`. |
| `ouf.managed-source.preview` | `mode` | — | `batchPreview` costruisce una richiesta `COLUMNS`. `ManagedFileMcpApi.preview` in `wt-128o` usa le selezioni per vista. |
| `ouf.managed-source.onboarding.create` | `analysisId`, `commandKey` | — | MCP espande la richiesta e rimuove i due campi in `value_types.go`. |
| `ouf.managed-source.onboarding.review.prepare` | `analysisId`, `draftAssetRef` | — | Contesto gestito da MCP in `kernel.go` e `orchestration/draft_context.go`. |
| `ouf.managed-source.onboarding.read` | `draftAssetRef`, `revisionAssetRef` | — | Riferimenti locali, inclusi i rispettivi `assetId` e `profileId`. |
| `ouf.ingestion.delta.read` (opzionale) | `incidentKey`, `pollDeadline` | — | `internal/kernel/source_api.go` li usa localmente. Il deserializzatore Ingestion rifiuta anche `collection` e `publicationRef`, già comuni a MCP e Gateway. |

### Punti a carico di MCP

- `semantic.discovery.request` dichiara 2048 per `rowClass` e 256 per campione. Ridurre a 512 e 128. Le ulteriori regole di dominio, inclusi caratteri di controllo e validità degli URI, restano al titolare.
- Scarto accettato dal coordinatore. Il Gateway mantiene `maxLength` in punti di codice, mentre Semantic resta l'autorità sulla lunghezza di `rowClass` e dei campioni e rifiuta autonomamente i valori oltre i limiti in unità UTF-16.
- Su `ouf.ingestion.status`, `operationalInput` in `internal/kernel/kernel.go` inoltra anche `publicationRef` e `runId`, rifiutati da Ingestion. MCP deve risolverli o rimuoverli prima dell'inoltro, mantenere locali gli altri tre campi e rispettare le condizioni di `publicationId`. Per `delta.read` verificare anche la proiezione dei due selettori comuni.
- Su `urban.object.search`, `objectSearchInput` serializza `publicationRef` ma perde `practiceRef`. MCP deve conservare la coppia e allineare la sintassi della pubblicazione. Finché invia un riferimento isolato il Gateway lo respinge.

## Forme separate e opzioni spente

| Forma rispetto all'input base | Solo MCP | Solo Gateway | Esito |
|---|---|---|---|
| `table-request` | `sampleValues` | — | Aggiunto con gli stessi limiti. `internal/analysis/batch_worker.go` invia i campioni autorizzati, filtrati in `adapter/postgres/analysis_batch_worker.go`. `rowClass` resta obbligatorio. |
| `table-row-classes` | `profileRef`, `summary` | `profile`, `profileSummary` | `csv_binding.go` emette i nomi di `TableDiscovery.RowClassesRequest`. La dichiarazione interna MCP va distinta dal formato effettivo. |
| `table-assess` | `target.targetRef` | — | Riferimento di recupero MCP in `table_assess.go`. Semantic richiede il target esteso. |
| `table-adopt` | `requestId`, `candidateId` | — | Variante con `assessRef`. |
| Ricerca CSV | `type`, `pageSize`, `cursor` | `sourceId`, `canonicalType`, `limit` | Variante di `internal/manifest/csv.go`, separata dalla ricerca per tipo. |
| `csv-search-batch` | — | `publicationSetId` | Estensione preesistente. |
| Revisione con cambio schema | `assetRef`, `changes`, `compositions`, `newColumns` | `incidentKey`, `observedSchemaRef` | La variante ordinaria resta disponibile in un ramo separato. |
| `row-model-create` | Campi della creazione ordinaria elencati nel confronto puntuale | `contract` | Forma privata con `commandKey`, `assetId`, `unitProfileRef`. |
| `row-model-managed-review-prepare`, `row-model-get` | `analysisId` in entrambe, inoltre `candidateAction`, `draftAssetRef`, `executionProposal` nella prima | `rowModelBinding` nella prima | Forme private preesistenti. |

## Prova ripetibile

```powershell
python -m tests.mcp_request_alignment C:/dev/ouf/wt-128m/internal/manifest/capabilities.json
```

Delle 56 capability, 35 hanno una rotta JSON ordinaria, 9 una dichiarazione opzionale Source API e 2 solo il percorso tabellare. Restano le 8 `ouf.source.analysis.*`, `ouf.wait` e `urban.merge.confirm` senza dispatch JSON di tool. Le quattro rotte interne dei produttori Gateway e Ingestion per summary e incidents non hanno una dichiarazione di tool. Il controllo distingue handoff e upload, esamina i 14 cataloghi specifici nei 16 file `mcp-gateway-*` ed esclude la busta generica e il recupero. Le altre richieste confrontate non hanno nomi di campo esclusivi.

Il [confronto puntuale dopo la modifica](../tests/fixtures/mcp-request-differences.txt) fissa gli scarti ammessi. A sinistra di `->` c'è MCP, a destra il Gateway. Per i file statici si confrontano invece rotta emessa e modello su disco. Le varianti private supplementari sono confrontate per nomi.

La prova segue i riferimenti locali e distingue proprietà, vincoli e clausole `required` di ogni ramo `oneOf`. Identifica il ramo tramite le proprietà con `const` o, in loro assenza, i campi obbligatori. Numera le occorrenze con lo stesso identificativo e i rami anonimi. Per esempio, togliere `offset` dalla vista paginata produce `mcp-managed-file-preview/ouf.managed-source.preview Arguments.oneOf[view="COLUMNS"].offset Gateway only`. Aggiungerlo ad `ASSETS` produce `MCP only` su quella vista.

Ogni variazione dell'elenco produce un'uscita non nulla. Gli scarti indicano dove un campo è dichiarato, anche quando compare su entrambi i lati a livelli diversi. Il confronto strutturale non dimostra l'equivalenza logica delle combinazioni di rami. I test su richieste concrete coprono i confini modificati, l'inoltro Lua e la conservazione delle impronte storiche tolte le sole modifiche previste.
