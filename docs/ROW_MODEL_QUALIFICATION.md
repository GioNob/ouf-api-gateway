# Task 36 e 44 · Qualifica del Gateway

**Esito parziale. Profilo consegnato spento.** Tutte le evidenze sono locali e sintetiche. Non è stato eseguito alcun test sul sito. La catena APISIX → proprietario → MCP resta da attestare. Vedere anche [percorsi e capability](ROW_MODEL_GATEWAY.md) e [campioni per 33/37](row-model-samples.csv).

## Composizione per 37 e 38

Grafo Git locale verificato nella direzione #154 `f94ef41` → #153 `ba37082` → #155 `f8b6cfe` → #156 `609e92f`. #153 contiene il packaging. Il test costruisce uno ZIP locale con `bundle.json`, `manifest.json`, `SHA256SUMS`, verifica le impronte e l'assenza del listener. Verificare a parte ZIP pubblicato e digest dell'immagine authority con comando `analysis-batch`, profilo e mTLS. T2 e il suo dispatch restano indipendenti. Nessuna deroga D-131 implicita.

| Flag generatore | Rotte private row-model | Firma asset D-129 | Firma API_SCHEMA |
|---|---:|---|---|
| nessuno | 0 | no | no |
| `--include-analysis-batch-start` | 0 | sì | no |
| `--include-row-model-v2` | 31 | no | no |
| v2 + batch-start | 31 | sì | no |
| `--include-row-model` con o senza batch-start | 7 | sì | sì |
| row-model + v2 | 31 | sì | sì |
| v2 + `--include-row-model-exchange` | 58 | no | no |
| row-model + v2 + `--include-row-model-exchange` | 58 | sì | sì |
| exchange senza v2 | generazione negata | — | — |

Il task 106 aggiunge sette rotte private v2 per apertura, pin, documento congelato, termini, assessment HUMAN, adozione e lettura puntuale. La proposta CSV condivide la rotta di proposta API, con autorizzazione e limite distinti. I vettori congelati delle ondate precedenti conservano la loro numerazione. La suite dedicata si trova in `tests/test_csv_discovery_gateway.py`. Il mandato tabellare richiede entrambi i flag nel bundle e nel listener (`rowModelEnabled` e `rowModelV2Enabled`).

La riga 43 del vettore storico è il binding `r4a-udp-runtime-lake-write`. Exchange lo vincola al listener privato e all’upstream HTTPS senza duplicarlo. A flag spento il binding resta invariato.

Il flag di firma incorpora il supporto batch. Vale sempre il consenso separato del listener `rowModelEnabled`. Il manifest MCP conserva SHA-256 `9973171034251963ad5314c3565653fdbe9f6a533abf869499b28d15f1286aee`. Nessun nuovo ITEMS o run. Per la verticale API la firma BATCH_V1 lega solo mode, discoveryKind API_SCHEMA, discoveryVersion intera 1, commandKey UUIDv4 e unitProfileRef. Il listener verifica la firma HUMAN, l'unità e la prova MCP. Authorization riceve commandKey, issueKey, unità e coppia di discriminatori su issue. Su expire riceve mandato, generazione, analisi, versione attesa, motivo, correlazione e stessa coppia. Non si aggiungono campi al protocollo storico. Verificati coppie miste o incomplete, dispatch API negato, replay senza prova fresca, scadenza, revoca e firma asset CSV/XLSX.

### Packaging CI · passi 0 e 6

Il job `config-contract` di [ci.yml](../.github/workflows/ci.yml) aggiunge sempre `--include-analysis-batch-start`. Per ciascuna variabile Actions solo il valore letterale `true` aggiunge il flag corrispondente. Una variabile assente resta spenta. Il publisher rifiuta exchange senza v2.

| Variabile Actions | Opzione del publisher | (a) Passo 0 | (b) Passo 6 |
|---|---|---|---|
| `OUF_GATEWAY_INCLUDE_ROW_MODEL_V2` | `--include-row-model-v2` | `true` | `true` |
| `OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE` | `--include-row-model-exchange` | `true` | `true` |
| `OUF_GATEWAY_INCLUDE_ROW_MODEL` | `--include-row-model` | `false` | `true` |

Usare due eventi `pull_request` con lo stesso SHA di testa, per esempio apertura e successiva riapertura della PR prima del merge. Impostare le variabili prima di ciascun evento, lasciando invariati gli altri flag. Conservare due `runId` distinti. Un nuovo tentativo dello stesso run può sovrascrivere gli artefatti. Su `push` la CI esegue i controlli senza pubblicare il bundle.

Dopo i controlli, confrontare `gateway-release-options-<runId>/gateway-release-options.json` con `manifest.json` di `gateway-release-bundle-<runId>` su `sourceCommit`, `workflowPath`, `runId` e `bundleSha256`. Il manifest CI elenca in `options` i flag passati al publisher. Il manifest di rilascio v3 mantiene il formato chiuso. Verificare `SHA256SUMS` e il Lua di `public-mcp-endpoint` in `bundle.json`. Il letterale è `local ROW_MODEL = false` in (a) e `local ROW_MODEL = true` in (b). Entrambe le varianti includono i 43 canali.

La lettura storica R2B richiede separatamente `OUF_GATEWAY_INCLUDE_HANDOFF_OUTCOME_READ=true`. Se manca, il gate APISIX la aggiunge solo al bundle di prova. Su `gateway.sourceApi.internalHost` verificare la lettura R2B sia di `legacy-handoff` sia di `api:<64 hex>`, anche con i due punti codificati.

Con v2 configurare sempre `gateway.rowModel.exchangeHost`, anche se i 27 canali opzionali sono spenti. Entrambi i contratti accettano la stessa GET con ID API. Per la sola lettura puntuale row-model usare quindi un nome privato esatto, in minuscolo e distinto da tutti gli host storici, con mTLS. Su questo host gli ID fuori formato devono dare 404 senza ripiego su R2B. Se i due nomi coincidono, entrambe le letture restano bloccate su quel nome. Verificare la separazione dei listener prima dell’attivazione.

## Matrice dei confini

Tutte le righe private usano il profilo duale. Le identità SERVICE richiedono client distinto, scope specifico, tenant e mTLS. HUMAN delegato richiede MCP, contesto HUMAN e ricevuta su metodo, path, capability e SHA-256 dei byte. Gli scope esatti e i prefissi sono nella [tabella delle rotte](ROW_MODEL_GATEWAY.md). Gli esiti indicano i controlli locali su Python/Lua e controparti simulate. **Nativa APISIX/IAM da eseguire per ogni riga.**

| Rotta | Identità | Limite richiesta | Esito locale |
|---|---|---:|---|
| POST /mcp, stato | OIDC mcp.connect | 4 MiB | senza bearer 401 in Lua, binding operativo separato da /mcp |
| POST /catalog | Onboarding | vuoto | accetta vuoto, nega oggetto |
| /assess, /attest | Onboarding, Semantic rispettivamente | 2 MiB | pin e byte conservati, rifiuto versione estranea e osservazioni SCHEMA |
| /catalog-changed, /csv-evidence | Semantic | 64 KiB | eccesso negato, controllo snapshot CSV presso Onboarding |
| GET /pin, /source | MCP o Semantic | vuoto | stessa coppia profilo/versione e stessa fonte, documento fino a 2 MiB |
| /terms | Onboarding | 2 MiB | fino a 512 IRI distinti in ordine UTF-16 |
| /semantic/discovery/assess | MCP con delega HUMAN | 64 KiB | contesto separato e firma della busta |
| /propose CSV | MCP delegato managed | 2 MiB | ammette nomi di colonna omonimi di chiavi sensibili |
| /read, /reconcile CSV | MCP delegato managed read | 64 KiB | massimo 2 MiB sulla risposta completa |
| /project, /propose API | MCP delegato prepare | 64 KiB | rifiuto capability, path e delega errati |
| /read, /reconcile API | MCP delegato read, anche prepare sul secondo | 64 KiB | envelope oltre limite negato, intento invariato, read dichiara massimo 1 MiB |
| review-prepare privato | MCP delegato managed | 64 KiB | firma binding v2, storico separato a 3 MiB |
| /codelist | Onboarding | 2 MiB | PAIR senza descrizione respinto |
| catalog-changed/retry | HUMAN e coppia XSRF Semantic | 8192 B | doppioni e vecchio header negati, origine e token verificati in Lua, evento esaurito controllato da Semantic simulato |
| pubblicazione attiva, resolve pubblicazione e mapping | Ingestion o UDP | GET vuota | selettore e query chiusi, grant nativo richiesto |
| mapping-evidence/resolve | Ingestion | GET vuota | UDP negato |
| mapping-compatibility verso I/U | Onboarding | 2 MiB | busta unica, alias e deriva major negati, attestazioni premature respinte |
| lot-distinct/resolve | Onboarding | 2 MiB | campo, criterio, periodo e hash inoltrati |
| lake/objects storico | Ingestion, datalake.write | 10 MiB | byte e chiave invariati, ricevuta estesa simulata |
| lot-outcomes verso O/U, lot-handoffs verso U | Ingestion | 2 MiB | entrambi i lotti, chiave e occorrenza per handoff, zero retry |
| handoff-outcomes, handoffs/api:… | Ingestion | GET vuota | after=0 ammesso, limite 1–200, query duplicate o alterate negate |
| decisions da O o Authorization verso I/U | SERVICE del produttore | 64 KiB | identità, scope, fonte, scadenza JWT e chiave verificati |
| withdrawals da O verso I/U | Onboarding | 64 KiB | due bundle, gap, inversione, replica, ACK perso e conflitto provati |

Il Gateway non deduce il risultato finale dall'ACK. UDP deve risolvere fonte e run sull'intake API, fornire conclusioni, decisione, occorrenza e digest dell'item. Ingestion deve controllarli prima del checkpoint. Per RAW servono ancora la risposta UDP reale con objectRef, contentHash, durable, typeCode e state e la verifica di 34 su zona, tipo, digest e stato VERIFIED o COMPACTED. Il test controlla i digest del pack e del segmento sintetici. Il catalogo durevole e la rilettura restano da qualificare.

## Decisione 40 e mediazione 44

Il confronto `test_channels` verifica le 43 righe storiche. Con `--publishedData` ed exchange, `test_published_channels` verifica le prime 45 righe del vettore G (60 rotte row-model), comprese le due URI parametrizzate e il solo binding RAW. Confronta metodo, chiamante, capability, limiti, header e separazione della delega. I descriptor delle rotte indicano i requisiti. La registrazione non assegna grant. Il test tenta anche di sostituire lo scope mancante con un header. IAM e la registrazione sul banco restano da provare. Con `--open-data`, `test_open_data_channels` estende il confronto a 48 righe e 63 rotte row-model. Vedi [qualifica pubblica](OPEN_DATA_GATEWAY.md).

| Vettore di test | H integrale RowJson, SHA-256 |
|---|---|
| [Gateway](../tests/fixtures/row-model-exchange.json) | `53704edf5e6cbcfb128292c97d190319b1eadd2c8e6f1235bc69a3bc7f0eb44a` |
| [Open data](../tests/fixtures/open-data.json) | `45869aeb15c8f0a10316111693a0c29bc137b66d836653664f00ef9f2c9ecde3` |
| [Visibility](../tests/fixtures/visibility.json) | `8dab22411314e924ef3422b085ee0c389a59b624fcb8c688e6c6c087d240325a` |
| [Ritiri](../tests/fixtures/withdrawals.json) | `1763b960c939ae2fc01bcea5a45b1cde2422a2d0e189a84b3f1e053ab3a12aa6` |
| [Lotto](../tests/fixtures/lot-control.json) | `edae37df0bc824bedebcb1478cc7983f3d3c16e5093015903e6abeee8178e9e1` |
| [THS](../tests/fixtures/ths-api.json) | `7fd05c34cdbbe375b432066819929259581ceee7ad6c3368e6691ddde58acbe6` |

* V61 ha sette campi, sequence per tenant e fonte anche al cambio bundle, version UUID opaco. V62 usa sequence per produttore, tenant, fonte e scope. PUBLISH è di Onboarding, MAPPING_READ di Authorization. I due destinatari ricevono entrambi gli stream. Ciascun proprietario verifica lettore, continuità, authorityVersion crescente, withdrawalHead, validità positiva entro 24 ore e freschezza effettiva. Un veto resta immediato. Le GET ingestion-decision distinguono i due produttori e richiedono un solo scopeHash. Il banco confronta H del grant del vettore.
* Otto POST di controllo e otto POST di lookup condividono identità e chiave. Il simulatore SQLite distingue rollback prima del commit, risposta persa dopo commit, ABSENT, ACK duplicato stabile e conflitto. I proprietari devono verificare anche scope, H e autorità attuale per ogni riferimento opaco. Nessun reinvio automatico, callback, outbox o nuovo archivio nel Gateway. Attese, budget persistenti, revoca e riconciliazione competono ai produttori. Un ACK non prova installazione, promozione o visibilità.
* Preflight esclude le attestazioni. Install verso U richiede quelle di I e U. Il vettore prova la forma. Mancano ancora i riferimenti e le regole native richieste da U. Il test CSV costruisce una busta di forma sintetica, non attesta la chiave tecnica. I verifica il file integrale e U ricontrolla chiave, asset, posizione, H e proiezione anche al replay.
* La decisione di occorrenza è separata dalle decisioni di lettura. Il test confronta H senza eventId, conclusioni e terminalità dei rami. UDP deve verificare audit THS HUMAN APPROVED, run e digest nativi, serializzare gli esiti e dimostrare il definitivo per APPLIED. RETRY_AUTHORIZED resta aperto. TERMINAL_DISCARD chiude solo l’occorrenza.
* Lupa esegue i filtri del bundle con OIDC, DER e schema APISIX simulati. Controlla il limite di richiesta e MaxResultBytes nell’envelope. I limiti di risposta 4096 B per controlli e lookup, 2 MiB per csv-evidence e 1 MiB per read sono dei proprietari. Il Gateway passa le risposte intere. La prova 413 a 1048577 byte usa il loopback TLS. Resta obbligatoria sul percorso nativo.
* I test leggono i quattro JSON dalla directory fixture o da `OUF_ROW_MODEL_VECTORS`. Per `test_mock_schema_39` fornire `OUF_ROW_MODEL_SCHEMA_DIR` con i due export pubblicabili `schema-v5.json` e `schema-v5-description.json`. Senza export il caso risulta saltato. Il vettore G contiene i pin. Il controllo completo sulla proiezione espansa resta di 39 e Onboarding.

### Esiti locali 44 sulla working tree da `a28aa4c`

`python -B -m pytest -p no:cacheprovider tests/test_row_model_gateway.py tests/test_row_model_v2_gateway.py tests/test_row_model_qualification.py tests/test_row_model_probe.py` ha dato 115 passati e un caso saltato per i due export di 39 assenti. Quattro H integrali e 43 descriptor senza scarti. Entro i limiti verificati i byte inoltrati sono identici. Le prove con un byte in eccesso usano il filtro Lua per le richieste e il server sintetico per la risposta read. Il ritorno con `python -B -m tests.row_model_return` ha superato i quattro casi selezionati. Le regressioni su release, R2B e dispatch MCP hanno superato 78 casi. I conteggi PET sotto sono sottoinsiemi. Le misure D-135 più avanti appartengono alla qualifica precedente.

## Parità con giro 25

Eseguire con Python del riferimento, PYTHONPATH vuoto e handoff originale disponibile in sola lettura.

```text
python -B tests/row_model_giro25.py <cartella-sprint-05>
python -B -m pytest -p no:cacheprovider tests/test_row_model_gateway.py tests/test_row_model_v2_gateway.py
python -B -m pytest -p no:cacheprovider tests/test_row_model_qualification.py
python -B -m pytest -p no:cacheprovider tests/test_row_model_probe.py tests/test_channel_neutral_system_status.py
python -B -m tests.row_model_return
```

Verificate prima le 51 H e l'identità binaria di 26 JSON v1 e 52 v2. Il generatore esegue il Python congelato `f286425e9be6c9a68926965d16d945416bd2a124` in directory temporanee, controlla il tag e confronta i risultati. Rimane la rinomina biunivoca dei namespace tecnici del generatore. Nessun adattamento dei JSON di partenza. La suite esegue sul bundle i controlli Lua di assess e attest e confronta i byte della richiesta, incluso il catalogo su attest. Le sigle V, R, P e B indicano VERIFICATO_SU_SCHEMA, DA_RIVEDERE, PASS e BLOCKED.

| Caso | Versioni | Atteso Python | Osservato sul trasporto | Scarto byte |
|---|---|---|---|---:|
| array | v1, v2 | V | V | 0 |
| array-errore | v1, v2 | R | R | 0 |
| attesa | v1, v2 | V | V prima di THS | 0 |
| csv | v1, v2 | P | P | 0 |
| csv-errore | v1, v2 | B | B | 0 |
| esclusione | v1, v2 | P | P | 0 |
| prima | v1, v2 | V | V | 0 |
| rettifica | v1, v2 | V | V | 0 |
| liste | v2 | P | P | 0 |
| decimali | v2 | P | P | 0 |

Il Gateway non calcola gli stati semantici. 31–33 verificano regole, mappa, nuova conferma e passaggio ad ATTESA_LOTTO. 34–35 confrontano lineage, triple e promozione. Prove OUF separate dai risultati Python.

| Estensione | Atteso | Osservato | Scarto |
|---|---|---|---|
| esempi v1 | 6 positivi, 9 negativi | stessi esiti e [motivi](../contracts/ouf.row-model.v1/esempi/motivi.json) nel validatore | 0 |
| esempi v2 | 13 positivi, 20 negativi | stessi esiti e [motivi](../contracts/ouf.row-model.v2/esempi/motivi.json) nel validatore | 0 |
| intento | H di PROPOSE e argomenti | coincide in reconcile | 0 |
| lotto sintetico e duplicato | esito ed esito-bloccato | due esiti e handoff mediati, digest ricalcolati solo sulla copia estesa | 0 sul trasporto |
| SCHEMA | stessi byte, hash proiezione diverso se cambia la descrizione | adapter reale con due risposte simulate, pin nativo invariato | vettore effettivo 39 da acquisire |

La selezione per nuova pratica e versione è del proprietario. Mantenere la terna `ouf.row-model.v2`, `ouf.mapping-bundle.v1`, `ouf.lot-outcome.v1` e i pin fino a fine pratica. Il Gateway chiude le buste conosciute e rifiuta versioni estranee. Rimangono al proprietario validazione ricorsiva, terna persistita, configurazione, decisioni native, blocco di downgrade e divieto di letture dopo revoca. Non pubblicare se manca una prova.

## Prova nativa predisposta, da eseguire con 37

La prova loopback usa TLS reale, due CA effimere, server simulato e nessun APISIX. Il client verifica diniego del certificato non fidato, 429 con Retry-After senza replay, limiti e rifiuto di un 200 troncato. L'integrazione richiede una composizione isolata già predisposta con immagini locali, rete senza uscita, issuer sintetico e trust privato. Non indirizzare questi comandi al sito.

La suite offline verifica anche la materializzazione di tutti e quattro i backend su host e porte distinti, con issuer, discovery e host privato separati.

1. Preparare separatamente il bundle e il listener. Nell'ambiente del gate APISIX esistente fornire `OUF_GATEWAY_RELEASE_BUNDLE`, `OUF_GATEWAY_RELEASE_COMMIT` e `GITHUB_RUN_ID` coerenti col generatore, `OUF_APISIX_LIVE_TEST=1`. Usare un runner Linux isolato con immagine APISIX già caricata. Il gate CI usa origine, pin e IAM sintetici e verifica anche la regressione di stato. Il diniego senza mTLS non attesta il percorso positivo sul listener privato.
2. Avviare mediante il banco 37 il profilo duale con certificati sintetici, policy di fonte e pin congelati, stesso manifest, listener privato indipendente e proprietari strumentati. Confrontare identificativi, scope, certificato, H e numero di richieste dai due lati. Per il limite, predisporre tre pratiche con risposta di 1048575, 1048576 e 1048577 byte prima del controllo del proprietario. Il banco deve esporre sia la richiesta privata MCP → APISIX sia la lettura attraverso MCP che restituisce i byte osservati. Ripetere dopo riavvio controllato, con nuove credenziali valide.
3. Il client usa il profilo sintetico temporaneo del banco e non effettua login, riavvio o provisioning. Il secondo comando di fase si usa dopo il riavvio. Confrontare dai log del banco le due istanze, una sola chiamata upstream sul 429, nessun accesso dopo revoca e zero mutazioni ripetute. In assenza di tali evidenze la qualifica resta aperta.

```text
python -B -m tools.gateway_release_bundle --output <bundle> --workflow-path .github/workflows/ci.yml --run-id <id> --include-row-model --include-row-model-v2 --include-row-model-exchange --check-site-profile <profilo-esecutore-sintetico.json>
python -B -m pytest -p no:cacheprovider tests/test_execute_apisix_live.py -k real_apisix
python -B -m tests.row_model_native --isolated-profile <profilo.json> --phase before
python -B -m tests.row_model_native --isolated-profile <profilo.json> --phase after
```

Il profilo sintetico dell'esecutore nel primo comando contiene
`gateway.values["iam.thsClientId"]` come nell'[esempio di configurazione](GATEWAY_RELEASE_BUNDLE.md#client-ths-per-laccesso-alle-colonne-csv).
La CI risolve il segnaposto con il proprio profilo sintetico per v2.

Il JSON del banco richiede `isolatedSynthetic=true`, `timeoutSeconds` positivo fino a 60, `ca` percorso PEM, `clients` mappa da nome a oggetto con percorsi `cert,key`, `phases.before` e `phases.after` mappe per nome del caso. Percorsi relativi alla cartella di profilo. Ogni caso contiene `url` HTTPS completa con porta esplicita, eventuale `client`, `headers` percorso JSON degli header sintetici e `body` percorso dei byte esatti. Un POST per caso, preceduto solo per CSRF dal GET trusted. Nessun redirect o retry. Disaccoppiare host pubblico, trusted e privato. I riferimenti di installazione a issuer, realm, discovery URL, audience, chiavi, servizi, reti, CIDR, porte e client provengono dal profilo di 37, anche con IAM esterno. Non salvare i valori nel repository.

| Caso | Preparazione e verifica |
|---|---|
| anonymous, status | stessa URL, stessa chiamata di stato senza credenziali e poi con bearer, 401 e 200 |
| catalog, untrusted, expired | POST vuota con token valido, stesso token con certificato di altra CA, stesso client con token scaduto. Verificare anche la causa TLS sul server |
| crossed | stesso bearer, URL e corpo del catalogo, certificato fidato di altro client, atteso 403 |
| tampered | fornire delega valida sulla rotta privata. Il client ne modifica un byte e richiede 401/403 |
| rate | preparare il 429 del proprietario e indicare retryAfter in secondi. Attesi Problem Details e header identico |
| csrf-invalid, csrf-legacy, csrf-valid | stessa configurazione con bearer HUMAN e issueUrl HTTPS sulla stessa origine del POST. Il GET deve emettere un solo __Host-OUF-SEM-XSRF Secure con Path=/ senza Domain. Si prova il token discordante, poi il secondo header vietato, poi la coppia concorde. Attesi 403, 403, 204. La sessione del frontale rimane separata |
| below, exact, above | ogni caso contiene due vettori private e chain. Nei primi due includere sha256 esadecimale dei byte attesi su ogni tratto, nel terzo overflowCode del proprietario. Necessario diniego esplicito 413 con codice e corpo di errore ridotto. Mai 200 parziale |
| after | ripetere anonymous, status, catalog e le tre coppie dimensionali |

I controlli su scadenza, 429 e identità richiedono riscontri dai componenti effettivi. Occorrono inoltre il vettore 39 e il confronto tra host privato e storico per review-prepare, la registrazione delle identità in 37, l'emissione del cookie da Semantic e la rotazione delle chiavi. Il superamento del solo client non chiude questi punti.

## Ritorno D-080

Predecessore tecnico di prova #153 `ba3708297639168f0fe1397a10213286f5116419` con #154, solo batch-start. Lo script legge l'archivio Git locale senza cambiare branch. Genera e ripristina lo ZIP salvato in area temporanea, verifica i file con SHA256SUMS e la riproducibilità del bundle. SHA-256 locale bundle.json con metadati sintetici `f3dbbeda812367388c0d148a0a1c3d9acafa2c06aa885ad528e836ade12f8d99`. Dopo attività v1/v2 e avvio firmato candidato riapre l'audit SQLite con il codice precedente, legge e scrive e riesegue quattro prove del predecessore su listener, D-129, replay ed indisponibilità. Nessuna migrazione o nuova dipendenza SQL. Restano `gateway_operational_incident` e `analysis_batch_audit_v1`. Il banco locale inizializza solo la precondizione minima del registro operativo.

Prima di aprire nuove pratiche occorrono i pin reali e i grant. Al ritorno bloccare nuovi avvii, mantenere revoche e ACK fino a drenaggio o isolamento e verificare assenza di scrittori tardivi. Con 37 ripristinare predecessore realmente installato, profilo, chiavi e listener, verificare ogni replica e riprovare letture, scritture, retry e revoche v1 sui PostgreSQL dei proprietari popolati dopo migrazioni e scritture candidate. Nessun SQL inverso. Immagini e ritorno operativo non attestati.

## D-135 §4 · misura locale per 33/37

`python -B -m tests.row_model_load <nuovo-file.csv> --seed 36 --count 3000 --clients 100`. Python 3.12, Lupa, stesso processo, 100 client asincroni su un event loop, 3000 ID logici, 1000 nomi di campo divisi in pagine da 8 nella controparte simulata. Una selezione per ID. Ritardo uniforme 40–100 ms per chiamata prima del cronometro. La misura include l'allestimento del simulatore, i controlli Lua e la verifica delle ricevute dove previste. Non comprende il ritardo, la risposta reale, il DB, la scansione dei 1000 campi o la latenza del sito. Due gruppi da 1500 con drenaggio completo e rigenerazione dello stesso profilo fra i gruppi. Le durate di ciascun gruppo includono le attese simulate. Il ricaricamento è locale, senza riavvio dei servizi.

| Tratto | N spento / acceso | p99 spento ms | p99 acceso ms |
|---|---:|---:|---:|
| ingresso stato | 3000 / 3000 | 1,109 | 1,450 |
| richiesta read per pagina | 0 / 3000 | N/D | 6,687 |
| invio propose | 0 / 3000 | N/D | 6,406 |
| invio ritiro UDP | 0 / 3000 | N/D | 1,922 |
| decisione THS, ACK durevole e visibilità | 0 / 0 | N/D | N/D |

Spento le rotte private sono assenti. Drenaggi spento 1,350 e 1,322 s, ricaricamento 0,824 s. Acceso 15,475 e 15,995 s, ricaricamento 0,969 s. Zero errori su 15000 campioni, nessuna richiesta pendente al termine. 429 sotto carico N/D perché il simulatore non esegue il rate limiter. Il 429 è provato separatamente. Nel CSV allegato una riga per correlazione, colonne per classe, p99 di rango 2970. Lo script produce una riga per chiamata con la stessa chiave di correlazione. La chiave è locale al banco, non una traccia distribuita già rilevata. SHA-256 del CSV con terminatori LF `0171c3dbc81bbfe65edfbf23e33568e96db5f5f2dbd00386669ee913d6653193`. Ripetere sul candidato congelato con DB popolati e riavvio delle repliche. Nessuna soglia p99.

## Registro D-065 e rinvii D-082

| Voce nuova | Tipo, contenuto, segreti | Cattura e ripristino |
|---|---|---|
| --include-row-model-exchange | booleano CLI spento, richiede v2, nessun segreto | registrare con manifest e flag precedenti, rigenerare e verificare SHA256SUMS |
| gateway.rowModel.semanticOriginUrl | origine HTTPS esatta, senza path né slash finale, stringa senza segreti proiettata in desc. Sostituisce semanticSessionCookie. Nome cookie fisso, nessun valore salvato | acquisire revisione del frontale e profilo, ripristinare insieme e riprovare GET/POST |
| gateway.rowModel.clientCertSha256.{role} | stringhe hex minuscole da 64 caratteri dei certificati DER foglia per onboarding, semantic, mcp, ingestion, udp e con exchange authorization. Nessuna chiave privata | salvare pin e revisione del trust privato. Drenare prima della rotazione, ripristinare mapping e certificati validi da custodia, riprovare identità incrociate |
| iam.workloadClients.authorization, tenant_id, source_id | identificativo e mapping IAM di claim stringa. Nessun bearer nel profilo | catturare revisione e associazioni ai certificati. Ripristinare prima dei grant e verificare issuer, audience, tenant e fonte |
| 25 binding exchange, v2 e RAW | descriptor HTTPS, host privato, nodi, porte, URI, capability e limiti. Nessun segreto, riferimenti OIDC esterni | acquisire profilo, revisione, ZIP e SHA256SUMS. Ripristinare insieme listener e binding dopo drenaggio, verificare singola via RAW e accesso storico |
| OUF_ROW_MODEL_VECTORS, OUF_ROW_MODEL_SCHEMA_DIR, campioni CSV | percorsi e JSON/CSV di prova sintetici senza segreti, nessuna dipendenza runtime | ricreare da checkout ed export isolati, verificare H integrali e pin di G |
| effects | SQLite effimero dei test, ID, H, ricevute, progressi sintetici senza segreti | riaprire lo stesso DB nella prova di crash. Per riprodurre rigenerare da fixture, nessun backup operativo |
| argomenti giro25, load e return | cartella input, percorso CSV, interi seed/count/clients, ZIP e SQLite temporanei, soli dati sintetici | ricreare da checkout e pin. Nessun archivio aggiuntivo in esercizio |
| --isolated-profile, --phase e campi del banco sopra | percorso JSON, stringa before/after, parametri TLS, riferimenti client, issueUrl e casi. I file referenziati possono contenere chiavi, token e sessioni sintetiche | conservare solo schema, riferimenti e misure minimizzate. Ricreare materiale effimero nel banco isolato, nessuna cattura dei segreti |

| Matrice del coordinatore | Evidenza locale | Da chiudere |
|---|---|---|
| PET-gateway-005, riga 19 | `python -B -m pytest -p no:cacheprovider tests/test_row_model_qualification.py tests/test_row_model_probe.py` 58 passati e uno saltato (39), matrice, pin incrociati e mTLS loopback | profilo APISIX e IAM installato, dinieghi e selettori opachi ai proprietari |
| PET-gateway-043, riga 62 | `python -B -m pytest -p no:cacheprovider tests/test_mcp_dispatch.py -k retry_after` 3 passati, più probe loopback, Problem Details 429, Retry-After e una chiamata | ripetere sul percorso composto con conteggio upstream |
| PET-gateway-047, riga 66 | `python -B -m pytest -p no:cacheprovider tests/test_row_model_v2_gateway.py tests/test_row_model_probe.py -k "csrf or probe"` 2 passati, HUMAN, origine, coppia XSRF e dinieghi | sessione reale del frontale, validazione Semantic e conferme THS con 31/32/37/38 |

Nessuna modifica alla matrice esterna. Il report locale e le prove sono predisposti per review e pubblicazione a cura del coordinatore.
