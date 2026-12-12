# Task 36 · Qualifica del Gateway

**Esito parziale. Profilo consegnato spento.** Tutte le evidenze sono locali e sintetiche. Non è stato eseguito alcun test sul sito. La catena APISIX → proprietario → MCP resta da attestare. Vedere anche [percorsi e capability](ROW_MODEL_GATEWAY.md) e [campioni per 33/37](row-model-samples.csv).

## Composizione per 37 e 38

Grafo Git locale verificato nella direzione #154 `f94ef41` → #153 `ba37082` → #155 `f8b6cfe` → #156 `609e92f`. #153 contiene il packaging. Il test costruisce uno ZIP locale con `bundle.json`, `manifest.json`, `SHA256SUMS`, verifica le impronte e l'assenza del listener. Verificare a parte ZIP pubblicato e digest dell'immagine authority con comando `analysis-batch`, profilo e mTLS. T2 e il suo dispatch restano indipendenti. Nessuna deroga D-131 implicita.

| Flag generatore | Rotte private row-model | Firma asset D-129 | Firma API_SCHEMA |
|---|---:|---|---|
| nessuno | 0 | no | no |
| `--include-analysis-batch-start` | 0 | sì | no |
| `--include-row-model-v2` | 24 | no | no |
| v2 + batch-start | 24 | sì | no |
| `--include-row-model` con o senza batch-start | 7 | sì | sì |
| row-model + v2 | 24 | sì | sì |
| row-model + v2 + `--include-row-model-exchange` | 30 | sì | sì |
| exchange senza v2 | generazione negata | — | — |

Il flag di firma incorpora il supporto batch. Vale sempre il consenso separato del listener `rowModelEnabled`. Il manifest MCP conserva SHA-256 `9973171034251963ad5314c3565653fdbe9f6a533abf869499b28d15f1286aee`. Nessun nuovo ITEMS o run. La firma BATCH_V1 lega solo mode, discoveryKind API_SCHEMA, discoveryVersion intera 1, commandKey UUIDv4 e unitProfileRef. Il listener verifica la firma HUMAN, l'unità e la prova MCP. Authorization riceve commandKey, issueKey, unità e coppia di discriminatori su issue. Su expire riceve mandato, generazione, analisi, versione attesa, motivo, correlazione e stessa coppia. Non si aggiungono campi al protocollo storico. Verificati coppie miste o incomplete, dispatch API negato, replay senza prova fresca, scadenza, revoca e firma asset CSV/XLSX.

## Matrice dei confini

Tutte le righe private usano il profilo duale. Le identità SERVICE richiedono client distinto, scope specifico, tenant e mTLS. HUMAN delegato richiede MCP, contesto HUMAN e ricevuta su metodo, path, capability e SHA-256 dei byte. Gli scope esatti e i prefissi sono nella [tabella delle rotte](ROW_MODEL_GATEWAY.md). Gli esiti indicano i controlli locali su Python/Lua e controparti simulate. **Nativa APISIX/IAM da eseguire per ogni riga.**

| Rotta | Identità | Limite richiesta | Esito locale |
|---|---|---:|---|
| POST /mcp, stato | OIDC mcp.connect | 4 MiB | senza bearer 401 in Lua, binding operativo separato da /mcp |
| POST /catalog | Onboarding | vuoto | accetta vuoto, nega oggetto |
| /assess, /attest | Onboarding, Semantic rispettivamente | 2 MiB | pin e byte conservati, rifiuto versione estranea e osservazioni SCHEMA |
| /catalog-changed, /csv-evidence | Semantic | 64 KiB | eccesso negato, controllo snapshot CSV presso Onboarding |
| /project, /propose | MCP delegato prepare | 64 KiB | rifiuto capability, path e delega errati |
| /read, /reconcile | MCP delegato read, anche prepare sul secondo | 64 KiB | envelope oltre limite negato, intento invariato, read dichiara massimo 1 MiB |
| review-prepare privato | MCP delegato managed | 64 KiB | firma binding v2, storico separato a 3 MiB |
| /codelist | Onboarding | 2 MiB | PAIR senza descrizione respinto |
| catalog-changed/retry | HUMAN con sessione Semantic | 8192 B | doppioni e vecchio header negati, token errato respinto da Semantic simulato |
| pubblicazione attiva, resolve pubblicazione e mapping | Ingestion o UDP | GET vuota | selettore e query chiusi, grant nativo richiesto |
| mapping-evidence/resolve | Ingestion | GET vuota | UDP negato |
| mapping-compatibility verso I/U | Onboarding | 2 MiB | busta unica, alias e deriva major negati, due attestazioni simulate |
| lot-distinct/resolve | Onboarding | 2 MiB | campo, criterio, periodo e hash inoltrati |
| lake/objects storico | Ingestion, datalake.write | 10 MiB | byte e chiave invariati, ricevuta estesa simulata |
| lot-outcomes verso O/U, lot-handoffs verso U | Ingestion | 2 MiB | entrambi i lotti, chiave e occorrenza per handoff, zero retry |
| handoff-outcomes, handoffs/api:… | Ingestion | GET vuota | after=0 ammesso, limite 1–200, query duplicate o alterate negate |
| decisions da O o Authorization verso I/U | SERVICE del produttore | 64 KiB | identità, scope, fonte, scadenza JWT e chiave verificati |
| withdrawals da O verso I/U | Onboarding | 64 KiB | due bundle, gap, inversione, replica, ACK perso e conflitto provati |

Il Gateway non deduce il risultato finale dall'ACK. UDP deve risolvere fonte e run sull'intake API, fornire conclusioni, decisione, occorrenza e digest dell'item. Ingestion deve controllarli prima del checkpoint. Per RAW servono ancora la risposta UDP reale con objectRef, contentHash, durable, typeCode e state e la verifica di 34 su zona, tipo, digest e stato VERIFIED o COMPACTED. La rotta storica resta invariata.

## Raccordo proposto per 32, 34, 35, 36 e 37

Usare [lo stesso vettore](../tests/fixtures/row-model-exchange.json) prima di abilitare exchange. H dell'intero JSON `sha256:82ab2d2cfbd1cb4e1ad8f57e67c1a3da7e609f3ab12efc46d2e4493a798eb2b5`. Sono proposti i nomi dei campi, i path, il claim di fonte, gli scope, il limite e la risposta diretta. Non sono ancora congelati dai produttori.

* POST privato `/api/internal/v1/{recipient}/row-model/{producer}/{kind}`, scope `ouf.{recipient}.{producer}.{kind}.write`. Recipient è ingestion o udp. Producer è onboarding o authorization per decisions e solo onboarding per withdrawals. Ogni binding HTTPS risolve il proprio servizio. Richiedere mTLS in ingresso, verifica del server upstream e certificato client Gateway installato da 37. Il marker NGINX da solo non prova l'identità di un client OAuth. Verificare l'associazione certificato-client e il diniego incrociato in IAM.
* Il JWT deve portare `source_id` e `tenant_id` uguali al corpo. Sulle rotte storiche controllare sempre i grant correnti presso il destinatario, anche quando il riferimento è opaco. La chiave unica `Idempotency-Key` è eventId. Conservare i byte originali. H del corpo usa JSON canonico contrattuale, diverso dal digest dei byte della delega.
* V61 conserva `sequence` di fonte, UUID `version` opaco ed effectiveAt. La seconda versione del vettore è lessicograficamente minore. Le decisioni hanno authoritySequence e authorityVersion separate per autorità, tenant, fonte, bundle e occorrenza. I destinatari devono negare lo scope se il flusso non è autentico, continuo o fresco. La finestra temporale del simulatore non è una policy di produzione.
* Risposta dopo commit di ogni destinatario con `eventId,bodyHash,receiptRef,duplicate`. La ricevuta rimane stabile. Perdere un ACK lascia aperta la consegna di quel destinatario. Il Gateway non pubblica una rotta di callback e non conserva un outbox. Nessun replay automatico. Il produttore riconcilia l'effetto ambiguo e applica il budget finito persistente solo su operazioni deduplicate. Un diniego prevale su replay, cache e riarmo. Nessun riarmo attribuito al Gateway.
* Nel simulatore SQLite un errore prima del commit annulla l'effetto. Dopo commit si perde la risposta, si riapre il DB e il replay identico ritrova la ricevuta. La stessa chiave con H diverso è un conflitto. Le prove non dimostrano continuità, fencing, budget e failover nei DB dei proprietari.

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

1. Preparare separatamente il bundle e il listener. Nell'ambiente del gate APISIX esistente fornire `OUF_GATEWAY_RELEASE_BUNDLE`, `OUF_GATEWAY_RELEASE_COMMIT` e `GITHUB_RUN_ID` coerenti col generatore, `OUF_APISIX_LIVE_TEST=1`. Usare un runner Linux isolato con immagine APISIX già caricata. Il gate esistente usa IAM sintetico e verifica anche la regressione di stato. Non attesta l'intera catena.
2. Avviare mediante il banco 37 il profilo duale con certificati sintetici, policy di fonte e pin congelati, stesso manifest, listener privato indipendente e proprietari strumentati. Confrontare identificativi, scope, certificato, H e numero di richieste dai due lati. Per il limite, predisporre tre pratiche con risposta di 1048575, 1048576 e 1048577 byte prima del controllo del proprietario. Il banco deve esporre sia la richiesta privata MCP → APISIX sia la lettura attraverso MCP che restituisce i byte osservati. Ripetere dopo riavvio controllato, con nuove credenziali valide.
3. Il client usa il profilo sintetico temporaneo del banco e non effettua login, riavvio o provisioning. Il secondo comando di fase si usa dopo il riavvio. Confrontare dai log del banco le due istanze, una sola chiamata upstream sul 429, nessun accesso dopo revoca e zero mutazioni ripetute. In assenza di tali evidenze la qualifica resta aperta.

```text
python -B -m tools.gateway_release_bundle --output <bundle> --workflow-path .github/workflows/ci.yml --run-id <id> --include-row-model --include-row-model-v2 --include-row-model-exchange
python -B -m pytest -p no:cacheprovider tests/test_execute_apisix_live.py -k real_apisix
python -B -m tests.row_model_native --isolated-profile <profilo.json> --phase before
python -B -m tests.row_model_native --isolated-profile <profilo.json> --phase after
```

Il JSON del banco richiede `isolatedSynthetic=true`, `timeoutSeconds` positivo fino a 60, `ca` percorso PEM, `clients` mappa da nome a oggetto con percorsi `cert,key`, `phases.before` e `phases.after` mappe per nome del caso. Percorsi relativi alla cartella di profilo. Ogni caso contiene `url` HTTPS completa con porta esplicita, eventuale `client`, `headers` percorso JSON degli header sintetici e `body` percorso dei byte esatti. POST singolo, nessun redirect. Disaccoppiare host pubblico, trusted e privato. I riferimenti di installazione a issuer, realm, discovery URL, audience, chiavi, servizi, reti, CIDR, porte e client provengono dal profilo di 37, anche con IAM esterno. Non salvare i valori nel repository.

| Caso | Preparazione e verifica |
|---|---|
| anonymous, status | stessa URL, stessa chiamata di stato senza credenziali e poi con bearer, 401 e 200 |
| catalog, untrusted, expired | POST vuota con token valido, stesso token con certificato di altra CA, stesso client con token scaduto. Verificare anche la causa TLS sul server |
| tampered | fornire delega valida sulla rotta privata. Il client ne modifica un byte e richiede 401/403 |
| rate | preparare il 429 del proprietario e indicare retryAfter in secondi. Attesi Problem Details e header identico |
| csrf-invalid, csrf-valid | vettori uguali con sessione, token e facoltà HUMAN. Prima il client altera il token e richiede 403, poi pretende 204 |
| below, exact, above | ogni caso contiene due vettori private e chain. Nei primi due includere sha256 esadecimale dei byte attesi su ogni tratto, nel terzo overflowCode del proprietario. Necessario diniego esplicito 413/422/502 con codice e corpo di errore ridotto. Mai 200 parziale |
| after | ripetere anonymous, status, catalog e le tre coppie dimensionali |

I controlli su scadenza, 429 e identità richiedono riscontri dai componenti effettivi. Occorrono inoltre il vettore 39 e il confronto tra host privato e storico per review-prepare, la registrazione delle identità in 37, l'emissione della sessione da Semantic e la rotazione delle chiavi. Il superamento del solo client non chiude questi punti.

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
| gateway.rowModel.semanticSessionCookie | stringa obbligatoria sul duale, solo nome __Host-, nessun valore di sessione | salvare nome nel profilo e ripristinare con configurazione Semantic corrispondente |
| iam.workloadClients.authorization e source_id | identificativo client e claim stringa di fonte del profilo exchange, nessun bearer in configurazione | conservare mapping IAM e revisione, ripristinare prima dei grant, riverificare trust e scope |
| vettore exchange e campioni CSV | JSON e CSV sintetici, nessun segreto | conservare nel repository con revisione del test, verificare H e ranghi p99 |
| argomenti giro25, load e return | cartella input, percorso CSV, interi seed/count/clients, ZIP e SQLite temporanei, soli dati sintetici | ricreare da checkout e pin. Nessun archivio aggiuntivo in esercizio |
| --isolated-profile, --phase e campi del banco sopra | percorso JSON, stringa before/after, parametri TLS e casi. I file referenziati possono contenere chiavi, token e sessioni sintetiche | conservare solo schema, riferimenti e misure minimizzate. Ricreare materiale effimero nel banco isolato, nessuna cattura dei segreti |

| Matrice del coordinatore | Evidenza locale | Da chiudere |
|---|---|---|
| PET-gateway-005, riga 19 | tests/test_row_model_probe.py:14 e tests/test_row_model_qualification.py:152 | controlli positivo e negativo sul profilo installato |
| PET-gateway-043, riga 62 | tests/test_mcp_dispatch.py:124, Problem Details, Retry-After e una chiamata. Loopback in tests/test_row_model_probe.py:14 | ripetere sul percorso composto |
| PET-gateway-047, riga 66 | tests/test_row_model_v2_gateway.py:363, HUMAN, sessione e CSRF simulati | sessione reale, conferme THS e dinieghi completi a cura di 31/32/37/38 |

Nessuna modifica alla matrice esterna. Il report locale e le prove sono predisposti per review e pubblicazione a cura del coordinatore.
