# Cataloghi esterni CSV · Gateway 1290 e 1298

Il profilo è spento nel pacchetto pubblicato. L'installazione seleziona la versione
su entrambi i canali, come descritto in [RELEASE_OPTIONS](RELEASE_OPTIONS.md).
La selezione V2 richiede la compatibilità degli owner verificata in installazione.
Prima di attivare il profilo occorre provare la revoca fino al trasporto esterno.
Il Gateway non rileva da solo le versioni remote.

## Contratto e confini

| Passo | Vincolo applicato |
| --- | --- |
| §3.1 e §3.2 | Il canale delegato `row-model/read` accetta `MEANING_METADATA_V2`. Le risposte ammesse sono `ALLOWED`, `WAIT_CLASSIFICATION`, `WAIT_HUMAN` e `LOCAL_ONLY`, ciascuna con schema chiuso. Solo la prima contiene parole. La classificazione e l'identità dell'operazione restano di Onboarding. |
| §3.4 | Lua e worker batch verificano la richiesta originale, il mandato o la delega e il permesso di lettura. Rileggono i sette campi di `MeaningEvidenceV2` tramite POST privato su `row-model/meaning-metadata/verify` con certificato client, token di servizio e delega firmata sull'esatto corpo. |
| §3.4 | Onboarding lega issuer, subject e tenant alla pratica. Il Gateway confronta tenant, pratica, revisione, ordinale, operazione, generazione, entrambe le liste e impronta. Ricalcola SHA-256 sul documento canonico senza `evidenceHash`. La lettura confronta anche il profilo richiesto, il mandato batch anche asset e profilo. Il comando interattivo non contiene questi ultimi riferimenti separati, inclusi nell'impronta. |
| §3.4 e D-235 | Semantic riceve sei argomenti e la ricevuta interna firmata sul corpo inoltrato. Solo la ricevuta porta origine V2, operazione, generazione, `CSV_D235_RESIDUAL_V1` e impronta. Semantic consulta nell'ordine OntoPiA, termini comuni ouf e cataloghi europei prima di proporre un termine nuovo. Le chiavi di trasporto MCP possono essere UUID indipendenti. La chiave applicativa `batch:` con 64 cifre esadecimali rimane invariata anche nel worker. |
| §3.5 | Il relay esistente accetta la grammatica SPARQL e le letture RDF configurate. Il canale di uscita usa l'identità di servizio Semantic. Non trasmette al catalogo la ricevuta, la delega o i riferimenti della pratica. |
| §3.11–3.14 e D-155 | Ogni ammissione comporta una verifica nuova, senza cache della decisione. La ricevuta vale al massimo 30 secondi e non supera la scadenza dell'autorità. Un errore temporaneo restituisce attesa e `Retry-After`. L'owner del lavoro persistente gestisce attesa, incidente e ripresa. Il Gateway non aggiunge una coda, un limite di tentativi o un rinnovo del mandato. La V2 rifiuta prove V1 anche durante un guasto. Le richieste locali non ottengono una provenienza esterna. |

## Decisione A del 31 dicembre · rilettura prima di ogni uscita

Solo con `--csv-external-discovery-v2` il Gateway genera `row-model-meaning-current`
sull'host privato. Semantic chiama
`POST /api/internal/v2/onboarding/row-model/meaning-metadata/current`
prima di ogni invio, anche per fallback, lettura RDF, ripresa e riavvio.
La ricevuta iniziale non sostituisce questa lettura. Onboarding risolve i
selettori e verifica pratica, richiesta di approvazione, generazione, impronta,
mandato, accesso alla fonte e validità del lessico.

| Messaggio JSON | Campi obbligatori ed esclusivi |
| --- | --- |
| Richiesta | `contract=MeaningAuthorityV1`, `tenantId`, `operationId`, `classificationGeneration`, `evidenceHash` |
| Risposta 200 | `contract=MeaningAuthorityV1`, `operationId`, `classificationGeneration`, `evidenceHash`, `state` |

Entrambi i corpi hanno un limite di 1 KiB. I tre identificativi seguono
`MeaningEvidenceV2` e devono coincidere. Campi duplicati o aggiuntivi, numeri
non interi nella rappresentazione originale e risposte incoerenti bloccano
l'uscita. Solo `CURRENT` consente l'invio. `REVOKED` e `STALE` chiudono la
generazione. Nessuna decisione viene memorizzata nella cache.

Il chiamante presenta il certificato registrato per Semantic, un bearer
`SERVICE` del tenant richiesto e il solo scope `ouf.onboarding.row-model.evidence.read`
di `csv-evidence`. Un token vincolato a `source_id` è respinto.
La quota dedicata usa `gateway.rateLimits.rowModel.count` e
`gateway.rateLimits.rowModel.timeWindowSeconds`. Una sola chiamata HTTPS
con mTLS usa l'host di Onboarding, `gateway.rowModel.meaningVerifyPort`
e il token riletto da `gateway.rowModel.meaningTokenFile`. I timeout per
connessione, invio e lettura sono rispettivamente 3, 3 e 15 secondi.

Il Gateway costruisce le intestazioni JSON, il proprio bearer e
`X-OUF-Source-Api-Receipt`. Usa la stessa chiave Onboarding e lo stesso dominio
`ouf-source-api-owner-v1.` di `verify`. La firma lega POST, percorso, SHA-256
dei byte canonici, tenant, issuer, audience, workload e subject di servizio.
La ricevuta usa `ouf.onboarding.meaning-metadata.current` come capability,
`operationId` come chiave, ruoli vuoti e nessun ACR umano. Scade entro 30
secondi e al più alla scadenza del bearer. Nessuna intestazione ricevuta
dal chiamante entra nella richiesta privata.

Il Gateway conserva gli stati 408, 425, 429 e 5xx di Onboarding e un
`Retry-After` valido, anche in formato data HTTP. Sostituisce il corpo di
errore con una risposta chiusa e usa 5 secondi in assenza di indicazioni
valide. Il 408 viene scritto prima di terminare Lua per evitare che Nginx
chiuda il socket. Timeout di trasporto e indisponibilità IAM conducono
all'attesa. I rifiuti 401/403 non provano un rinnovo del token. Semantic può
attendere solo se ha evidenza del rinnovo. Un file del token mancante o
malformato indica un errore di configurazione. Il Gateway non ripete la
chiamata. Semantic gestisce incidente e ripresa automatica D-155.

## Prove riproducibili

`tests/test_gateway_1298.py` verifica gli hook Lua del pacchetto con trasporto
simulato, la firma, gli stati, i limiti e il confronto con le impronte del
profilo pubblicato prima di 1298. La prova PostgreSQL
`TestMeaningAuthority.test_postgres_generation` usa le stesse variabili e gli
stessi due documenti indicati sotto. Legge i selettori reali e simula le
risposte di Onboarding. Restano da verificare insieme ai due servizi il
formato della ricevuta di servizio, i rispettivi timeout e il blocco di ogni
uscita dopo revoca. Il comportamento HTTP del 408 richiede anche la prova
sulla versione di APISIX installata.

`tests/test_gateway_1290.py` esegue il Lua del pacchetto, il listener batch in
memoria, la pausa simulata di tre ore, il riavvio e la revoca. Verifica anche le
impronte dei tre file del pacchetto precedente con la funzione spenta. Il vettore
con V1 attiva dipende dalla versione Unicode incorporata nel Lua.

`tests/fixtures/external-v2.json` riunisce i documenti comuni a
`src/test/resources/discovery/external-v2.json` di Onboarding 1288 e Semantic
1289. Le basi di schema, batch e chiave servono a riprodurre le impronte delle
fixture. MCP 1253 implementa ancora la V1 in `meaning_metadata.go`.

Per la cattura offline `external-v2-sparql.json`, la classe compilata
`SemanticDiscoveryDelegation` di Semantic 1289 ha verificato la ricevuta del Lua
e rifiutato il corpo con una parola cambiata. Il contesto con origine verificata
è passato a `LiveCatalogProvider.searchWithNamespaceFilter` con risposta vuota
in memoria. `BoundedGatewayClient.postForm` ha registrato un modulo. In questo
caso `ItalianDiscoveryText` esclude la parola generica «oggetto» e usa
`color*` per «colore». La prova Python riproduce il modulo catturato attraverso
il Lua di uscita e confronta i byte HTTP del relay su socket simulato. Non è
una prova della catena di autorizzazione di un job Semantic persistito.

La prova facoltativa `test_postgres_generation` usa `OUF_TEST_DISCOVERY_DSN`
per un database sintetico Onboarding V140 in sola lettura. Impostare
`OUF_TEST_DISCOVERY_DOCUMENTS` sul percorso di un array JSON con i due documenti
`ALLOWED` più recenti della stessa pratica e colonna del tenant di prova `t1`,
prima il precedente, poi il corrente. La prova confronta la persistenza e simula
la risposta dell'owner con il documento corrente.
