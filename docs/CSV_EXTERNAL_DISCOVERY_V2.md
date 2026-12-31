# Cataloghi esterni CSV · Gateway 1290

Il profilo è spento nel pacchetto pubblicato. L'installazione seleziona la versione
su entrambi i canali, come descritto in [RELEASE_OPTIONS](RELEASE_OPTIONS.md).
La selezione V2 richiede la compatibilità degli owner verificata in installazione.
Il Gateway non rileva da solo le versioni remote. Non attivare il profilo finché
manca la verifica di autorità prima di ciascuna uscita descritta sotto.

## Contratto e confini

| Passo | Vincolo applicato |
| --- | --- |
| §3.1 e §3.2 | Il canale delegato `row-model/read` accetta `MEANING_METADATA_V2`. Le risposte ammesse sono `ALLOWED`, `WAIT_CLASSIFICATION`, `WAIT_HUMAN` e `LOCAL_ONLY`, ciascuna con schema chiuso. Solo la prima contiene parole. La classificazione e l'identità dell'operazione restano di Onboarding. |
| §3.4 | Lua e worker batch verificano la richiesta originale, il mandato o la delega e il permesso di lettura. Rileggono i sette campi di `MeaningEvidenceV2` tramite POST privato su `row-model/meaning-metadata/verify` con certificato client, token di servizio e delega firmata sull'esatto corpo. |
| §3.4 | Onboarding lega issuer, subject e tenant alla pratica. Il Gateway confronta tenant, pratica, revisione, ordinale, operazione, generazione, entrambe le liste e impronta. Ricalcola SHA-256 sul documento canonico senza `evidenceHash`. La lettura confronta anche il profilo richiesto, il mandato batch anche asset e profilo. Il comando interattivo non contiene questi ultimi riferimenti separati, inclusi nell'impronta. |
| §3.4 e D-235 | Semantic riceve sei argomenti e la ricevuta interna firmata sul corpo inoltrato. Solo la ricevuta porta origine V2, operazione, generazione, `CSV_D235_RESIDUAL_V1` e impronta. Semantic applica l'ordine della ricerca. Le chiavi di trasporto MCP possono essere UUID indipendenti. La chiave applicativa `batch:` con 64 cifre esadecimali rimane invariata anche nel worker. |
| §3.5 | Il relay esistente accetta la grammatica SPARQL e le letture RDF configurate. Il canale di uscita usa l'identità di servizio Semantic. Non trasmette al catalogo la ricevuta, la delega o i riferimenti della pratica. |
| §3.11–3.14 e D-155 | Ogni ammissione comporta una verifica nuova, senza cache della decisione. La ricevuta vale al massimo 30 secondi e non supera la scadenza dell'autorità. Un errore temporaneo restituisce attesa e `Retry-After`. L'owner del lavoro persistente gestisce attesa, incidente e ripresa. Il Gateway non aggiunge una coda, un limite di tentativi o un rinnovo del mandato. La V2 rifiuta prove V1 anche durante un guasto. Le richieste locali non ottengono una provenienza esterna. |

### Punto aperto per l'attivazione

In Semantic 1289, `MeaningAuthority.current` riceve lo scope dell'identità,
l'origine firmata e le parole. Senza adattatore, `MeaningAuthority.require` ferma
l'uscita V2. La ricevuta del §3.4 omette `practiceRef`, `revision` e `ordinal`
richiesti da `MeaningMetadata.Query.parseRequest` in Onboarding 1288. Una ricevuta
scaduta non fornisce neppure una delega corrente. Il relay riceve una query
o un URI e non può risalire da solo all'operazione.

Si propone di concordare una rilettura autenticata per scope, operazione,
generazione e impronta, con risoluzione dei selettori presso Onboarding e verifica
dell'autorità corrente e delle parole. Semantic deve eseguirla prima di ogni
invio, compresi fallback, ripresa e fetch RDF. Occorre provare la revoca sul
percorso integrato fino al trasporto. Il formato congelato resta invariato.

## Prove riproducibili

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
