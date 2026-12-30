# ouf.exchange-extensions.v1

[extends.json](extends.json) è l'indice inverso. Cercare il percorso relativo a
`contracts/` del documento di partenza e applicare le sole alternative del suo
elenco alla porta indicata sotto. I riferimenti sono esterni per conservare i
byte delle consegne. Le impronte LF di questo pacchetto sono in
[`config/shared-contracts.json`](../../config/shared-contracts.json).

Ogni chiave di [vectors.json](vectors.json) seleziona il frammento omonimo
`#/$defs/<chiave>` di [extensions.schema.json](extensions.schema.json)
(JSON Schema 2020-12). Validare il frammento nel proprio contesto. Gli esempi
`valid` e `invalid` riguardano il valore dichiarato. Le regole di correlazione
sono ulteriori requisiti. Vietati campi aggiuntivi, chiavi duplicate e letture
di dati riservati in chat. La negoziazione, la delega e le autorizzazioni della
porta di origine rimangono obbligatorie.

## Sonde di primo lotto e ricontrollo

Per `ouf.codelist-exchange.v1`, v2 e v3 estendere in memoria solo le risposte HTTP 200
a `PROBE_READ` e `PROBE_MANDATE`. Alla risposta sana congelata con `CURRENT` si
affianca, rispettivamente, `terminalREAD` o `terminalMANDATE`. UDP produce
`ouf.codelist.probe-read-terminal.v1` con REVOKED, DELETED, SUPERSEDED o STALE_TARGET.
Onboarding produce `ouf.codelist.probe-mandate-terminal.v1` con REVOKED o EXPIRED.
Gateway verifica e Ingestion chiude il lavoro interessato solo con prova valida.

`authorized:true` riguarda il diritto di effettuare la sonda. `healthy:false`
chiude la dipendenza identificata. Ripetere esattamente operazione, dipendenza,
pin vuoto e fence positivo. `requestHash` impegna il JSON canonico della
`request` interna. Ripetere la generazione di `request.target` per READ e di
`request` per MANDATE. I campioni si riferiscono ai vettori v1. Per le altre
versioni ricalcolare i legami sulla rispettiva richiesta. Una risposta incompleta,
una prova di un altro giro o una sonda SNAPSHOT/RECHECK non attesta la revoca.

Per `PROBE_SNAPSHOT` da Ingestion verso SOURCE, `snapshotProbeBytes` misura
i byte del corpo ricevuto, inclusa la rappresentazione JSON del cursore.
Le tre versioni usano lo stesso limite di 65.536 byte anche quando il file
di rotte congelato consente 2 MiB. Le altre risposte restano distinte.

## Prove CSV riservate

* [private-pin.schema.json](private-pin.schema.json) aggiunge a `pinCsv` la
  risposta privata di Onboarding a Semantic. In [private-pin.json](private-pin.json)
  ogni mutazione `path` sostituisce o aggiunge `set` su una copia del positivo.
  `pin` contiene la testa tecnica con le eventuali prove complete del lettore v1,
  v2 o v3. `csvPin` e `csvSource` sono le proiezioni ridotte per la stessa pratica,
  unità, generazione, versione, catalogo e contratto negoziato. Solo queste ultime
  possono arrivare a MCP, separatamente. Una proiezione non può introdurre
  `fileHash`, valori, frequenze o conteggi privati. Verificare indipendentemente
  `typedColumns.proofHash` su ciascuna prova e `profileHash` sulla sorgente
  corrispondente. Semantic ricalcola la proiezione dai conteggi della testa.
* `evidenceRequest` è il POST privato di Semantic a Onboarding su
  `row-model-csv-evidence`. Se negoziati, `batchId` ed `expectedRevision`
  viaggiano insieme. `extensions` identifica una sola versione del vocabolario.
  `evidencePage` restituisce esclusivamente le colonne INCLUDE. La pagina è legata
  a pratica, analisi, versione, revisione e impronta della sorgente. Massimo 2 MiB.
  Stessa lunghezza positiva per ogni colonna, entro il limite richiesto.
  `notRecords` è obbligatorio, anche vuoto, con indici assoluti strettamente
  crescenti da offset incluso a fine pagina esclusa. Le celle restano allineate.
  `nextOffset` è offset più lunghezza, oppure null esattamente a fine file.
  Semantic verifica il profilo completo prima di escludere le righe indicate.
* `oversized` rappresenta una cella CSV oltre 1.000.000 unità UTF-16 nella
  proiezione delle colonne incluse per `asset.rowHashes`. Onboarding e Ingestion
  calcolano l'impronta con l'oggetto tipizzato. Una stringa JSON rimane testo.
  Ingestion lo conserva nel registro e usa null per la conversione. Le celle
  delle pagine Semantic ammettono solo stringhe e null. Un valore mascherato
  non autorizza a saltare la verifica di conteggi e frequenze.
* `heldRelations` è facoltativo in `rowOutcome` della **proiezione chat** di
  Onboarding. Riporta a MCP il numero di collegamenti senza destinazione
  (`relations.held`), compreso zero. Le righe entrano comunque. Il documento
  completo `ouf.csv-row-outcome.v1` resta chiuso. L'avviso Semantic nelle regole
  del modello è distinto da questo campo.

Per i file grandi, `csvMaxRows` è il limite dichiarato nel profilo di
esecuzione dei candidati CSV. Onboarding dichiara il maggiore fra 10.000 e
il numero di righe. Le liste rowGroups e rowHashes coprono la stessa popolazione.
UDP e Ingestion estendono gli schemi fino a un milione di righe. Il Gateway
richiede un limite di installazione esplicito oltre 10.000, fino a 146.800
per rispettare il tetto di 16 MiB. Concordare il minimo fra i moduli prima
di ammettere il file.

## Ricevuta di gruppo

`quarantine` estende `ouf.lot-bulk.v1/responses.schema.json#/$defs/group`
per risposte 200 con `rejected` non vuoto. UDP garantisce la quarantena durevole
con `rejectionPolicy = "ouf.lot-quarantine.v1"`. Senza rifiuti omettere il campo.
Per ogni elemento rifiutato Ingestion verifica un solo handoffId del gruppo,
la sua riga e il codice pubblico. Più elementi possono appartenere alla stessa
riga. La somma di received e del numero di rifiuti deve uguagliare la lunghezza
di elements. Legare itemsHash alla chiave `group:<itemsHash>`. Un duplicato
mantiene la ricevuta. I vettori usano il primo gruppo di
[CSV](../ouf.lot-bulk.v1/vectors/csv.json). Una garanzia assente o incoerente
richiede riconciliazione del medesimo gruppo, senza avanzare il checkpoint.

## Operazioni MCP

* Per `urban.object.related_search` ordinaria UDP può restituire `partial:true`
  e `nextCursor`. MCP conserva la query e passa il token opaco come
  `Arguments.continuation`. Gateway lo mantiene nel corpo firmato, elimina
  l'intestazione entrante e imposta `X-OUF-Continuation` solo se presente
  nell'argomento, con identico valore. Vietato sul selettore CSV con
  `canonicalType`. I vettori verificano la sintassi. Solo UDP valida il token
  nella sessione e per la query autorizzata.
* `meaningTargets` collega le colonne da correggere alla pubblicazione, alla
  revisione e all'impronta di origine senza prefisso. Ogni ordinale compare
  una sola volta. Per una verifica che non può proseguire MCP può presentare
  `targetStop` su PROPOSE. La ricevuta `targetStopped` di Onboarding ripete il
  motivo e il commandKey come requestId. La nuova scheda resta alla persona.
* `reviewRenewal` è la prova facoltativa nella lettura della pratica dopo un
  arresto dei significati. Onboarding risale la catena ininterrotta dei rinnovi
  per scadenza della stessa revisione. MCP verifica requestId del comando,
  identificativo e versione della **prima** scheda sostitutiva. La scheda
  attuale è diversa, di versione successiva e coerente col link THS. Omettere
  sulla prima sostituzione. Non dedurre la prima da un rinnovo e non esporre
  questa prova nell'uscita della chat.
* `publicResponse` descrive stato HTTP e corpo. I 403 di lettura UDP e delle
  acquisizioni UDP/Ingestion conservano il solo codice pubblico. La ricevuta
  CSV filtrata ammette soltanto UDP_READ_NOT_AUTHORIZED. Il 503 Ingestion
  contiene ING_ACQUISITION_UNAVAILABLE e WAITING con Retry-After. MCP attende
  in base allo stato e all'intestazione. Il 503 non revoca il permesso.
* `upload` descrive `X-OUF-File-ID` e `Idempotency-Key`. MCP usa `upload:<fileId>`
  finché la chiave è lunga al massimo 128 byte, altrimenti `upload:sha256:<hex>`
  con SHA-256 del fileId completo in UTF-8 ed esadecimale minuscolo. Il digest
  del contenuto rimane separato. Gateway firma la chiave opaca e Onboarding
  legge la stessa chiave dalla ricevuta anche alla ripresa.
* `retrySeconds` riguarda l'attesa positiva normalizzata dalle porte che
  interpretano Retry-After. Una singola data HTTP futura si misura alla ricezione
  arrotondando in eccesso. Accettare anche secondi decimali interi. Gateway e
  Onboarding saturano a 2.678.400. Zero, data trascorsa o valore malformato
  lasciano la scelta al profilo di attesa. I proxy trasparenti preservano
  l'intestazione. L'attesa non rinnova budget, consenso, delega o lease.

## Scadenze e verifica

[deadlines.json](deadlines.json) governa le letture delle rotte proprietarie
dopo la clonazione. Ogni rotta appartiene a un profilo. `ownerSeconds` è il
limite di lavoro previsto, `gatewaySeconds` il timeout di lettura effettivo,
`callerSeconds` la riserva richiesta al chiamante. In ordine strettamente
crescente dove specificati. Un valore null lascia il limite alla porta esterna
o al profilo storico per cui non è stabilito un valore comune. Connect e send
restano distinti. Un vincolo di autorità o del contesto può abbreviare la
chiamata. La preparazione API copre quattro coppie catalogo/schema.
Le porte di controllo, aggregazione, adapter e il trasporto verso MCP senza
profilo proprietario restano fuori dalla tabella.

In CI predisporre copie Git locali fidate, fissate per SHA completo. Esportare
per ciascuna coppia di variabili `OUF_<MODULO>_CHECKOUT` (radice) e
`OUF_<MODULO>_SHA` (commit atteso), con MODULO in ONBOARDING, UDP, INGESTION,
MCP, SEMANTIC. Senza copie il test esterno indica quali mancano. Il test legge
gli oggetti di HEAD, senza utilizzare modifiche locali. Servono JDK 21
(`JAVA_HOME`), Go 1.24 o successivo nel PATH, cache Maven locale
`OUF_M2` con Jackson core e databind 2.21.9 e annotations 2.21. Nessun download.
Eseguire con le dipendenze Python di sviluppo del Gateway.

```sh
python -B -m pytest -q -p no:cacheprovider -rsx tests/test_exchange_extensions.py tests/test_exchange_peers.py
```

Per l'adozione congiunta impostare `OUF_REQUIRE_PEERS=1` e usare anche
`--runxfail` per rendere bloccanti gli scarti già riprodotti. Le prove native isolano le funzioni di formato dal contesto applicativo.
Non attestano la persistenza, la consegna HTTP o le decisioni di autorizzazione.
