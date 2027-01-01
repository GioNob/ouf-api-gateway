# Vocabolari sul Gateway

## Rilascio a tre profili (D-185)

V3 è spento per impostazione predefinita. Con row-model v2 ed exchange attivi,
aggiungere `--codelist-v3` oppure impostare `OUF_GATEWAY_INCLUDE_CODELIST_V3=true`
in CI. Il valore esatto `true` abilita tutti e tre i profili sulle stesse 24
coppie metodo/percorso. Il flag v2 può restare impostato. Il generatore
verifica i tre pacchetti e fissa il manifesto v3 a
`e3d4a105b153ac2aadfe0f6140592ee9c10c0524c5909a19ac647606fd9b9e90`.

Ogni scambio deve essere valido per intero in un solo profilo. La scelta avviene
sui corpi, incluse le attestazioni INSTALL. Il chiamante conserva il profilo
della pratica. I selettori GET, le mappe locali e la forma dell'evidenza v2/v3
non identificano da soli il profilo. Per questi vettori il test conferma sia il
rifiuto nello schema v3 isolato sia la validità della coppia completa nel rilascio
precedente. Nella ricerca di classi e proprietà, il pin CSV senza ambito può
restituire le prove lettori con le colonne tipizzate e i relativi vincoli.
Con ambito le prove restano obbligatorie.

V3 conserva limiti, quote, credenziali, corsie e gestione degli errori v2.
Per `rows` e `distinct` il Lua verifica
`total = positive + negative + doubt + missing`. In ogni classe i distinti
sono al massimo le righe e i due conteggi si annullano insieme. Solo
`FIELD_MISSING` alimenta `missing` presso il produttore. Una risposta 200
malformata produce 502 senza corpo. Il Gateway esegue un solo invio.
Il titolare applica la ripresa D-155 senza scadenza, conserva la chiave e
riconcilia gli effetti incerti prima di ritentare.

### Scheda dei significati sugli scambi

Con i vocabolari attivi la proposta e la lettura riassunta di un CSV passano da
questo host anche quando la tabella non ha vocabolari. Con
`--csv-meaning-review` la rotta della proposta ammette quindi `meaningOffers`,
con le foglie dello stesso profilo, gli stessi controlli della rotta ordinaria,
al massimo 1 MiB di offerte e 2 MiB per l'intera richiesta. La lettura
riassunta ammette anche il modello ridotto di Onboarding, che
porta solo identità, revisione, stato e impronte: la tabella verificata non ha
riepiloghi da mostrare. I pacchetti fissati non cambiano e a opzione spenta il
bundle resta identico. In CI la scheda si accende con
`OUF_GATEWAY_CSV_MEANING_REVIEW=true`, le prove dei lettori con
`OUF_GATEWAY_CSV_READER_PROOFS=true`: vale solo il valore esatto `true`.

### Letture e scadenze

Per `pin` e `source` delegati, anche fuori dallo scambio, il servizio usa
`ouf.onboarding.row-model.pin.read` e la delega della persona deve comprendere
`ouf.managed-source.preview`. La ricevuta distingue i due permessi.

`tools/owner_timeouts.py` fissa 35 secondi per lettura della pratica, pin,
sorgente, riconciliazione e proposta, 50 per la valutazione. MCP deve prevedere
altri 5 secondi, anche per le prenotazioni. Onboarding deve rispondere entro 30
secondi, con al massimo 20 per il catalogo in lettura e 5 per la valutazione
sincrona della proposta registrata. Se la verifica prosegue in coda, risponde
`VERIFYING`. Questi tempi non estendono la validità delle ricevute.

La risposta di `PROBE_SNAPSHOT` ammette 65.536 byte in tutti i profili,
compreso il cursore di 4.096 caratteri. Per le sonde vale il
[tetto comune di Retry-After](GATEWAY_RELEASE_BUNDLE.md#attese-http-e-rinnovo-delle-chiavi-oidc).

### Il motivo di un rifiuto

Le rotte ordinarie e di scambio leggono al massimo 65.536 byte per un rifiuto,
con lunghezza dichiarata o trasferimento a blocchi. Una risposta interrotta,
compressa o con entrambe le intestazioni non prova un diniego. Sulla proposta,
408, 425 e 429 restituiscono l'attesa appena arrivano le intestazioni.
Anche nei pacchetti v1 e v1 con v2 passa il codice pubblico del rifiuto.

Con v3 ogni rifiuto di Onboarding verso MCP attraversa lo scambio in una forma
sola, qualunque sia il codice. Vale per proposta, lettura, piano, apertura e pin.
Senza il motivo il chiamante scambia la proposta sbagliata per un guasto e aspetta.
Il Gateway non inoltra il corpo ricevuto. Lo ricostruisce con questi membri.

| Membro | Passa se |
|---|---|
| `code` | Codice pubblico ammesso. Un codice sconosciuto ben formato diventa `ONB_REQUEST_FAILED` |
| `next` | Contratto `ouf.next-step.v1`, azione `BLOCKED`, `reasonCode` uguale a `code`, attore `AGENT`, `HUMAN` o `OPERATOR`, nessuna alternativa, `userMessage` da 1 a 4096 caratteri. Il Gateway sostituisce il messaggio con un testo pubblico |
| `reviewUrl` | È la pagina THS della stessa pratica della richiesta: `https://<gateway.publicApiHost>[:porta]/trusted-human/onboarding/?practice=<practiceRef>` |
| `rowOutcome` | Rispetta `contracts/ouf.csv-row-outcome.v1`, copia invariata del contratto di Onboarding |

Un membro fuori forma resta fuori e gli altri passano. Se il risultato supera
`MaxResultBytes` cade prima `rowOutcome`, poi tutto tranne il codice. Il corpo
ricevuto può occupare fino a 64 KiB.
La risposta è `application/json`. Lo stato è quello di Onboarding se il
contratto lo elenca fra i permanenti, altrimenti 409 come prima.

`CODELIST_ABSTAIN` conserva la sua forma completa, con i riepiloghi. Senza
riepiloghi validi resta 422 senza corpo. Il 403 con diniego esplicito mantiene il codice pubblico.
Nel profilo v3 gli altri 403, i 401, 404, 408, 425, 429 e 5xx sono attese. Se la THS sta su un host diverso da
`gateway.publicApiHost` il collegamento cade e il motivo passa.

Lo stato della pratica, con il suo `rowOutcome`, passa dalla rotta
`managed.file/review-read`, che non modifica la risposta.

### I collegamenti di una pratica pubblicata

Quando i dati sono visibili, Onboarding aggiunge alla lettura della tabella
(`POST /api/internal/v2/onboarding/row-model/read`) alcuni membri per la persona. Con v3 il
Gateway li controlla a parte dallo schema fissato. `publishedDataUrl` è sempre presente,
gli altri dipendono dalle funzioni accese.

| Membro | Forma |
|---|---|
| `publishedDataUrl`, `visibilityUrl` | La pagina THS della stessa pratica della richiesta: `https://<gateway.publicApiHost>[:porta]/trusted-human/published-data/?practice=<practiceRef>` |
| `publicColumns` | Intero da 0 |
| `closedByOther` | Istante UTC, solo insieme a `visibilityUrl` |
| `openData` | Riepilogo facoltativo con i soli campi descritti sotto |

Il riepilogo richiede `status`, `reviewUrl` (pagina THS dei dati pubblicati della
stessa pratica), `rows` e `url`. Per `ACTIVE` e `HELD`, `url` può essere un indirizzo
HTTPS del file o `null`. Per `STOPPED` e `OFF` deve essere `null`. MCP verifica
l'indirizzo rispetto alla base pubblica configurata nell'installazione.

`toDecide` è facoltativo in tutti gli stati. Solo `ACTIVE` ammette
`excludedByPerson` ed `excludedByRule`. Se compare `excludedByRule`, servono anche
`excludedByPerson` e `toDecide`. Tutti i conteggi sono interi non negativi.

Se i campi sono validi, il corpo passa con i byte originali. Se è malformato solo
`openData`, il Gateway omette quel riepilogo e conserva gli altri campi. Un errore
negli altri campi di pubblicazione esclude l'intero gruppo e la lettura prosegue.
Un membro sconosciuto alla radice della risposta continua a dare 502.

### Verifica e ritorno al rilascio precedente

1. Salvare bundle, manifesto, `SHA256SUMS`, opzioni e profilo del sito approvati.
   Eseguire `node contracts/ouf.codelist-exchange.v3/verify.mjs` insieme ai
   verificatori v1 e v2 e `python -m pytest -q tests/test_codelist_triple.py tests/test_codelist_dual.py`.
   Il banco PostgreSQL usa una pratica sintetica isolata con `OUF_TEST_READER_DSN`
   e `OUF_TEST_READER_PRACTICE`. Per APISIX usare il banco TLS descritto sotto.
2. Sospendere la creazione di pin v3. Completare o sospendere le pratiche v3
   presso i titolari preservando pin, prove, cursori e chiavi. Riconciliare gli
   effetti incerti senza convertire le pratiche.
3. Rimuovere il flag v3 e ripristinare le opzioni precedenti, incluso v2 se attivo.
   Verificare le impronte del bundle salvato e ridistribuirlo. Provare catalogo,
   pin, VERIFY e indice nei profili precedenti e il rifiuto di VERIFY v3.
   Riaprire il traffico con certificati, autorizzazioni e generazioni correnti.

Impronte SHA-256 di `bundle.json` ricostruito da `test_previous_bundles`.

| Rilascio | SHA-256 |
|---|---|
| v1 | `c1aaa9e28a1494eb7c0e82c7138df1b0de01cb9eaf3cff4f59823a18025427b1` |
| v1 e v2 | `65bd489507b6b9ea856ddd177c996e3159bddd124fe465697250c361ede62628` |

## Rilascio a due profili (D-181)

La configurazione predefinita resta invariata. Per ammettere anche v2 impostare
`OUF_GATEWAY_INCLUDE_CODELIST_V2=true` insieme a `OUF_GATEWAY_INCLUDE_ROW_MODEL_V2=true`
e `OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE=true`. Solo il testo esatto `true` abilita
l'opzione in CI. Da CLI aggiungere `--codelist-v2` a
`--include-row-model-v2 --include-row-model-exchange`. Conservare gli altri flag
del sito. La firma degli avvii, le prove lettori e le chiavi locali sono scelte indipendenti.

Il generatore controlla i due manifesti e le impronte di tutti i file. Le stesse
24 coppie metodo/percorso su `gateway.rowModel.exchangeHost` mantengono le
identità, mTLS, deleghe, scope, corsie e quote. Per ogni scambio il Gateway
valida richiesta e risposta nello stesso schema. La selezione usa il corpo
originale, anche quando il contratto compare dentro la proposta, il modello
o la richiesta nativa. Nessuna intestazione seleziona il profilo.

- Catalogo POST vuoto in v1, solo `extensions` in v2. HEAD mantiene
  `OUF-Ready-Profile: ouf.codelist.v1`. I selettori GET e alcune buste di
  recupero sono comuni. In assenza di un discriminante nella richiesta conta
  la risposta. Il chiamante confronta il profilo con il pin conservato.
  Cambiare il solo profilo di un PIN su GET o della richiesta di una
  `localMap` comune può produrre uno scambio v1 interamente valido.
- In v2 ogni corpo della matrice occupa al massimo 2 MiB UTF-8. Vale anche
  `MaxResultBytes` se più restrittivo. La rotta condivisa ammette fisicamente
  il massimo necessario ai due profili. Lua applica i limiti specifici anche
  durante la lettura della risposta. In v1 restano, fra gli altri, 4 MiB per
  pagina e 64 MiB per artefatto. Un eccesso dà 413 senza contenuto.
  Il produttore isola il vocabolario oltre limite con motivo `LIMIT`.
- Manifesto a −1, pagine v2 da 0 a 65535, v1 fino a 4095. Il Gateway confronta
  numero e riferimento, somma i conteggi e verifica l'impronta del manifesto.
  Il lettore verifica ogni pagina rispetto al manifesto e ricostruisce lo snapshot.
  VERIFY v2 ammette fino a 100.000 osservazioni, 512 per segmento. Il Gateway
  controlla offset, tupla e impronta del segmento. Semantic riconcilia la sequenza,
  il contesto, l'impronta complessiva e la proposta. Onboarding controlla lo
  schema scelto rispetto al pin. La risposta di astensione non pubblica regole.
- ASSESS, callback, CHECK, INSTALL e rilettura INSTALLED conservano le rotte
  ordinarie. La guardia controlla lo stesso profilo fino alle due attestazioni
  INSTALL. Le risposte fuori dalla matrice restano di competenza dei titolari.
  La decisione del grant non aggiunge `extensions`.

### Quote e recupero

`test_largest_index` costruisce 35.700 concetti sintetici, 139 pagine da 256 e
una da 116. Con il manifesto sono 141 chiamate per lettore, 282 per Ingestion
e UDP insieme. Il conteggio osserva le richieste HTTPS simulate in uscita dal
Lua generato, senza cache e senza ritentativi. I due lettori condividono la chiave
`codelist-manifest-i`. Le conferme usano `row-model-lot-candidate` e
`row-model-lot-run`. Con la configurazione di prova di 12 richieste ogni
60 secondi servono almeno 24 finestre dell'indice per entrambi i lettori.
Il conteggio non misura la latenza del worker o la concorrenza in produzione.

Il Gateway non conserva un cursore e non ripete le chiamate. Trasmette i codici
temporanei D-155 e il `Retry-After` valido senza diagnostica del servizio.
Una risposta v2 malformata dà 502, una lettura troncata con lunghezza discordante
504. Solo il titolare gestisce attesa, incidente, eventuale riconciliazione e
nuova autorizzazione. Non ritentare su un'altra rotta o con l'altro profilo.

### Verifica e ritorno alla v1

1. Prima dell'attivazione conservare il bundle v1 approvato con manifesto,
   `SHA256SUMS`, opzioni, profilo di installazione e identificativo di rilascio.
   Verificare entrambi i pacchetti con `node verify.mjs` nelle rispettive
   directory. Eseguire `python -m pytest -q tests/test_codelist_exchange.py tests/test_codelist_dual.py tests/test_codelist_ordinary.py`.
   Per il banco TLS usare `OUF_APISIX_LIVE_TEST=1` e
   `tests/test_codelist_exchange_live.py` con l'immagine APISIX già presente.
2. Per il ritorno fermare la creazione di nuovi pin v2. Completare o sospendere
   presso i titolari le operazioni v2, preservando prove, cursori e chiavi.
   Riconciliare gli effetti incerti prima di riprendere. Non convertire pin o
   ripubblicare richieste v2 come v1.
3. Disattivare solo `OUF_GATEWAY_INCLUDE_CODELIST_V2` oppure togliere
   `--codelist-v2`. Ridistribuire il bundle v1 conservato dopo il controllo
   delle impronte, del client THS e dei certificati attuali. Verificare catalogo
   vuoto, PIN, VERIFY e indice v1 e il rifiuto della richiesta VERIFY v2.
   Riabilitare il traffico solo con autorità e generazioni correnti.

Le impronte storiche di `evidence/codelist-exchange-v1.json` si riproducono
con gli input di `10cd2ca`. La base integrata `501b3c9` differisce sulla sola
rotta `trusted-human-onboarding-approvals-post` per il client THS configurabile.
I test verificano separatamente entrambe le basi con le rispettive impronte.
La ricostruzione storica richiede la cronologia Git e serve solo per il confronto.

## Pubblicazione del solo profilo v1

Il profilo `--include-row-model-v2 --include-row-model-exchange` aggiunge 24 coppie metodo/percorso su `gateway.rowModel.exchangeHost`. I chiamanti usano su questo host i percorsi logici di `contracts/ouf.codelist-exchange.v1/routes.json`. Tenere distinto `gateway.sourceApi.internalHost`, che conserva i protocolli precedenti, INSTALL, conferme di installazione e grant. Non ripiegare sulle rotte precedenti in caso di diniego. Il profilo con exchange disattivato non carica il pacchetto. Le chiavi locali restano subordinate a `--csv-local-key`.

Il [censimento HTTP](CODELIST_HTTP.md) riporta i client, gli URL di configurazione, i controlli in entrambe le direzioni e i limiti di integrazione. Con exchange attivo, assess, csv-evidence e attest conservano l'host ordinario. La variante con regole richiede esattamente `extensions: ["ouf.codelist.v1"]`. Il Gateway conserva la coppia batchId e expectedRevision per le pratiche miste nel profilo lettori. Le risposte ordinarie restano affidate ai servizi.

Il generatore verifica il manifesto del proprietario, compila i riferimenti locali raggiungibili e incorpora lo schema nei controlli Lua. La selezione della variante avviene prima del contatto con il servizio. Sulle rotte X il controllo finale usa una richiesta HTTPS con verifica del nome e certificato client e legge la risposta prima di inviarne le intestazioni. Non sono ammessi contenuti compressi. Per gli artefatti il limite è 64 MiB prima del parsing. Qualificare memoria, tempo CPU e concorrenza alla dimensione massima, inclusa la ricostruzione del JSON canonico. La libreria HTTP di APISIX 3.18.0 riceve certificato e chiave come testi PEM in `ssl_cert` e `ssl_key`, ignora senza errore ogni altro nome e rifiuta una query dentro il percorso. Le prove locali non misurano il consumo di un worker OpenResty.

## Dipendenze di installazione da qualificare

- Mantenere i pin mTLS distinti, la verifica TLS, i limiti e i segreti delle deleghe della famiglia row-model. Sul listener usare la CA dei servizi anche per i cosocket Lua. Rendere disponibili ai worker i PEM `OUF_CODELIST_CLIENT_CERT` e `OUF_CODELIST_CLIENT_KEY` tramite il meccanismo protetto di installazione. Il certificato del Gateway deve coincidere con l'impronta del preflight. HEAD verifica il pin Onboarding per lo scope dedicato, senza bearer.
- Il binding nativo proposto è un oggetto JSON di installazione `OUF_CODELIST_NATIVE_BINDINGS`. La chiave è H dell'oggetto con tenant, sourceId, generation e collection. Il valore contiene host e port dell'adattatore nativo autorizzato. SNAPSHOT e la sua sonda consultano lo stesso binding. Una voce assente non consente l'uso del nodo predefinito.
- Il Gateway verifica il certificato del chiamante, il bearer SERVICE con client, tenant e scope esatto della rotta, la forma e la coerenza interna di richiesta e risposta. Tenant, fonte e generazione devono essere unici in tutto lo scambio. Non serve alcun claim dedicato ai vocabolari. I permessi correnti e la revoca su fonte, generazione, operazione e risorsa sono verificati dal servizio destinatario. Le impronte di dati assenti dallo scambio (profileHash del pin, H dei concetti di una pagina, inputHash dello snapshot, basisHash e versione del riepilogo) sono verificate dal servizio chiamante. `tests/test_codelist_exchange.py` elenca in RECIPIENT e CONSUMER i casi che il Gateway lascia a loro.
- Se il token contiene `source_id`, deve coincidere con la fonte dello scambio. L'assenza è ammessa per i pin e SOURCE_CHAT, le verifiche CSV_FILE di Semantic, PREFLIGHT, CHECK con mapping CSV e le chiamate MCP, dove i servizi lo vietano o non lo emettono. È ammessa anche per RECHECK, READ, le loro sonde e gli artefatti, dove Ingestion e UDP usano un token per scope e il destinatario controlla i permessi. È richiesto per FIRST_LOT, MANDATE, SNAPSHOT, le sonde di questi ultimi due, le verifiche FIRST_API_LOT e CHECK con mapping API. Per PREFLIGHT e CHECK senza `source_id` il Gateway aggiunge `X-OUF-Source-Binding: OWNER`, come sulle rotte precedenti. Un valore ricevuto dal chiamante è respinto.
- Per MCP la delega HUMAN esistente viene verificata e sostituita da una ricevuta con MAC sul percorso esatto e l'impronta dei byte originali. I percorsi di scambio usano la chiave HTTP solo su FIRST_LOT e PREFLIGHT. Il contesto del comando resta nell'envelope. Verificare anche la ricezione nei filtri Onboarding reali.

## Confini del contratto

- OPEN_MIXED è la seconda variante di `open.properties.Arguments`. Richiede il contratto delle prove lettori e l'intero gruppo di selettori. Il vettore OPEN_MIXED qualifica la create su X.
- I guasti passeggeri restano attese (D-174). 425, 429 e i 5xx mantengono lo stato. Il 408 diventa 503 per evitare che nginx chiuda la connessione. Il Gateway normalizza un `Retry-After` valido in secondi. Un nodo non raggiungibile è 503. Solo un server con un nome diverso da quello atteso è un rifiuto, 409. Certificato scaduto o non ancora valido, catena incompleta e certificato client assente o illeggibile sono 503. Con TLS 1.3 il servizio respinge il certificato client dopo l'invio, quindi l'esito è incerto, 504. Nessun collegamento avviene senza verifica.
- `CONTRATTO.md:77,83–88` assegna effetti e recupero al titolare del lavoro. Nessuna coda o migrazione Gateway. Ogni richiesta autorizzata effettua al massimo una chiamata. Un esito di trasporto incerto dopo l'invio richiede riconciliazione presso il titolare per i comandi. Il Gateway conserva la causa e Retry-After, verifica il 204 e inoltra l'epoch. Il confronto con l'epoch persistito, il limite orario, i 128 tentativi o 24 ore, la nuova sessione automatica e il fence restano presso il titolare. Le prove di riavvio usano un checkpoint del titolare simulato. Non attestano budget, concorrenza o riavvio di servizi reali.

## Evidenza locale

`node contracts/ouf.codelist-exchange.v1/verify.mjs` controlla la copia. `python -m pytest -q tests/test_codelist_exchange.py` esegue gli hook Lua generati con IAM, TLS e servizi simulati. `tests/test_codelist_exchange_live.py`, con `OUF_APISIX_LIVE_TEST=1` e Docker, esegue gli scambi del pacchetto nell'immagine APISIX 3.18.0 contro un servizio TLS finto che esige il certificato client, poi i certificati errati e l'assenza del certificato del Gateway. Le mutazioni history sono verificate separatamente perché non viaggiano sul filo. `evidence/codelist-exchange-v1.json` congela i due bundle con commit di quaranta cifre 1, workflow `.github/workflows/ci.yml`, run 11, opzioni analysis-batch-start, row-model e row-model-v2, con e senza row-model-exchange.
