# Versione di un elenco pubblicato · qualifica locale 587

`--csv-version` richiede il modello v2 e lo scambio privato. In CI solo il valore
`true` di `OUF_GATEWAY_INCLUDE_CSV_VERSION` aggiunge l'opzione. Rimane spenta di
serie. Il generatore verifica [lo schema definitivo](../contracts/ouf.csv-version.v1/ouf.csv-version.v1.schema.json)
prima di compilarlo. Lettori, chiave tecnica, vocabolari e visibilità mantengono
i propri interruttori. In modalità di drenaggio si possono ancora leggere le
prove, senza aprire nuove pratiche con lettori.

## Canali e autorità

Tutti i nuovi canali sono POST privati con certificato del chiamante, OIDC e
una sola autorizzazione di servizio. Il prefisso UDP è
`/api/internal/v1/udp/csv-version/`.

| Operazioni | Chiamante | Destinatario | Autorizzazione di servizio |
| --- | --- | --- | --- |
| `start`, `group`, `resume`, `finish`, `lookup`, `differences` | Onboarding | UDP | `ouf.udp.mapping.check` |
| `lists` | Ingestion | UDP | `udp.candidate.write` |
| `/api/internal/v2/onboarding/row-model/destinations` | MCP | Onboarding | `ouf.managed-source.onboarding.read` |
| `/api/internal/v2/onboarding/row-model/destination-selection` | MCP | Onboarding | `ouf.managed-source.onboarding.read` |

`CsvVersionApi` dichiara i sette percorsi e i titolari. Le sei operazioni di
`CsvComparisonProtocol` coincidono per nome e corpo. Il chiamante usa
`CsvComparisons.Udp.exchange` senza dichiarare metodo o URL. In assenza
dell'adattatore risponde con un'attesa. Per il trasporto il Gateway segue
`CsvVersionApi`. Anche il collegamento HTTP di Ingestion per `lists` resta da
verificare nel produttore. Nessun accesso diretto MCP o HUMAN a UDP.

Il controller Onboarding delle destinazioni riceve dal Gateway la busta READ
del modello con `Arguments` uguale a `{}`. La delega HUMAN
deve comprendere sia la lettura sia
`ouf.managed-source.onboarding.review.prepare`. Tenant e soggetto della ricevuta
firmata provengono dalla delega verificata. Onboarding verifica proprietà,
pubblicazione attiva e diritti correnti su ogni fonte. La risposta ammette
un array anche vuoto. Ogni elemento contiene soltanto `destination` in forma
REPLACE e `visibleSince` UTC al secondo, oppure il solo
`reasonCode` uguale a `CSV_BEFORE_VERSIONS`. Le date possono coincidere.
Ogni sorgente aggiornabile compare una volta. Vale il budget della busta fino
a 65.536 byte. Oltre il limite, `413 ROW_SIZE` rimanda alla scelta paginata THS.

`destination-selection` apre la scelta dell'elenco nella pagina riservata e
rilegge la risposta della persona. `Arguments` contiene `analysisId`,
`selectionRevision` e `commandKey` all'apertura, il solo `selectionRef` nelle
riletture. La risposta contiene `selectionRef`, `state`, `expiresAt` e
`destination`, valorizzata soltanto con lo stato `SELECTED`. Nomi e opzioni
restano nella pagina riservata. Se la persona ha chiesto un riferimento, un altro
riferimento nella risposta viene rifiutato.

Su ogni POST `differences`, dopo mTLS e OIDC, il Gateway verifica
`X-OUF-Onboarding-Delegation` e genera `X-OUF-UDP-Csv-Differences-Receipt`.
I parametri privati `gateway.rowModel.onboardingDelegationKeyEnv` e
`gateway.rowModel.csvDifferencesReceiptKeyEnv` indicano i nomi delle variabili
dei worker APISIX. I valori sono due chiavi testuali distinte di 64 caratteri
esadecimali, riservate rispettivamente a Onboarding→Gateway e Gateway→UDP.
I domini HMAC-SHA256 sono `ouf-onboarding-human-delegation-v1.`
e `ouf-udp-csv-differences-owner-v1.`. La firma copre il dominio seguito dal
payload base64url senza padding. La ricevuta conserva la scadenza della delega
(massimo 30 secondi), il binding, l'impronta canonica e quella dei byte inoltrati.
Una delega assente o invalida dà `403 CSV_AUTHORITY`. Una pagina incoerente
dà `409 CSV_REF`. La verifica della pratica e degli oggetti collegati compete
agli owner anche quando il selettore è identico.

Nel piano di identità e nelle parti della chiave, `type` usa il dominio
`keyType` (TEXT, NUMBER, BOOLEAN, DATE, INSTANT). Il campo `reader` è escluso.
`identityPlan.retired` è obbligatorio anche quando non ci sono ritiri.

Per il confronto il Gateway rifiuta una fonte imposta nel token e ogni
`X-OUF-Source-Binding` ricevuto. Inoltra `OWNER` con il bearer verificato.
Controlla il tenant e la continuità in `start`. Le altre richieste identificano
il confronto per riferimento opaco. Solo UDP può risolverne fonte, pratica e
tenant e ricontrollare revoche e diritti. Su ogni pagina di `differences` UDP
richiede anche la revisione e `urban.object.read` per gli oggetti interessati.
La continuità è ammessa solo nell'apertura REPLACE del confronto. Il materiale
esaminato non definisce un messaggio aggiuntivo per Semantic.

## Controlli e misure

Le due aperture esistenti richiedono `destination`. Le varianti con lettori e
vocabolari richiedono ciascuna la serie completa di proprietà del profilo.
CHECK e installazione usano `asset.version`, contatori, impronte e piano.
Il Gateway verifica le copie, le relazioni fra contatori, l'impronta del piano,
le appartenenze e le impronte del pacchetto. Ricostruisce il candidato senza
attestazioni e verifica il riferimento Ingestion. Alterare entrambe le copie
dopo il CHECK invalida quel riferimento. Prima del CHECK resta a UDP il confronto
con i dati congelati, inclusi visibilità e conteggi, e a Onboarding il vincolo
della decisione THS alla scheda. Nessuna impronta sostituisce queste autorità.

[Prove](../tests/test_csv_version.py) con schemi e Lua del rilascio risolto,
servizi simulati ed estratti sintetici dei vettori ufficiali. Profilo da
100.000 righe, identificativi di gruppo di 96 caratteri, 100 invii da 1.000
righe, JSON UTF-8 compatto. La pagina delle liste è una misura separata.

| Messaggio | Byte misurati | Limite in byte |
| --- | ---: | ---: |
| Apertura confronto | 1.866 | 2.097.152 |
| Gruppo più grande | 435.199 | 1.048.576 |
| Risposta a lists, 1.000 posizioni | 207.172 | 1.048.576 |
| CHECK | 16.899 | 16.777.216 |
| Installazione con due asset | 19.408 | 33.554.432 |
| Ricevuta con sette campi | 327 | 4.096 |

Il test di volume misura l'ammissione dei messaggi. Non simula una decisione
THS né una promozione reale. Restano invariati i limiti e le matrici condivise
`row-model-exchange` e `open-data`. Nessun aggiornamento delle loro impronte.
Con l'opzione accesa cambiano solo le due aperture, i quattro CHECK,
l'installazione e, se presente, la rotta di visibilità. Si aggiungono gli otto
POST. Il trasferimento pubblico rimane identico. A opzione spenta il confronto
prima e dopo sulle tre uscite del generatore ha dato gli stessi byte nei
profili base, scambio con lettori e vocabolari, e grande con chiave tecnica
e dati pubblicati.

## Attese e rifiuti

Una regola sola per gli otto POST, per OPEN e CHECK sull'host dei vocabolari e per
ogni rifiuto deciso dal Gateway. Lo stato HTTP e il corpo non si contraddicono mai.
Il corpo è JSON con `status` e `code`.

| Stato ricevuto | Che cosa legge il chiamante |
| --- | --- |
| 429 e ogni 5xx | Attesa, `status: WAITING`. Il codice del servizio se è un'attesa del contratto, altrimenti `RATE_LIMITED` per 429 e `SERVICE_UNAVAILABLE` per gli altri |
| 408 | Come sopra, con stato 503. Con 408 nginx chiude il collegamento senza risposta |
| 401, 403 e 404 senza un codice del contratto | Attesa, con stato 503. Non provano un rifiuto del titolare |
| Ogni altro 4xx | Rifiuto, `status: REJECTED` con il codice del servizio. Se manca o non si legge, `ROW_ARGUMENTS` per 400, `UDP_LOT_TOO_LARGE` per 413, `CSV_BLOCKED` per gli altri |
| Risposta 200 fuori contratto, servizio irraggiungibile, tempo scaduto | Attesa, con 502 o 504 |

* Ogni attesa ha `Retry-After` in secondi, intero positivo fino a nove cifre. Se
  manca o non si legge vale 5. Per la quota del Gateway vale la sua finestra.
* Un 503 con `REJECTED` è un'attesa e un 409 con `WAITING` è un rifiuto. Lo stato HTTP
  prevale, a differenza di quanto scrive il contratto al capitolo 7.
* `CSV_RENAME` e `CSV_KEY_CHANGE` arrivano con l'istruzione scritta dal Gateway. Nessun
  altro testo del servizio passa. Il corpo di un guasto si legge fino a 4.096 byte sui
  canali del confronto e fino a 65.536 su OPEN e CHECK.
* Un confronto concluso (`STALE`, `EXPIRED`, `BLOCKED`) passa intero su un 4xx, solo con
  il riferimento della richiesta.
* OPEN conserva il motivo con il passo successivo descritto in
  [CODELIST_GATEWAY.md](CODELIST_GATEWAY.md). CHECK trasmette anche i codici fuori dal
  contratto delle versioni, senza altri dati.
* I rifiuti di schema, dimensione, identità, autorizzazione, quota e posti escono dallo
  stesso filtro, agganciato a `client-control`, il primo plugin che può rifiutare. Un
  rifiuto locale usa `CSV_AUTHORITY` per 401 e 403. Il filtro non tocca le risposte
  dei servizi arrivate dal proxy, né i rifiuti locali che hanno già un codice.

## Guasti e limiti della verifica

* Il Gateway effettua una sola chiamata. Le prove verificano la tabella qui sopra
  caso per caso, il rifiuto di pagine discordanti, i duplicati, le chiavi non
  autorizzate e i documenti troppo grandi. Un 409 non apre una pratica.
  `tests/test_csv_version_live.py` ripete la tabella dentro l'immagine APISIX, con
  quota, posti occupati, corpo troppo grande e identità errata.
* Gli invii condividono uno o due posti per worker secondo `--csv-concurrency`.
  La prova satura il confronto, verifica il 503 dopo cinque secondi, il rilascio
  una sola volta nella fase log e l'indipendenza dei posti di CHECK, chiusure,
  revoche e rinnovi. Quote e posti locali non garantiscono la capacità di UDP.
* Restano da qualificare con i servizi reali la perdita di una risposta dopo
  l'effetto, le ore di indisponibilità e la ripresa al riavvio, annullamento e
  revoca in pausa, esaurimento per tentativi o tempo, rinnovo HUMAN concorrente,
  lavoratori superati, gare sulla stessa fonte e avanzamento di fonti indipendenti.
  Il chiamante conserva checkpoint, deduplicazione, incidente e budget finito.
  UDP riconcilia la testa, le generazioni, le chiusure e la quarantena.
* Da verificare in esercizio controllato anche TLS, registri, limiti effettivi
  della catena, saturazione fra più worker, durata end-to-end e lettura dopo
  pubblicazione. Nessuna rotta è stata attivata durante queste prove.
