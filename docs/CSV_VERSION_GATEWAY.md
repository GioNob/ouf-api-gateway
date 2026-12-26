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

`CsvVersionApi` dichiara i sette percorsi e i titolari. Le sei operazioni di
`CsvComparisonProtocol` coincidono per nome e corpo. Il chiamante usa
`CsvComparisons.Udp.exchange` senza dichiarare metodo o URL. In assenza
dell'adattatore risponde con un'attesa. Per il trasporto il Gateway segue
`CsvVersionApi`. Anche il collegamento HTTP di Ingestion per `lists` resta da
verificare nel produttore. Nessun accesso diretto MCP o HUMAN a UDP.

Il percorso di ricerca è una proposta di integrazione. Onboarding contiene
`CsvVersionDestinations.list`, manca il controller e manca il collegamento MCP.
Usare la busta READ del modello con `Arguments` uguale a `{}`. La delega HUMAN
deve comprendere sia la lettura sia
`ouf.managed-source.onboarding.review.prepare`. Tenant e soggetto della ricevuta
firmata provengono dalla delega verificata. Onboarding verifica proprietà,
pubblicazione attiva e diritti correnti su ogni fonte. La risposta ammette
solo una lista di coppie `name` e `destination` REPLACE entro il budget della
busta, massimo 65.536 byte. Per elenchi più grandi serve concordare la paginazione.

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

## Guasti e limiti della verifica

* Il Gateway effettua una sola chiamata. Le prove verificano 409, 429, 503,
  `Retry-After`, rifiuto di pagine discordanti, diagnostica chiusa, duplicati,
  chiavi non autorizzate e documenti troppo grandi. Un 409 non apre una pratica.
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
