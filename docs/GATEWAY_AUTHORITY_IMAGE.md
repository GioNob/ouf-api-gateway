# Immagine Gateway per autorità del mandato, adattatori Keycloak e Source API, listener batch

Ogni ruolo avvia un container della stessa immagine qualificata con un solo comando tra `authority`, `iam-adapter`, `source-api-adapter` e `analysis-batch`. Ogni container espone un solo listener TCP privato. Per `authority` e `iam-adapter` Gunicorn termina TLS 1.3 e carica la factory WSGI nel worker `gthread`. Un comando assente, sconosciuto o seguito da altri argomenti termina con codice 2.

## Listener e profilo di hosting

| Variabile | Valore da materializzare nel container |
|---|---|
| `OUF_HOST_ADDRESS` | IP locale di bind (IPv6 senza parentesi) o nome DNS del listener privato. |
| `OUF_HOST_PORT` | Porta TCP, da 1 a 65535. Per l’autorità usare host e porta coerenti con `services.bindings/ports.ouf-gateway-analysis-mandates` del bundle e con il certificato verificato da APISIX. Per l’adattatore allineare entrambi gli URL privati del profilo IAM. |
| `OUF_HOST_CERT_FILE`, `OUF_HOST_KEY_FILE` | File PEM della catena server e della relativa chiave privata, leggibili dall’UID del servizio. Il certificato deve coprire il nome del servizio e l’uso server TLS. |
| `OUF_HOST_CLIENT_CA_FILE` | Bundle PEM delle CA autorizzate a emettere certificati client. Obbligatorio per l’adattatore. Per l’autorità la sua presenza attiva mTLS obbligatorio anche per APISIX e per lo scraper. |
| `OUF_HOST_IDENTITY_FIELD` | `subject-cn` (default) oppure `san-uri`. Seleziona rispettivamente un solo commonName nel soggetto o una sola URI nei SAN. |
| `OUF_HOST_PROBE_PRINCIPAL` | Identità esatta del certificato di sonda per la readiness su un listener mTLS. Se coincide con `gatewayTlsPrincipal`, l’adattatore termina con codice 2 prima di aprire il listener. |
| `OUF_HOST_PROCESSES` | Numero di worker, da 1 a 64. |
| `OUF_HOST_THREADS` | Thread per worker, da 1 a 512. |
| `OUF_HOST_CONNECTIONS` | Totale connessioni accettabili nell’istanza, da 1 a 32768. Gunicorn assegna lo stesso limite a ogni worker, quindi il totale deve essere divisibile per il numero di processi. |
| `OUF_SCHEMA_MAX_ATTEMPTS` | Tentativi totali di inizializzazione dello schema per worker, incluso il primo. Intero da 1 a 4, predefinito 4. |
| `OUF_SCHEMA_INITIAL_DELAY_MS` | Pausa iniziale in millisecondi prima del secondo tentativo. Intero da 1 a 500, predefinito 250. |
| `OUF_ANALYSIS_CONFIG` | Per `authority`, percorso del JSON privato `ouf.analysis.installation.v1`. Include `store`, `manifestFile`, endpoint con trust e credenziali di ruolo e uno tra `delegationKeyFile` e `delegationKeyEnv`. |
| `OUF_KEYCLOAK_DECISIONS_CONFIG` | Per `iam-adapter`, percorso del JSON privato con `store`, `profileFile`, `gatewayTlsPrincipal`, configurazione del resource server e uno tra `secretFile` e `secretEnv`. |

Indirizzo, porta e dimensionamento sono espliciti. Per l’autorità i tre limiti devono coincidere con i valori effettivi di `capacity.processes`, `capacity.threadsPerProcess` e `capacity.instanceConnections`, inclusi i default 55g per i campi omessi. Il processo termina con `AUTHORITY_HOSTING_MISMATCH` se i limiti differiscono o se manca la riserva per controllo, relay e osservazione.

Al client dell’adattatore occorre un certificato con uso client TLS emesso nel dominio di fiducia configurato. Il valore scelto dal certificato del Gateway deve coincidere esattamente con `gatewayTlsPrincipal` e rispettare la grammatica del contratto 55h. Il middleware imposta `SSL_CLIENT_VERIFY` e `REMOTE_USER` a partire dal socket TLS verificato. Scarta i campi di identità forniti via HTTP. Un’identità assente o ambigua lascia entrambe le variabili WSGI assenti. Gli access log sono disabilitati. [Contratto del mandato](../contracts/analysis-mandate-v1.md) · [Contratto dell’adattatore](../contracts/keycloak-analysis-verifier.md)

## Volumi e registro D-065

Eseguire con rootfs in sola lettura e UID/GID **65532:65532**. Il profilo di `module-install` deve montare `/tmp` come tmpfs scrivibile (`--tmpfs /tmp:rw,nosuid,nodev,noexec`). Gunicorn usa `worker_tmp_dir=/tmp`. Il tmpfs copre il `VOLUME ["/tmp"]` dell’immagine ed evita il volume anonimo che bloccherebbe il rilascio successivo (`IMAGE_VOLUME_UNCOVERED` al plan). Il percorso di ciascuno store è il campo `store` del JSON del ruolo. Montare in lettura/scrittura l’intera directory persistente, con supporto ai lock SQLite e ai file journal, WAL e SHM.

| Ruolo | Stato da predisporre e preservare |
|---|---|
| Autorità | Database operativo Gateway esistente con la tabella `gateway_operational_incident`. La factory apre il file in modalità `rw` e inizializza le tabelle mandato. Ripristinare insieme mandati, comandi, tentativi, fence ed evidenze. |
| Adattatore | File SQLite privato già esistente, accessibile a tutti i worker della stessa installazione. La factory inizializza le tabelle di quota e di evidenza monouso. Preservare le finestre di quota e lo stato di consumo. |

Per D-065 fermare i processi che accedono allo store del ruolo e acquisire una copia coerente della directory, inclusi gli eventuali journal SQLite. Ripristinare la copia, verificare l’integrità del database e i dati applicativi, quindi avviare il ruolo e verificare il 204 della readiness.

Montare configurazioni, manifest, profilo IAM, CA, catene e chiavi in sola lettura per la generazione del processo. Per l’installazione governata usare bind RO distinti per ruolo e indicare nel JSON il percorso interno, per esempio `"delegationKeyFile": "/credential/delegation"` e `"secretFile": "/credential/resource-server"`. Ogni worker legge la credenziale una volta all’avvio. Serve un file regolare di **massimo 4096 byte**, con una sola riga UTF-8 e l’eventuale terminatore LF o CRLF incluso nel limite. Il worker apre il percorso in modalità non bloccante, verifica il descrittore e rifiuta anche un file che supera il limite durante la lettura. La delega usa i 64 caratteri esadecimali già previsti. L’adattatore accetta anche una mappa indicizzata dal `secretRef` del profilo approvato. Le configurazioni precedenti possono usare i riferimenti ENV. Alla rotazione sostituire i processi con una generazione configurata e verificata. Prima del ripristino di uno store escludere i worker precedenti.

Il catalogo del Gateway censisce i due store, i due JSON, il manifest, il profilo IAM e i riferimenti TLS per ruolo. Nel registro privato associare alla revisione i volumi e le procedure di backup/ripristino, i binding e la capacità, il digest del manifest, il campo identità e il principal atteso, le versioni delle CA, delle catene e dei riferimenti custoditi alle chiavi. Includere i riferimenti mTLS in uscita degli endpoint configurati. [Catalogo runtime](../config/runtime-catalog-v1.yaml)

Per D-065 registrare anche il profilo di installazione per modulo, il digest dei JSON, il riferimento custodito e la versione dei due file credenziale, il principal e i riferimenti TLS della sonda, la ricevuta del primo CID e il journal. Conservare la cattura dello store operativo condiviso prima del primo avvio dell’autorità.

## Readiness di `authority` e `iam-adapter`

Eseguire `GET /health/ready` senza query sul listener HTTPS privato del ruolo. Con mTLS presentare il certificato corrispondente a `OUF_HOST_PROBE_PRINCIPAL`. Un altro principal verificato riceve 403. L’assenza del certificato impedisce l’handshake.

Il 204 a corpo vuoto attesta l’avvio della factory con il profilo di hosting validato e l’accesso in scrittura allo store del ruolo. La sonda apre il file esistente in modalità `rw`, acquisisce `BEGIN IMMEDIATE`, inserisce una riga in `analysis_mandate_v1` o `keycloak_rate_v1` e restituisce 204 solo dopo il `ROLLBACK`. La riga non persiste e la verifica funziona anche con `dispatchEnabled=false` e peer offline. Un writer concorrente o l’indisponibilità dello store producono 503. La sonda successiva verifica di nuovo lo store.

All’avvio la factory legge le definizioni di tabelle e indici. Se lo schema è completo, può avviarsi anche con una transazione di lettura aperta in modalità rollback journal. Se manca un oggetto, acquisisce l’esclusiva sullo store, ricontrolla lo schema e crea gli oggetti mancanti in un’unica transazione. Una definizione incompatibile blocca l’inizializzazione.

Il profilo v3 copre la breve contesa tra worker Gunicorn sullo store all’avvio. Ogni worker conta i tentativi in memoria e riparte da zero a ogni riavvio. Il timeout SQLite per i lock è zero. Solo `SQLITE_BUSY` e `SQLITE_LOCKED` attivano il retry. Il worker chiude la connessione prima di attendere e rilegge lo schema al tentativo successivo. La pausa raddoppia a ogni retry, con jitter aggiuntivo fino al 20%. Con i parametri predefiniti le tre pause hanno basi di 250, 500 e 1000 ms. Una scadenza monotona di cinque secondi comprende tentativi e pause.

Se fallisce l’ultimo tentativo o scade il tempo disponibile, il worker serve 503 sulla readiness e sulle richieste applicative. Le sonde successive lasciano esaurito il budget del worker. Dopo aver ripristinato l’accesso allo store, riavviare il worker per inizializzare di nuovo la factory. Anche dopo il riavvio la readiness resta 503 finché lo store non è scrivibile. Parametri di retry invalidi ed errori diversi dalla contesa fanno fallire subito la factory. Gli errori del listener, del materiale TLS o del dimensionamento bloccano l’avvio.

## Ruolo `source-api-adapter`

Impostare `OUF_SOURCE_API_CONFIGURATION` al percorso assoluto del JSON di installazione.
`OUF_SOURCE_API_CONVERSATION_CONFIGURATION` è facoltativa e, se presente, indica il percorso
assoluto del JSON per le operazioni conversazionali. Il JSON principale fornisce `listenAddress`,
`listenPort`, `maxWorkers`, `requestTimeoutSeconds` e i riferimenti ai file del ruolo.

| Modalità | Materiale da montare |
|---|---|
| Bind RO | JSON di installazione, eventuale JSON conversazionale, registro `registryFile`, chiavi HMAC `receiptKeyFile` ed eventuale `bindingsReceiptKeyFile`. |
| Bind RO | Certificato e chiave TLS, `trustDirectory`, `secretsDirectory` e file privato di connessione PostgreSQL `rateDatabaseFile`. |
| Bind RO | Directory condivisa in cui Onboarding sostituisce atomicamente `activePublicationsFile` per `ITEMS`. Montare anche la directory contenitore del registro se il file viene sostituito atomicamente. |
| Bind RW | `stateDirectory` privata per gli slot di concorrenza locali. La quota per binding risiede nello store PostgreSQL condiviso. |
| Tmpfs | `/tmp:rw,nosuid,nodev,noexec` con rootfs in sola lettura. |

L’immagine usa UID/GID `65532:65532`. L’adattatore deve vedere lo **stesso UID effettivo**
dell’owner Onboarding sui file delle credenziali e della prova di pubblicazione. Il controllo
`private_file` richiede file regolari di proprietà dell’UID del processo e senza permessi per
gruppo o altri. Usare una `stateDirectory` di proprietà dello stesso UID, senza permessi per
gruppo o altri, ad esempio in modalità `0700`.

Per D-065 registrare i valori d’installazione, i digest dei JSON e del registro, i riferimenti
a TLS e ai volumi e la procedura di ripristino dello store della quota. Censire chiavi HMAC, DSN,
chiave TLS e segreti verticali tramite riferimenti e versioni custoditi. Il catalogo riporta i
campi sotto `gateway.sourceApi.adapter`. [Catalogo runtime](../config/runtime-catalog-v1.yaml)

La sonda `GET /health/ready` senza query usa lo stesso listener HTTPS di `fetch`. Risponde
`204` a corpo vuoto quando il registro dei binding supera le regole d’avvio, `stateDirectory`
è privata e il file della quota è leggibile e valido. Se un controllo fallisce, risponde
`503` a corpo vuoto e rivaluta i file alla sonda successiva. La sonda opera senza ricevuta
APISIX, accesso a PostgreSQL, chiamate al verticale o lettura delle credenziali custodite.
Un cambio del DSN in uso per `fetch` richiede una nuova generazione del processo.
[Contratto Source API Adapter](SOURCE_API_ADAPTER.md)

## Ruolo `analysis-batch`

Impostare `OUF_ANALYSIS_BATCH_PROFILE` al percorso assoluto, nel container, del JSON
`ouf.analysis.batch.installation.v2`. Impostare `listen.host` e `listen.port` nel profilo e
assegnare al container un IPv4 privato dedicato, senza pubblicare porte sull’host. Eseguire
con rootfs in sola lettura, UID/GID non root `65532:65532`, capability rimosse e
`no-new-privileges`. Registrare nel profilo governato il SHA-256 approvato di ciascun
file montato in sola lettura e limitarne l’accesso all’UID/GID del servizio.

| Modalità | Materiale da montare |
|---|---|
| Bind RO | JSON indicato da `OUF_ANALYSIS_BATCH_PROFILE`. |
| Bind RO | Quattro file di firma distinti, indicati con percorsi assoluti in `startKeyFile`, `bindingKeyFile`, `semanticReadKeyFile` e `semanticDiscoveryKeyFile`. Ogni file regolare contiene 64 caratteri esadecimali e può terminare con un solo LF o CRLF. La dimensione massima ammessa è di 4096 byte. |
| Bind RO | Catena e chiave TLS del server (`listen.certFile`, `listen.keyFile`) e CA dei client (`listen.caFile`). Impostare nel JSON `listen.mcpCertSha256` e `listen.humanRelayCertSha256` ai pin SHA-256 esadecimali delle due foglie client distinte, calcolati sul DER. |
| Bind RO | Per ciascuno di `authorization`, `rights`, `mcpState` e `semantic`, catena client e chiave (`certFile`, `keyFile`) e CA per verificare il server remoto (`caFile`). Configurare il relativo URL HTTPS nel JSON. |
| Bind RW facoltativo | Se il JSON imposta `store`, montare l’intera directory persistente del DB operativo Gateway già predisposto con `gateway_operational_incident`, con supporto ai lock e ai file journal SQLite. Il DB raccoglie l’audit locale. Authorization mantiene il registro autorevole. |
| Tmpfs | `/tmp:rw,nosuid,nodev,noexec`. |

Per ciascuna chiave il profilo accetta anche il corrispondente riferimento `*KeyEnv` in alternativa
esclusiva a `*KeyFile`. Per `module-install` usare i file in bind RO. I riferimenti del ruolo
sono censiti sotto `gateway.analysisBatch` nel catalogo runtime. [Catalogo runtime](../config/runtime-catalog-v1.yaml)

`GET /health/live` restituisce `204` a listener attivo. `GET /health/ready` restituisce `204`
con una connessione TLS riuscita verso Authorization e una prova d’orologio verificata e
ancora valida da `rights`. In assenza di tali condizioni restituisce `503`. Le sonde HTTPS
possono essere eseguite senza certificato client. Le rotte applicative richiedono l’identità
TLS corrispondente al pin del ruolo.

APISIX e listener condividono la chiave di avvio. Ruotarla insieme sui due lati dopo aver
drenato le prove pendenti. Prima di ruotare la chiave di binding, chiudere e riconciliare il
lavoro su tutte le repliche. La stessa chiave serve a verificare i binding già emessi e a
derivare le chiavi di idempotenza delle richieste discovery. [Contratto del mandato batch](../contracts/analysis-batch-mandate-v1.md)

## Lettura delle metriche

Eseguire `GET /metrics` senza query sul listener privato dell’autorità. Ad esempio, con `AUTHORITY_URL` impostata all’origine HTTPS e `SERVER_CA` al trust del chiamante:

```sh
curl --fail --silent --show-error --tlsv1.3 --cacert "$SERVER_CA" "$AUTHORITY_URL/metrics"
```

Con mTLS aggiungere `--cert "$SCRAPER_CERT" --key "$SCRAPER_KEY"`. La risposta in formato Prometheus distingue `data`, `control` e `relay`. Confrontare `gateway_inflight_requests` con `gateway_analysis_slot_limit` per classe e leggere il tasso di crescita di `gateway_analysis_pressure_refusals_total`. Le metriche sono locali al worker che ha risposto. Con più worker lo scrape ripetuto sul bind condiviso non identifica stabilmente i processi. Per osservare ciascun processo, predisporre target distinti, ad esempio istanze con un solo worker e dimensionamento coerente. Il limite d’istanza si legge una sola volta. Il servizio espone le metriche anche con `dispatchEnabled: false`.

## Artefatto e rilascio

Il job `authority-image` esegue i test offline, costruisce la revisione del checkout e prova i quattro comandi con rootfs in sola lettura. Lo smoke GW-58D-06 genera una CA effimera, verifica il rifiuto di TLS 1.2 e dell’hosting incoerente, poi distingue il Gateway autenticato da un altro client della stessa CA e da una connessione senza certificato. Per il Gateway, il corpo di prova `{}` raggiunge la validazione e produce HTTP 400. Per l’altro principal, la stessa richiesta produce HTTP 403.

| Prova D-082 | Risultato atteso |
|---|---|
| GW-58I-01 | Layout del pacchetto, provenienza, lunghezza e SHA-256 dell’archivio concordano con il contratto del consumatore. |
| GW-58I-02 | Ogni ruolo seleziona una sola fonte per la credenziale. File vuoti, illeggibili o su più righe bloccano l’avvio della factory. |
| GW-58I-03/04 | I due worker rispondono 204 con lo store disponibile, 503 per contesa, sola lettura o configurazione invalida. Sul listener mTLS il principal errato riceve 403. |
| GW-58I-05 | Lo smoke Docker prova TLS, identità della sonda, bind RO dei segreti, copertura tmpfs e assenza dei valori in `Config.Env`. Togliendo e ripristinando il permesso di scrittura sul DB, osserva 503 e poi 204. |
| GW-58IB-01 | Entrambi i ruoli eseguono l’INSERT e preservano le righe preesistenti. Nello smoke, con il DB dell’adattatore scrivibile, la sola revoca della scrittura sulla directory causa 503 e il suo ripristino riporta a 204. |
| GW-58IB-02 | Per ciascuna factory, un’altra connessione trattiene il lock SQLite. Il rilascio durante il backoff consente il 204 nello stesso worker. Una contesa persistente esaurisce il budget e produce 503. |
| GW-58IB-03 | Con principal della sonda uguale al principal Gateway l’entrypoint termina con codice 2 prima del bind. |
| GW-58IB-04 | La lettura accetta 4096 byte e rifiuta 4097 byte anche in caso di crescita dopo `fstat`. Un dispositivo e una FIFO senza writer vengono rifiutati. |
| GW-58IC-02 | Con un lettore attivo in rollback journal e schema già presente, entrambe le factory si avviano senza backoff. La readiness risponde 204 sia prima sia dopo la chiusura del lettore. |
| GW-58IE-01 | Un lettore impedisce la creazione dello schema. Dopo il rilascio durante la seconda pausa, lo stesso worker risponde 204 al terzo tentativo. |
| GW-58IE-02 | Un writer blocca tutti e quattro i tentativi. Il worker esaurito continua a servire 503. Il worker sostitutivo dispone di un nuovo budget e torna pronto dopo il rilascio. |
| GW-58IE-03 | Entrambi i ruoli rifiutano parametri invalidi prima di aprire SQLite, rispettano il limite di un solo tentativo e fermano i retry alla scadenza. |
| GW-58IE-04 / GW-58ID-02 | Lo store accetta un indice strutturalmente equivalente con identificatori tra virgolette e rifiuta sei varianti incompatibili anche al riavvio. |
| GW-58IE-05 / D-065 | Per entrambi i ruoli, la copia della directory a connessioni chiuse conserva schema e righe. La factory sullo store ripristinato supera il controllo di integrità e la readiness restituisce 204. |

Lo stesso smoke avvia `source-api-adapter` con un certificato autofirmato, il registro di esempio e un file di quota sintetico. Verifica il 204 senza corpo e il rifiuto degli argomenti aggiuntivi con codice 2.

Per `analysis-batch` lo smoke usa quattro chiavi effimere in bind RO e due pin client distinti. Verifica `204` su `/health/live`, `503` su `/health/ready` con peer irraggiungibili, `403` sulla rotta `issue` senza certificato client e codice 2 per argomenti aggiuntivi o percorso del profilo relativo.

Dopo lo smoke il job carica un solo `gateway-authority-image-<run_id>` per i quattro comandi. I profili usano il prefisso `gateway-authority-image-`, `imageName=gateway-authority` e `manifestSchema=ouf.gateway-authority-tested-image.v1`. Lo ZIP contiene esattamente `image.tar.gz`, `manifest.json` e `SHA256SUMS` alla radice. Il manifest lega repository, commit revisionato e testato, albero Git, run e tentativo, tag, ID Docker e revisione OCI al nome, dimensione e SHA-256 dell’archivio compresso. `sha256sum -c SHA256SUMS` verifica i byte dell’archivio. Il consumatore verifica anche il digest dello ZIP, la provenienza e l’identità dell’immagine. Il primo avvio usa `module-install` con l’argomento del ruolo. Gli aggiornamenti usano `module-release` con l’ID installato come predecessore.

Al task di rilascio in `ouf-deploy` competono selezione della run qualificata, trasporto dell’artefatto, verifica di digest e provenienza, materializzazione dei volumi e dei segreti, binding privati e avvio della revisione approvata. La qualifica d’installazione comprende APISIX, identità effettive, policy del realm, raccolta metriche e ripristino dei due store.
