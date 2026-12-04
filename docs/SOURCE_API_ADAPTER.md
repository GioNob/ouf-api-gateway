# Adattatore southbound `fetch` per `ouf.vertical-source.v1`

Contratti: `ouf.source-api.v1` rev. 3, §2 (binding e `fetch`) e §7 (autorizzazione); fonte
`ouf.vertical-mock.v1` §2–§4. Disegno: `parere-61f.md` (ricognizione della linea V).

## Ruolo e confini
`POST /internal/sources/v1/fetch` è il solo punto d'uscita verso i verticali. Il percorso è:

```
Ingestion / Onboarding --OIDC--> APISIX --ricevuta--> source_api_adapter --TLS, IP verificato--> verticale
```

- **APISIX** verifica il JWT (issuer, audience, scope tecnico, attore `SERVICE`, client del workload
  dalla proiezione d'installazione) e conia una ricevuta breve.
- **L'adattatore** (`tools/source_api_adapter.py`) ricontrolla la ricevuta sui byte esatti ricevuti,
  poi applica grammatica, binding, limiti, segreto e trasporto. Non si fida di nessuna intestazione
  d'identità del chiamante e rifiuta una richiesta che porta ancora `Authorization`.
- Il processo si avvia con `python -B -m tools.source_api_adapter --configuration <file>`, come
  utente non root. È un server TLS con un processo figlio per richiesta (`ForkingMixIn`), così la
  scadenza `SIGALRM` resta nel thread principale e un guasto non contamina le altre richieste.

## Ricevuta di ammissione
Intestazione `X-OUF-Source-Fetch-Receipt`: `base64url(claims).hmac-sha256`, con scopo separato
`ouf-source-api-fetch-v1`. Una ricevuta del provider semantico non vale qui.

| Claim | Controllo |
|---|---|
| `purpose`, `installation`, `issuer`, `audience`, `scope` | uguali alla configurazione |
| `actor` | `SERVICE` |
| `workload` | uno dei due client configurati: `INGESTION` oppure `ONBOARDING` |
| `tenant` | formato chiuso, poi confrontato con `tenants` del binding |
| `requestHash` | SHA-256 di metodo, target e corpo esatti |
| `iat`, `exp` | durata massima 30 secondi |

La chiave HMAC è un file privato (`receiptKeyFile`), come per il provider semantico. La ricevuta è
riutilizzabile solo fino alla scadenza: il trasporto è in sola lettura.

## Registro dei binding
È configurazione privata d'installazione (D-058): nel repository ci sono solo lo schema
`schemas/source-api-binding-registry-v1.json` e l'esempio fittizio
`tests/fixtures/source-api-binding-registry-example.json`.

```json
{"schema": "ouf.source-api-binding-registry.v1", "revision": 1, "bindings": [{
  "bindingRef": "gateway://sources/<id>", "title": "…", "contract": "ouf.vertical-source.v1",
  "origin": "https://<host>[:<porta>]", "allowedNetworks": ["<cidr>"],
  "credentialRef": "secret://<nome>", "trustRef": "trust://<nome>",
  "tenants": ["<tenant>"], "collections": ["*"],
  "limits": {"maxPageBytes": 5000000, "timeout": "PT20S", "maxRequestsPerMinute": 60, "maxConcurrency": 4},
  "status": "ACTIVE"}]}
```

- Forma chiusa, controllata anche nel codice (l'adattatore usa solo la libreria standard). Il codice è
  più severo dello schema dove JSON Schema non arriva: CIDR valido, `bindingRef` unico, numeri interi
  veri, nessun `workload://`.
- `allowedNetworks` accetta CIDR IPv4 da `/24` a `/32`. Usare il prefisso più stretto
  coerente con il set DNS approvato. `origin` richiede un nome DNS per il controllo TLS.
- `secret://<nome>` si risolve in `<secretsDirectory>/<nome>`: file regolare, un solo link, dello stesso
  utente del processo, senza permessi di gruppo o altri, senza link simbolici. Il nome non diventa mai
  un percorso libero.
- `workload://` è rifiutato all'avvio (`CREDENTIAL_PROVIDER_UNAVAILABLE`) finché non c'è un fornitore
  d'identità configurato.
- `trustRef` (aggiunta di questo task, facoltativa) indica l'ancora di fiducia della CA privata del
  verticale, in `<trustDirectory>/<nome>`. Senza `trustRef` vale il trust store di sistema.
- Il registro e il segreto si rileggono **a ogni richiesta**: revoca (`status: INACTIVE`) e rotazione
  del token valgono dalla richiesta successiva, senza riavvio. Un registro non valido ferma l'avvio;
  a processo avviato dà `SOURCE_UNAVAILABLE` finché non è corretto.

### Evidenza della pubblicazione per `ITEMS`

L'opzione `activePublicationsFile` indica un file privato scritto dall'owner Onboarding
(task `task-v-enable-publications-projection`). L'adattatore monta la directory condivisa in
sola lettura per osservare ogni sostituzione atomica del file. Il file ha schema `ouf.source-api-active-publications.v1`, con `installation`,
`registryRevision`, `issuedAt`, `expiresAt` (secondi UTC interi) e `publications`. Ogni riga contiene
`tenant`, `bindingRef`, `collection`, `sourceId` e `publicationId`. La coppia sorgente/pubblicazione
deve essere quella attiva per l'unica associazione tenant, binding e collezione (§2.2).
La riga può inoltre contenere `fields` e `status`, liste non vuote di nomi di campo esatti e
codici di stato nativi. Onboarding deve proiettarle dalla selezione dell'Extraction Profile
approvato per quella pubblicazione. Omette la chiave quando il profilo non prevede la relativa
selezione. Una lista presente ma malformata blocca la lettura della pubblicazione interessata.
La proiezione Onboarding con sole identità è compatibile con le letture prive di selezione.
Per attivare i profili con proiezione o filtro serve il producer aggiornato con questi due attributi.
Le versioni Gateway precedenti rifiutano le nuove chiavi. Il producer può emetterle dopo
l'aggiornamento dei lettori Gateway.
L'owner sostituisce atomicamente il file dopo una propria lettura a intervalli di al massimo
10 s. La validità di ciascuna proiezione è al massimo 30 s.

L'adattatore la verifica prima di quota, segreto e DNS. Prima di rilasciare una pagina `200`
rilegge registro ed evidenza, verificando che sorgente, pubblicazione, binding e selezione coincidano.
L'assenza, la scadenza, il cambio di pubblicazione o un'associazione ambigua bloccano `ITEMS`.
La consegna e il rinnovo dell'evidenza sono parte dell'installazione governata.

## Grammatica chiusa
| `resource` | Chiamata al verticale | Workload |
|---|---|---|
| `COLLECTIONS` | `GET /collections` | Ingestion, Onboarding |
| `SCHEMA` | `GET /collections/{c}/schema` | Ingestion, Onboarding |
| `ITEMS` | `GET /collections/{c}/items` | solo Ingestion |

- `collection` segue il pattern del contratto (`^[a-z][a-z0-9_-]{0,62}$`).
- `ITEMS` ammette `mode` (`CURSOR`, `WATERMARK`, `SNAPSHOT`) e `limit` (1–1000). `CURSOR`: `cursor`.
  `WATERMARK`: prima pagina con `changedSince` (RFC 3339) ed eventuale `afterId`, poi solo `cursor`.
  `SNAPSHOT`: `page`. Senza `mode` vale solo `limit`.
- I token (`cursor`, `page`) sono opachi, nell'alfabeto `[A-Za-z0-9._~+/=-]`, fino a 4096 caratteri.
  Ogni valore è codificato in query senza caratteri sicuri, quindi un token non cambia mai percorso
  né host. Ogni altro campo, intestazione o percorso del chiamante è rifiutato con
  `SOURCE_REQUEST_INVALID` **prima** di DNS e connessione.
- Per `ITEMS` l'adattatore aggiunge le sole liste dalla riga approvata. Le codifica in CSV
  come insiemi, in ordine stabile, su ogni richiesta, comprese le continuazioni e ogni nuovo
  poll `WATERMARK`. Il verticale confronta le selezioni esplicite con quelle dei token e con
  lo schema corrente. I suoi errori `INVALID_POSITION` e `INVALID_FIELDS` restano cause di
  `422 SOURCE_REQUEST_REJECTED` e la richiesta termina al primo tentativo.
  Quando si elimina una selezione dal profilo, il nuovo perimetro richiede una nuova lettura
  iniziale. Il mock eredita la selezione del token quando il parametro è omesso e rifiuta una
  selezione esplicitamente vuota. Per i token nel formato del mock, l'adattatore rileva la
  selezione rimossa e rende `422 SOURCE_REQUEST_REJECTED` con `reason: INVALID_POSITION`
  prima della quota e della chiamata alla fonte. La verifica della firma e della validità dei
  token inoltrati compete al verticale. Per altri formati di token, eliminare una selezione
  richiede che il chiamante riparta da una lettura iniziale.

## Trasporto
- DNS risolto e **ogni** indirizzo verificato con `tools/southbound_security.validate_destination`:
  host e porta registrati, classi vietate (loopback, link-local, multicast, riservati), CIDR del binding.
- Connessione all'indirizzo verificato (`PinnedHTTPSConnection` del relay semantico), con SNI e verifica
  TLS del nome; TLS 1.2 o superiore. Nessun secondo lookup DNS.
- Solo intestazioni tecniche: `Accept`, `Accept-Encoding: identity`, `Authorization: Bearer <segreto>`,
  `User-Agent`. Il bearer va solo all'origine del binding.
- Una scadenza unica (`limits.timeout`) per DNS, TLS, intestazioni e corpo. Un solo tentativo.
- Nessun redirect: un `3xx` è `SOURCE_RESPONSE_INVALID`.
- Byte contati anche con `chunked`; oltre `maxPageBytes` la risposta è `SOURCE_RESPONSE_TOO_LARGE`
  senza corpo parziale. Una risposta più corta del `Content-Length`, o un `chunked` interrotto, è
  `SOURCE_UNAVAILABLE`. Un corpo d'errore oltre 64 KiB non si interpreta, ma lo stato della fonte si
  mappa comunque secondo la tabella degli errori.

## Risposta
- `200` con i byte del verticale **invariati**, più `X-Ouf-Source-Schema-Version` e, se la busta la
  dichiara, `X-Ouf-Source-Epoch`.
- Se è approvata una lista `fields`, la fonte esegue la proiezione. Ogni item ammette i metadati
  `id`, `revision`, `op` e `changedAt`. Un `UPSERT` può inoltre contenere in `properties` solo
  i campi approvati. Una violazione a qualsiasi livello dell'item fa respingere l'intera pagina
  con `SOURCE_RESPONSE_INVALID`.
- La versione viene da `X-Schema-Version` o dal campo `schemaVersion` del corpo: almeno uno deve
  esserci e, se ci sono entrambi, devono coincidere (D-076). Per `SCHEMA` e `ITEMS` il campo
  `collection` del corpo deve essere quello chiesto.
- **Unica eccezione:** `COLLECTIONS` con un binding a `collections` ristretto. Il catalogo è filtrato
  alle collezioni ammesse, il digest è ricalcolato (`ouf.vertical-mock.v1` §3) e la risposta porta
  `X-Ouf-Catalog-Filtered: true`.

## Errori
Corpo chiuso `{"code","reason"?,"schemaVersion"?,"epoch"?,"retryAfter"?}`.

| Causa | `code` | HTTP |
|---|---|---|
| Fonte `410` | `SOURCE_CURSOR_EXPIRED`, `reason` `RETENTION` o `EPOCH_CHANGED`, `epoch` nuova | 410 |
| Fonte `429` | `SOURCE_RATE_LIMITED`, `retryAfter` da `Retry-After` in secondi interi | 429 |
| Fonte `503`, scadenza, rete, TLS, DNS fuori dai CIDR | `SOURCE_UNAVAILABLE`, `retryAfter` se c'è | 503 |
| Fonte `401` o `403` | `SOURCE_CREDENTIAL_REJECTED` | 502 |
| Pagina oltre il limite | `SOURCE_RESPONSE_TOO_LARGE` | 502 |
| Redirect, tipo, codifica o JSON non validi, versione assente o discordante | `SOURCE_RESPONSE_INVALID` (aggiunta) | 502 |
| Fonte `400`, `404`, `409` autenticati | `SOURCE_REQUEST_REJECTED` (aggiunta), `reason` = codice della fonte | 422 |
| Binding sconosciuto, inattivo, di altro tenant, collezione o risorsa fuori perimetro | `SOURCE_BINDING_NOT_ALLOWED`, risposta identica | 403 |
| Ricevuta assente, non valida, scaduta o `Authorization` del chiamante | `SOURCE_ADMISSION_DENIED` (aggiunta) | 403 |
| Grammatica | `SOURCE_REQUEST_INVALID` (aggiunta) | 400 |
| Limite condiviso di frequenza | `SOURCE_RATE_LIMITED`, `retryAfter` | 429 |
| Diniego di autenticazione del coordinatore PostgreSQL identificato | `SOURCE_ADMISSION_DENIED`, senza `Retry-After` | 403 |
| Coordinatore della frequenza indisponibile o avvio con esito indeterminato | `SOURCE_UNAVAILABLE` | 503 |
| Limite locale di concorrenza | `SOURCE_UNAVAILABLE`, `retryAfter: 1` | 503 |

Il client Ingestion 61g conserva `X-Ouf-Source-Schema-Version`, `X-Ouf-Source-Epoch` e i codici
tipizzati, inclusi i quattro aggiunti dalla revisione 3. I codici tipizzati transitori sono
`SOURCE_RATE_LIMITED` e `SOURCE_UNAVAILABLE`. Una risposta priva di codice riconosciuto segue la
classificazione HTTP del client. Il plugin APISIX di quota usa questo percorso con `429`.
Tipi JSON errati, annidamento eccessivo e surrogati producono `400 SOURCE_REQUEST_INVALID`.

## Limiti
- Corpo in ingresso fino a 16 KiB, `Content-Length` obbligatorio, niente `Transfer-Encoding`.
- `maxRequestsPerMinute` usa una finestra scorrevole per installazione e binding, aggiornata
  atomicamente su un primario PostgreSQL condiviso prima di chiamare la fonte. Tutte le repliche
  usano lo stesso primario e lo stesso registro governato. L'installazione deve impedire primari
  concorrenti e perdita di addebiti confermati durante il failover.
- `maxConcurrency` per binding continua a usare `flock` sul volume privato `stateDirectory`
  condiviso dai processi e dalle repliche dello stesso host. Il kernel rilascia gli slot a fine processo.
- `maxWorkers` limita i processi figli in totale.

## Segreti e log
- Il bearer non compare in log, errori o eccezioni: le eccezioni di trasporto sono sostituite da codici
  fissi (`from None`). Un token sentinella lo prova nei test.
- Una riga per richiesta su `stderr`:
  `SOURCE_API_FETCH code=<codice> durationMs=<n> bytes=<n> correlationId=<id validato o ->`.
  Mai bearer, URL, query, cursori, corpi o `bindingRef`.
- I dinieghi di binding distinguono nei log cause chiuse come `TENANT`, `ROLE`, `COLLECTION` e
  `PUBLICATION_UNVERIFIED`. Al chiamante restituiscono tutti `SOURCE_BINDING_NOT_ALLOWED`.

## Configurazione del processo
Chiavi chiuse: `listenAddress`, `listenPort`, `maxWorkers`, `requestTimeoutSeconds`, `fetchPath`,
`admission` (`installation`, `issuer`, `audience`, `scope`, `workloads.INGESTION`,
`workloads.ONBOARDING`), `receiptKeyFile`, `registryFile`, `secretsDirectory`, `trustDirectory`,
`stateDirectory`, `tlsCertificateFile`, `tlsPrivateKeyFile`, `rateDatabaseFile` e
`activePublicationsFile` facoltativo.
Sono tutti parametri d'installazione
(D-056): nessun host, porta, rete, client IAM o percorso è cablato.

Installare `psycopg[binary]` e applicare `ops/source-api-rate-quota.sql` come proprietario dedicato.
Al ruolo dell'adattatore concedere `USAGE` sullo schema `ouf_source_api` ed `EXECUTE` su
`ouf_source_api.charge(text, integer)`. `rateDatabaseFile` è un file privato con una singola
conninfo libpq che identifica il primario e il database. La connessione usa TLS `verify-full`.

L'adattatore classifica il primo errore di connessione dai campi strutturati esposti da Psycopg.
Gli SQLSTATE `28P01` e `28000` o, in assenza di SQLSTATE, la routine PostgreSQL `auth_failed`
nell'`ErrorResponse` identificano un diniego e producono `403 SOURCE_ADMISSION_DENIED` senza
`Retry-After`. Quando Psycopg perde quei campi durante l'avvio, un rifiuto può ricadere nel
`503 SOURCE_UNAVAILABLE` indeterminato. I retry di avvio spettano al chiamante entro il budget
esistente. L'adattatore usa solo i campi strutturati e interrompe l'ammissione in entrambi i casi
prima di contattare la fonte.

Se sono già attive repliche con quota locale, fermarle e lasciare scadere la finestra di 60 secondi
prima di ammettere traffico con il coordinatore condiviso.

## Prove (D-082)
`tests/test_source_api_adapter.py`, con un verticale fittizio TLS (`tests/source_api_vertical_fixture.py`,
CA effimera generata nel test):

| Prova | Test |
|---|---|
| GW-A14 (SSRF): vettori nel percorso, nei token e nel riferimento, zero connessioni | `test_grammar_vectors_are_refused_before_any_connection`, `test_binding_reference_vectors_are_refused`, `test_tokens_are_opaque_query_values_that_never_change_path_or_host` |
| GW-A14: DNS fuori CIDR, rebinding, loopback, metadata, IPv6 e IPv4-mapped | `test_dns_answers_outside_the_binding_networks_never_connect`, `test_ipv4_mapped_answer_of_an_allowed_address_never_connects` |
| TLS con SNI e nome verificato | `test_tls_name_verification_and_trust_anchor_are_enforced`, `test_tls_name_is_verified_even_with_the_trusted_ca` |
| Ammissione e risposta identica senza enumerazione, segreto non letto | `test_not_allowed_is_identical_for_unknown_inactive_foreign_and_out_of_scope`, `test_receipt_failures_stop_before_grammar_and_transport` |
| GW-01 (PULL `fetch`), tabella errori riga per riga, un solo tentativo | `test_source_errors_map_to_the_typed_table`, `test_items_cursor_reaches_registered_origin_with_bearer_and_bytes_unchanged` |
| Limiti: scadenza, pagina al limite e oltre (anche chunked), risposta incompleta | `test_deadline_bounds_a_slow_source`, `test_page_at_the_limit_passes_and_limit_plus_one_fails_without_partial_body`, `test_incomplete_response_is_unavailable` |
| Frequenza e concorrenza per binding | `test_shared_rate_limit_across_replicas_and_restart`, `test_concurrency_limit_is_shared_across_workers` |
| Autenticazione del coordinatore durante l'avvio, campi esposti e classificazione registrati in CI con Psycopg 3.2.13 | `test_rate_store_startup_authentication_with_pinned_psycopg` |
| Rotazione e revoca | `test_registry_rotation_and_revocation_apply_to_the_next_request` |
| Readiness HTTPS, perdita e ripristino dei file locali | `test_readiness_checks_live_local_files_over_tls`, `deploy/authority/smoke.sh` |
| Segreti e log | `test_forked_server_serves_and_logs_only_code_duration_bytes_and_correlation`, `test_sentinel_bearer_never_appears_in_errors` |

## Bundle e ripristino

Il bundle v3 predefinito resta compatibile con R-050. L'opzione di build `--include-source-api`
include `source-api-fetch` per `POST /internal/sources/v1/fetch` sul solo host interno del profilo
predisposto. In CI l'opzione si attiva con la variabile `OUF_GATEWAY_INCLUDE_SOURCE_API=true`.
L'upstream HTTPS punta all'identità DNS dell'adattatore e ha `retries: 0`. Il profilo
risolve host e porta, issuer, audience, client OIDC, workload Onboarding e Ingestion, scope,
riferimento alla chiave HMAC e quota APISIX. La chiave è una variabile del worker e viene montata
in un file privato nell'adattatore. La quota APISIX limita il traffico ammesso sul nodo. Il registro
privato governa la quota per binding, il timeout della fonte e la dimensione della pagina.

Sul data plane APISIX dedicato, aggiungere a `nginx_config` il risultato di
`tools.release_family_source_api.upstream_tls_configuration` con il percorso assoluto della CA
dell'adattatore. Lo snippet applica verifica della CA, nome e SNI nella location proxy.
Senza la configurazione NGINX la rotta risponde `503` ai chiamanti ammessi da OIDC. Le scadenze
devono consentire al client di attendere il Gateway, al Gateway di attendere l'adattatore e
all'adattatore di completare la chiamata alla
fonte entro il proprio limite. L'egress di rete effettivo (GW-A13, GW-A16) va provato sull'installazione.

Per la voce D-065 `gateway.source-api.bindings@1`, catturare in custodia revisione e digest del
registro, tenendo i segreti e la loro rotazione sotto la custodia separata. Ripristinare nell'ordine
credenziali e trust, registro validato, adattatore, rotta. Un file di staging si valida con
`tools.source_api_adapter.load_registry` prima della sostituzione atomica. Il gate APISIX usa un IdP
di prova e un verticale TLS fittizio, confronta la ricevuta con il firmatario Python e verifica byte,
scope, isolamento e quota. I retry durevoli restano di proprietà del chiamante.
