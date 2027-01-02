# Uscita facoltativa per cataloghi dal vivo

D-232…234. La copia locale resta il primo percorso e funziona anche a porta spenta. Il servizio non aggiorna la copia, non adotta termini e non decide l'apertura del Gateway. Il task 925 prepara il recinto e l'installazione separata. Nessun cambio all'esercizio R3.

```text
Semantic ──→ copia locale
    └── HTTPS + identità di servizio ──→ Gateway esistente, rotta southbound dedicata
                                            │ mTLS, rete privata
                                      porta cataloghi ──→ volume locale /state
                                            │ DNS controllato + TLS al nome su indirizzo verificato
                                      filtro di uscita indipendente
                                            ├── catalogo A
                                            └── catalogo B
```

## Decisione sul Gateway in cinque righe

1. Il PET richiede il transito southbound anche per le letture. Semantic raggiunge solo il Gateway.
2. Una rotta dedicata valida il bearer di servizio, autorizza Semantic e applica la quota aggregata.
3. Il Gateway elimina credenziali, cookie e identità, apre mTLS verso la porta e disabilita i tentativi automatici.
4. La porta accetta solo il certificato della CA dedicata al Gateway, limita ogni fonte e verifica la grammatica.
5. Il filtro indipendente richiesto da GW-NET-01…04 limita anche le destinazioni dinamiche in caso di compromissione.

## Contratto HTTP

Un'operazione interroga una sola voce. Per la prima voce basta configurare i percorsi di ricerca e lettura in Semantic sullo stesso Gateway HTTPS. La rotta deve conservare metodo, corpo, query, stato, media type, `Retry-After` e intestazioni di provenienza. Nessuna riscrittura del corpo da parte del Gateway. Le risposte sono `no-store`.

| Richiesta privata | Risposta 200 |
|---|---|
| `GET /catalogs` con mTLS | Array ordinato per `order` crescente, poi `id`. Espone solo `id,name,authority,order,profile`. |
| `POST /catalogs/{id}/search` con mTLS | JSON SPARQL originale con `results.bindings`, massimo 50, 400 o 2001 righe secondo il modello. |
| `GET /catalogs/{id}/fetch?uri={iri_codificato}` con mTLS | `text/turtle` e `X-OUF-RDF-Scope: OUTGOING_ASSERTED_SUBJECT_TRIPLES`. |
| `GET /live`, `GET /ready` su TLS | Processo vivo, rispettivamente processo con archivio locale disponibile. Nessun contatto con i cataloghi. |

Ogni risposta riuscita di ricerca o lettura identifica l'intero insieme di risultati mediante `X-OUF-Catalog` e `X-OUF-Authority`. Non si mescolano fonti. Semantic dovrà associare questi dati a ogni candidato prima di aggregare e verificare la corrispondenza con la voce richiesta. L'ordine non attribuisce autorevolezza.

Ricerca con `application/x-www-form-urlencoded; charset=UTF-8`, solo `query` e `format=application%2Fsparql-results%2Bjson`. Lettura senza corpo, solo `uri`. Il relay genera una CONSTRUCT per soggetto sullo stesso endpoint, senza dereferenziare IRI, import o rimandi. Solo POST verso il catalogo. Il parser RDF e il controllo dei candidati in Semantic restano necessari.

Il profilo `sparql-v1` accetta solo le forme correnti con grafo esatto, prefissi ammessi e limiti del validatore. Esclude le ricerche per valori delle righe, le query storiche senza ambito e la sonda generica. Accetta al massimo tre radici prima dei sinonimi, con limite di costo 48 e parole di 2–32 caratteri alfabetici, anche composte con underscore. Gli identificativi hanno al massimo 160 caratteri dopo il prefisso e otto componenti. Nessun campo libero. Una parola breve può essere anche un cognome o un dato di riga. Solo Semantic conosce l'origine e deve escludere valori, descrizioni e identità **prima** della generazione delle query. Fino a quel controllo la riservatezza end-to-end non è dimostrata.

La porta non registra URL, termini, corpi, intestazioni o eccezioni. Sul Gateway escludere query string, corpi e credenziali anche dai log di errore e dal tracing. Per audit usare esclusivamente voce, operazione, esito, attesa e tempi. L'attestazione di provenienza dei 429 su `X-OUF-Exchange-Id` compete al Gateway. La porta non firma e non inoltra tale identificativo.

## Configurazione per 925

Usare [l'esempio completo](../deploy/live-catalog/catalogs.example.json) come unico `/config/catalogs.json`. La prima destinazione deriva da `schema-gov-provider-boundary.md:13` del repository Semantic. Endpoint e valori di capacità sono esempi da qualificare. Il nome TLS del servizio deve coincidere con il certificato. Schema del file, senza chiavi extra o duplicate, massimo 128 KiB.

| Campo | Vincolo |
|---|---|
| `tlsName`, `catalogs` | Nome TLS per la verifica locale, da 1 a 16 voci. |
| `id`, `name` | ID stabile e unico, iniziale minuscola, lettere minuscole, cifre o trattino, massimo 32. Nome visualizzato, massimo 100. |
| `authority`, `order` | HIGH, MEDIUM o LOW esplicito, ordine da 1 a 65535. |
| `baseUrl`, `queryPath` | Origine HTTPS con nome DNS minuscolo e percorso base facoltativo senza barra finale, porta standard. Percorso di interrogazione assoluto aggiunto alla base. Niente indirizzi letterali, credenziali, query, frammenti o segmenti relativi. |
| `profile`, `graph` | Profilo registrato e IRI del grafo. I nomi ammessi per la rete sono solo gli host di `baseUrl`. |
| `namespaces`, `metadataPrefixes` | Da 1 a 32 prefissi ammessi, da 0 a 32 prefissi di esclusione, terminati da barra o cancelletto. |
| `ca`, `credentialFile` | `system` o CA PEM dedicata in `/ca/`. Credenziale assente con `null` oppure percorso di un file bearer in `/run/secrets/`, per il solo catalogo. Mai il token in configurazione. |
| `timeoutSeconds` | Da 1 a 30 inclusi DNS, connessione, TLS e risposta. Tenerlo sotto la scadenza del chiamante. |
| `maxRequestBytes`, `maxResponseBytes` | Massimi 65536 e 8388608. La richiesta deve contenere almeno l'IRI di controllo del binding. |
| `concurrency`, `quotaPerMinute` | 1–16 concorrenti, massimo 24 totali per lasciare capacità di controllo. 1–600 invii per finestra mobile di 60 secondi per voce. |

Esempio di seconda voce da aggiungere a `catalogs` con un nuovo `apply`. La voce ha grafo e namespace propri. Per provarla con Semantic occorre generare le query con questi valori.

```json
{
  "id": "second", "name": "Catalogo di esempio", "order": 2, "authority": "LOW",
  "baseUrl": "https://catalogo.example/base", "queryPath": "/select",
  "profile": "sparql-v1", "graph": "https://catalogo.example/graph",
  "namespaces": ["https://catalogo.example/vocab/"], "metadataPrefixes": [],
  "ca": "system", "credentialFile": null,
  "timeoutSeconds": 4, "maxRequestBytes": 65536, "maxResponseBytes": 1048576,
  "concurrency": 2, "quotaPerMinute": 20
}
```

Un nuovo dialetto entra in un modulo accanto a `tools/live_sparql.py` registrato in `PROFILES`. Il metodo `prepare` valida e prepara l'invio senza I/O. L'invio usa il trasporto vincolato e restituisce `ProviderResponse`. Nessun caricamento di codice da configurazione.

## Guasti e ripartenza

- Richiesta malformata 400, termine o ambito vietato 403, rotta ignota 404. Redirect, certificato non valido, indirizzo vietato, risposta non valida o eccessiva danno 424 senza riprova automatica. Gli errori 400/422 del catalogo restano distinti per la variante portabile di Semantic.
- 5xx, timeout e DNS assente danno 503. Quota, saturazione o 429 danno 429. Esempio di risposta con `Retry-After: 15` e `{"error":"RETRY_LATER","retryAfterSeconds":15,"message":"Riprova tra 15 secondi"}`.
- Al massimo una chiamata fisica per gruppo di richieste identiche ammesse. Pausa della sola voce per 5/15/60/300/900 secondi più jitter fino al 20%, rispettando anche `Retry-After` in secondi o data HTTP. Alla scadenza passa una sola nuova richiesta di prova. Il successo riapre. Nessuna coda o ripetizione autonoma. Budget durevole della singola operazione, cancellazione e recupero governato restano al proprietario Semantic.
- Un solo container e volume locale persistente `/state` per il registro SQLite delle ammissioni e pause. Conserva ID, scadenze, contatori e stato, nessun contenuto. Le transazioni terminano prima dell'I/O. Le occupazioni interrotte scadono dopo timeout più due secondi, senza azzerare la quota. Un esito interrotto prima del commit non permette di conoscere un eventuale nuovo Retry-After. Non replicare il processo su più volumi e non cambiare ID per aggirare le pause.

## Installazione separata e proprietario unico

Costruire [l'immagine della porta](../deploy/live-catalog/Dockerfile) dalla radice. Il solo proprietario di rete, container e avvio è `tools/ontopia_egress/fence.py` di ouf-deploy, secondo `docs/CATALOG_EGRESS_NETWORK.md`. Nessun servizio Compose parallelo. L'installatore deve validare anche il profilo applicativo con `Catalog` prima di sostituire la configurazione corrente. Il solo `plan` del recinto non verifica l'intera grammatica.

- Un container `ouf-ontopia-egress`, immagine locale immutabile, UID/GID 10001, root in sola lettura, nessuna capability, 64 PID, 1 GiB, tmpfs su `/tmp`. Una sola rete esclusiva `ouf-catalog` sul bridge `br-ouf-cat`, nessuna porta pubblicata.
- Bind in sola lettura da `/opt/ouf-catalog-egress/catalogs.json` a `/config/catalogs.json`, da `/etc/ouf-catalog-egress/tls` a `/tls`, singoli file CA e credenziale referenziati sotto `/etc/ouf-catalog-egress` ai percorsi dichiarati. In modalità locale anche `/opt/ouf-catalog-egress/hosts` su `/etc/hosts`. Solo l'host risolve le destinazioni in questa modalità. Bind persistente scrivibile da 10001 da `/var/lib/ouf-catalog-egress` a `/state`.
- `--restart=no`. Il timer del recinto verifica le protezioni prima dello start anche dopo un arresto brusco. Escludere la porta dai riavvii generali. Su un Gateway in un altro bridge il sito deve fornire un inoltro TCP privato sull'host, riservato al Gateway e senza terminazione TLS, verso la porta 8443 del container corrente. Aggiornare la destinazione dopo ogni ricreazione. Non collegare il Gateway al bridge esclusivo. Verificare recinto, listener e rotta separatamente. Un guasto qui non condiziona l'avvio di Docker, la copia locale o il resto di OUF.

### Generare la rotta

Usare [il binding di esempio](../deploy/live-catalog/gateway.example.json) per un piano dati APISIX 3.18 southbound dedicato, con una replica. Il file è separato da quello del recinto. `{}` omette la funzione, lascia invariate le rotte e non richiede TLS. Una sezione `liveCatalog` presente ma incompleta è un errore.

```sh
python3 -B -m tools.materialize_semantic_provider_runtime --configuration deploy/live-catalog/gateway.example.json
```

Per l'avvio usare `materialize_semantic_provider_tls.materialize_tls` con lo stesso binding, il trasporto TLS privato e la coppia del listener già verificata. Proteggere le risorse restituite che contengono la chiave. Applicare insieme runtime e risorse. L'installatore fornisce `peerAddress` privato raggiungibile tramite l'host, `tlsName` identico a quello della porta, trust PEM per IAM e server della porta, coppia client e riferimento OIDC. Montare le cartelle in sola lettura. Disabilitare swap e dump per questi processi, mantenere `/dev/shm` in RAM. Nessun log di accesso, corpo, URI o tracing sul percorso, inclusi eventuali intermediari. Usare misure aggregate e sonde prive di termini.

Una sola rotta copre elenco, ricerca e lettura per tutti gli ID. Il plugin OIDC verifica firma, issuer, audience e scope. La fase access verifica anche servizio, workload Semantic, tenant e validità temporale. Usa il contatore persistente D-107 prima dell'invio. Ricostruisce solo Host, tipo e lunghezza, usa un nuovo collegamento mTLS per richiesta e restituisce corpo, stato, media type, attesa e provenienza. Nessuna delega o identità viaggia verso la porta. L'attestazione firmata di origine dei 429 per Semantic resta un'integrazione separata.

### Limiti e condivisione

Per una prima qualifica con cento chiamanti propongo **300 richieste al Gateway in 60 secondi**. Copre cento coppie ricerca/lettura e lascia spazio per elenco e picchi. Vale complessivamente anche per le risposte condivise. Pubblicare `{"count":300,"timeWindowSeconds":60}` in `rateLimitFile`. Predisporre una sola volta `window` con `0 0` e un a capo nella directory persistente `rateLimitStateDirectory`, scrivibile dal worker. Mantenerla ai riavvii. Il contatore usa finestre fisse, una sola replica e un worker. Misurare latenza del disco e saturazione prima di aumentare il carico.

Per ogni fonte partire da **al massimo 3 invii simultanei e 30 in 60 secondi mobili**, ridotti ai limiti autorizzati dal gestore e alla quota residua dopo altri usi. Senza limiti qualificati lasciare disattivata la fonte. Ripartire le quote condivise fra ID che insistono sullo stesso contratto. Il limite OUF in ingresso non autorizza più traffico esterno. Le riformulazioni di D-101 restano a carico di Semantic.

Dopo mTLS e grammatica, il coordinatore in RAM condivide per generazione, ID, operazione e SHA-256 dei byte della richiesta. Solo il primo invio prenota quota e concorrenza SQLite. Gli altri attendono al massimo il timeout della voce più quattro secondi, senza transazioni aperte. Gli errori raggiungono solo i partecipanti in attesa. I successi restano riutilizzabili 15 secondi, fino a 128 risposte e 16 MiB di corpi complessivi, con espulsione delle più vecchie. Le letture già riuscite possono quindi rimanere visibili durante una pausa per il TTL residuo. Un riavvio azzera la cache e conserva le pause e le ammissioni. La scadenza del proprietario impedisce la pubblicazione tardiva. Il listener usa al massimo 28 figli e un backlog di 128. Cento richieste diverse possono riuscire in più ondate se si liberano posti. Non c'è coda durevole nella porta.

### Certificati D-216

In ouf-deploy usare la distinta `access.certificates`, `tools/cert_autorenew/table.py`, `issue.py` e `ouf-certificati`. Mantenere separati i ruoli e le chiavi emittenti. Per ciascuna foglia dichiarare nome, UID, catena, percorso nella generazione, EKU, unità di ricarica, client di prova e impatto limitato al catalogo dal vivo. Identità stabile `spiffe://<installazione>/ouf/<ruolo>`.

| Ruolo proposto | Uso e pubblicazione | Ricarica e prova |
|---|---|---|
| `catalog-port` | server, SAN DNS `tlsName`, UID 10001, `server.pem` e `server.key` nella directory esposta a `/tls` insieme a `gateway-ca.pem` | Riavvio della sola porta sotto controllo del recinto. Verifica da Gateway con SNI, foglia corrente e `GET /catalogs` |
| `catalog-gateway-client` | client, emittente riservata solo a questo ruolo, `client.pem` e `client.key` leggibili solo dal worker | Rilettura per chiamata. Provare la nuova identità e il rifiuto di un client estraneo |
| `catalog-gateway` | server del listener dedicato, SAN del Gateway privato | Rigenerare la risorsa SSL e ricaricare il solo piano dati dedicato. Sonda da Semantic |

Verificare con `ouf-certificati spiega <ruolo>`, poi `ouf-certificati rinnova --riga <ruolo> --iniziale` su destinazioni vuote. Dopo la pubblicazione in attesa di prova (75), abilitare `ouf-certificati.timer` e chiamare `ouf-certificati controlla`. I default interni sono 90 giorni con anticipo di 30, regolabili in `certificate-settings.json`. Pubblicare le coppie per generazione, verificare catena, identità, uso e prova fresca, tornare solo a una coppia ancora valida. A scadenza il nuovo handshake fallisce anche per un risultato in cache. Segnalare un solo incidente della funzione opzionale e riaprirla dopo rinnovo verificato.

**Integrazione di sito necessaria.** La tabella attuale considera una catena diversa dalla CA interna come esterna e la sorveglia soltanto. Per emettere automaticamente il client con CA esclusiva occorre aggiungere quell'emittente al gestore unico, con la sua custodia, e predisporre proiezione delle directory, unità e sonde specifiche. Non montare la CA generale come `gateway-ca.pem`. Fino a questa integrazione il rinnovo automatico completo è un prerequisito aperto per l'attivazione.

### Prova isolata Linux

Servono Docker locale rootful, Python 3.11+ con PyYAML, PyJWT e cryptography, `/dev/shm` disponibile, immagine APISIX 3.18, immagine della porta costruita da questo checkout e Python 3.13 già locali. Eseguire dalla radice, sostituendo i tre riferimenti con quelli locali.

```sh
python3 -B tests/integration/live_catalog.py --gateway apache/apisix:3.18.0-debian --relay ouf-live-catalog:928 --python python:3.13-slim
```

Il banco usa un bridge interno TEST-NET, CA e issuer effimeri, nessuna porta pubblicata. Avvia il listener e il trasporto dell'immagine, ammettendo solo nel lanciatore di prova due indirizzi di documentazione /32 altrimenti respinti. La terza voce usa un altro nome TLS sul secondo simulatore. Conta gli invii e verifica anche assenza di token, workload errato, pause, quota, arresto brusco e scadenza delle due foglie mTLS. Budget di 48 secondi più pulizia per ID. Non esercita nftables, il timer, la mediazione dell'host, il gestore D-216 o i riavvii macchina richiesti da D-231.

## Lavoro successivo in Semantic

Riferimenti in `wt-829/src/main/java/it/comune/trieste/ouf/semantic/`. I file senza altra directory sono in `adapters/discovery/`.

| File e righe | Modifica necessaria |
|---|---|
| `SchemaGovProvider.java:27–37,47–64,75–88,118–125` | Istanza, ID, identità di configurazione e risorsa di prova per voce. La sonda SELECT costante a riga 59 non è ammessa dalla grammatica. Usare una ricerca ammessa della voce e verificare la risposta reale. |
| `SchemaGovProvider.java:135–148,201–202,228–260,264–281,306–310` | Minimizzare l'intento a monte, separare i campioni locali, scegliere dialetto, percorsi e autorevolezza dalla voce. Togliere HIGH fisso e legare risultati e letture allo stesso ID. |
| `SchemaGovProperties.java:11–20,43–52,69–94` | Elenco con ID, nome, ordine, autorevolezza, profilo, percorsi, limiti, prefissi, grafo ed esclusioni senza default nazionali. |
| `SchemaGovRanking.java:7–11,20–21,69–70` | Nome mostrato nei motivi, pesi per profilo, codice di errore generico. |
| `SchemaGovSparql.java:14–23,40,76,91–124,126–129,145–165` | Separare profilo, grafo e filtri già configurabili dalla singola istanza. Escludere values dal percorso esterno. Conservare i prefissi RDF standard. |
| `SchemaGovHLazy.java:20–27,76–78,299,350`, `SchemaGovSparqlOrder.java:3–5`, `ItalianDiscoveryText.java:217` | Profilo e cache per voce, campioni solo locali, tipi di ranking e diagnostica indipendenti dalla fonte. |
| `application/DiscoverySourcePolicy.java:9–24,28–35` | Sostituire il confronto con un solo ID nazionale. Applicare ordine esplicito e ricerca residua fra fonti abilitate, con copia locale prioritaria. |
| `application/DiscoveryService.java:52,73,289,584,632,706–707`, `application/DiscoveryRecovery.java:494,514` | Selezione, diagnostica e recupero TLS per ID e capacità del provider, senza controlli sulla classe concreta. |
| `GatewayOAuthProperties.java:8`, `RateLimitOriginConfiguration.java:14–19`, `Ed25519RateLimitOriginVerifier.java:34–44`, `BoundedGatewayClient.java:59–73,103–105,120–122` | Identità di servizio verso Gateway, attestazione per rotta e verifica della provenienza di ogni risposta. |
| `application/ProviderCapacityProfile.java:9,24`, `ProviderFailurePolicy.java:34–35`, `application/DiscoveryJobService.java:193` | Capacità e classificazione dei guasti per voce, senza ID o errori nazionali fissi. |
| `src/main/resources/application.yml:100–131` | Passare dalla sezione singola alla lista. Per la prima voce configurare subito i due percorsi con ID public, massimo tre parole e lo stesso grafo del file di esempio. |

La sola configurazione conserva ricerca e lettura ammesse per una voce. La selezione di più fonti, la sonda di recupero e la garanzia sull'origine dei termini richiedono le modifiche sopra.
