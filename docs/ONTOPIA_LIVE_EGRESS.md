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

Ogni risposta di ricerca o lettura identifica l'intero insieme di risultati mediante `X-OUF-Catalog` e `X-OUF-Authority`. Non si mescolano fonti. Semantic dovrà associare questi dati a ogni candidato prima di aggregare e verificare la corrispondenza con la voce richiesta. L'ordine non attribuisce autorevolezza.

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
- Una sola chiamata fisica per richiesta ammessa. Pausa della sola voce per 5/15/60/300/900 secondi più jitter fino al 20%, rispettando anche `Retry-After` in secondi o data HTTP. Alla scadenza passa una sola nuova richiesta di prova. Il successo riapre. Nessuna coda o ripetizione autonoma. Budget durevole della singola operazione, cancellazione e recupero governato restano al proprietario Semantic.
- Un solo container e volume locale persistente `/state` per il registro SQLite delle ammissioni e pause. Conserva ID, scadenze, contatori e stato, nessun contenuto. Le transazioni terminano prima dell'I/O. Le occupazioni interrotte scadono dopo timeout più due secondi, senza azzerare la quota. Un esito interrotto prima del commit non permette di conoscere un eventuale nuovo Retry-After. Non replicare il processo su più volumi e non cambiare ID per aggirare le pause.

## Installazione separata

Usare [Dockerfile](../deploy/live-catalog/Dockerfile) con contesto radice e [compose.yaml](../deploy/live-catalog/compose.yaml). Base fissata al digest già usato nel repository. L'installazione fornisce `CATALOG_IMAGE` senza tag, `CATALOG_DIGEST` della build approvata, `CATALOG_GATEWAY_NETWORK` e `CATALOG_EGRESS_NETWORK`. Nessuna porta pubblicata. Root in sola lettura, UID/GID 10001, zero capability, riavvio ordinario. Montare in sola lettura `/tls/server.pem`, `/tls/server.key`, `/tls/gateway-ca.pem` con CA emittente riservata al solo Gateway. Montare separatamente solo i file CA e credenziale eventualmente referenziati. Il volume dati deve essere scrivibile dall'UID del servizio.

L'apply valida prima l'intero file, mantiene l'ultima configurazione valida in caso di errore, allinea firewall e rotta dedicata, poi ricrea il container sullo stesso volume e digest. Lo script di apply, la rotta effettiva, l'emissione dei certificati e il firewall sono integrazioni di installazione, non incluse nel programma. Consentire solo ingresso Gateway sulla porta TLS 8443, DNS autorizzato e destinazioni approvate con scadenza sicura. Nessuna uscita diretta da Semantic. Il relay ricontrolla tutte le risposte DNS a ogni invio, connette il socket numerico e verifica TLS sul nome originale.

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
