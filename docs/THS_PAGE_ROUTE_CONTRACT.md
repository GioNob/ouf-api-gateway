# Contratto delle rotte browser THS

Il contratto elenca le richieste che il browser deve poter inviare al Gateway per aprire ciascuna pagina, caricare gli asset, leggere una scheda ed eseguire le azioni disponibili. Login e callback OIDC sono condivisi dalle superfici THS. Il riferimento sorgente è il commit di `ouf-source-onboarding` indicato in `onboardingRevision`. [Contratto v1](../config/ths-page-route-contract-v1.json)

## Aggiornare una pagina

1. Nella revisione candidata di Onboarding, aprire l'HTML in `src/main/resources/ths/`. Verificare l'URL pubblico della pagina nel controller Java, compresa la barra finale. Riportare in `scripts` e `stylesheets` gli URL caricati dall'HTML, nell'ordine dichiarato. Ad esempio, `managed-file-picker.html` carica `picker.js`.
2. Seguire le chiamate dello script, inclusi gli helper condivisi e le azioni condizionali. Aggiungere in `api` una voce per ciascun metodo e percorso effettivo. Per esempio, l'ownership del recupero usa lo stesso percorso in GET per la scheda e in POST per la decisione. Usare `{nome}` per un identificatore variabile. Un'azione con suffisso fisso ha una propria voce.
3. Registrare i percorsi come li risolve il browser dalla pagina. Per ogni percorso di `api.GET`, elencare in `getQueries` le query complete nell'ordine inviato, senza il punto interrogativo. La stringa vuota indica l'assenza di query. Usare `{value}` per un identificatore con caratteri URI non riservati, `{number}` per cifre decimali e `{cursor}` per il cursore opaco serializzato dal browser. Scrivere alla lettera i valori fissi come `refresh=true`. Onboarding verifica gli identificatori, gli intervalli e la validità dei cursori. I parametri di navigazione come `challenge`, `handoff` e `__ths_login` e lo scambio OIDC restano separati dalle query API. Aggiornare `onboardingRevision` insieme all'inventario.
4. Usare `pageQueries` per i collegamenti di navigazione e `postQueries` per le varianti con parametri URL dei comandi. `{encoded}` indica un campo serializzato da `URLSearchParams`. Per le pagine generate da Java elencare i percorsi in `pages` rispetto a `base`. Gli asset serviti separatamente ma non richiesti dall'HTML vanno in `additionalAssets`.
5. Indicare in `profile` l'opzione di generazione della superficie e in `profiles` i sottoinsiemi opzionali. Il modello v2 comprende il modulo v1 e il cambio schema comprende la conversazione sulle fonti. Le opzioni `--table-review` e `--certificate-settings` sono disattivate per impostazione iniziale. Abilitarle solo con `ouf.workflow.table-review.mcp-url` configurato e, rispettivamente, `ouf.onboarding.certificate-settings.enabled=true`. In CI le variabili corrispondenti sono `OUF_GATEWAY_INCLUDE_TABLE_REVIEW` e `OUF_GATEWAY_INCLUDE_CERTIFICATE_SETTINGS`.
6. Aggiornare i casi in `ouf-source-onboarding/tests/browser/` che aprono la pagina o intercettano le API. Verificare il caricamento reale dello script di pagina e confrontare metodo e pathname osservati con il JSON, anche per le azioni di recupero e rifiuto. Eseguire il controllo Gateway sulla stessa revisione.

## Verifica offline

Dalla radice del Gateway, con le dipendenze di sviluppo già disponibili, eseguire:

```powershell
$env:OUF_ONBOARDING_CHECKOUT = 'C:\dev\ouf\ouf-source-onboarding'
python -m pytest -q tests/test_ths_page_route_contract.py
```

Con `OUF_ONBOARDING_CHECKOUT` il test confronta i mapping Spring e i prefissi di sessione con l'inventario, legge gli HTML e controlla i riferimenti negli script. Per una copia di lavoro in uso, impostare anche `OUF_ONBOARDING_REVISION` con lo SHA di `onboardingRevision` per leggere solo gli oggetti Git. Il confronto statico richiede di aggiornare i controlli quando cambia la costruzione dinamica degli URL. La vecchia pagina R2F, esterna alla catena di sessione THS, rimane esclusa.

Senza checkout vengono saltati solo i controlli delle sorgenti esterne. Il [test locale](../tests/test_ths_page_route_contract.py) genera i pacchetti base e completo, verifica i selettori `uri`, `uris` e `vars`, i metodi, la destinazione e `ouf-exposure: public`. Nei prefissi condivisi confronta anche le azioni ammesse in [ths_browser.py](../tools/ths_browser.py) e prova le funzioni Lua di rewrite con query valide e non valide. I test delle famiglie verificano separatamente i corpi dei comandi di autorizzazione, accesso e significati CSV. Le [regole del bundle](GATEWAY_RELEASE_BUNDLE.md#esposizione-delle-rotte-apisix) tengono interne le API chiamate dal server THS con il bearer della persona.

## Collegamenti fra elenchi (1268, Gateway 1272)

Con `--references` il selettore di Onboarding comprende la pagina
`GET /trusted-human/onboarding/references/`. Per la pratica si usa
`/trusted-human/onboarding/api/{practiceRef}/references`. La GET ammette
solo il cursore opzionale, anche per proseguire le alternative. I POST
`/prepare`, `/preview` e `/decide` richiedono sessione e CSRF.
La consultazione non genera comandi Semantic. La preparazione esplicita usa
il percorso HUMAN di proposta esistente. Onboarding verifica la sessione,
la pratica, le colonne, l'opzione e i permessi correnti.

Il filtro attende l'intero JSON di Onboarding prima di mostrare le domande
o l'anteprima. Solo il risultato locale può trasportare gli esempi. Un
corpo inatteso viene soppresso, anche se arriva a blocchi. In questa fase
le intestazioni sono già partite, quindi il browser deve trattare un corpo
vuoto come risposta inutilizzabile. Le risposte 202 consentono di rileggere
la pratica senza ripetere una scrittura dall'esito incerto.

La revisione Onboarding registrata in questo repository precede la pagina
e il POST di preparazione. Il test di inventario distingue espressamente
questi due percorsi. Al primo aggiornamento con i controller 1268, rimuovere
la differenza attesa e verificare anche gli asset richiesti dall'HTML reale.
Il contratto congelato non indica nuovi URL per script o fogli di stile.

### Qualificazione offline

Le [prove sulle rotte generate](../tests/test_reference_release.py) eseguono
il Lua del bundle con proprietari simulati e deleghe firmate. La ricerca
Semantic è riservata a Onboarding. UDP mantiene la lettura puntuale.
Per le chiavi si riusa la ricevuta di anteprima legata ai byte originali,
alla pratica e alla configurazione, con durata massima di 30 secondi.
La variante precedente ammette solo `samples: []`. Coordinare il passaggio
con Onboarding prima di abilitare il profilo su un produttore precedente.

Le [fixture](../tests/fixtures/d245/) usano proiezioni sintetiche. La prova
`test_discovery_hashes` esplicita gli ingressi canonici. La risposta di
scoperta non contiene il catalogo completo, le policy, la scheda di revisione
o il nonce degli esempi. Il Gateway ne controlla le impronte sul filo e
ricalcola quelle di cui dispone dell'intero documento. Ogni proprietario
resta responsabile delle altre verifiche e della validità dei cursori opachi.
Per una verifica identica tra repository occorre condividere anche gli
ingressi sintetici delle impronte, separatamente dai messaggi trasportati.

Il Gateway esegue un solo inoltro, conserva il segnale di attesa e il
`Retry-After` secondo il profilo D-245. Ripresa persistente, riconciliazione,
revoca e budget restano al proprietario dell'operazione. La qualifica
integrata deve ancora coprire un avvio senza definizioni o modelli precaricati,
l'equivalenza fra elenco invisibile e assente, guasti prolungati, risposte
perse, ripartenze e rinnovo autorizzato del budget.

La prima installazione dipende da chiavi governate semplici o composte,
con componenti tipizzate e separatori confermati. Indirizzi liberi e percorsi
fra più oggetti richiedono lettori e proiezioni adeguati. Un nome da solo
non determina una destinazione. Senza evidenza occorre la scelta esplicita
della persona. Gli esempi richiedono materiale ancora disponibile e autorizzato.
Il riscontro dei collegamenti avviene dopo la pubblicazione. Rimane da provare
anche la concessione di `authority.override` circoscritta al gruppo di dubbi.

## Revisione delle tabelle

Con `--table-review` il browser apre `/trusted-human/table-review/?tableReviewId=…`.
Onboarding mantiene sessione, CSRF e bearer. Nel contratto JSON la sezione
`ownerRoutes` elenca per ID le chiamate server di Onboarding, in ordine di metodo,
percorso e scope. Tutte passano dall'ingresso privato. Impostare
`ouf.workflow.table-review.mcp-url` sull'origine privata del Gateway seguita da
`/api/internal/v1/mcp/table-review`.

Il segmento variabile è il `tableReviewId`, un UUID canonico minuscolo.
MCP restituisce nella scheda anche `analysisId`, un digest di 64 cifre esadecimali
che Onboarding usa come `reviewContextRef`. La GET senza corpo ammette i valori
predefiniti di MCP o `limit=1…8&maxBytes=1…8192` con `&cursor=…` facoltativo.
I POST JSON di modifica, invio e conferma accettano fino a 32 KiB, come
il lettore HTTP di MCP. Onboarding pu? imporre un limite inferiore con
`commandBytes` e limita separatamente le ricevute MCP a 128 KiB.

Il Gateway verifica firma OIDC, issuer, audience, attore `HUMAN`, client
`iam.thsClientId` e scope dell'azione. Elimina le intestazioni di identità ricevute
e sostituisce il bearer con il contesto verificato e la delega firmata per MCP.
La quota usa `gateway.rateLimits.thsApprovals`. Il percorso e il corpo originale
con `commandKey` e `expectedRevision` arrivano a MCP, che verifica permessi,
mandato e revisione. Il chatbot non riceve strumenti o scope di revisione.

Per il contesto e le pagine Semantic, Onboarding invia POST a
`/api/semantic/v1/proposal-commands/read` con `ouf.semantic.proposal.read`.
Per la scheda usa GET su `/api/trusted-human/v1/semantic-approval-challenges/{id}`
con `ouf.semantic.review`. Per decidere invia POST sullo stesso percorso con
suffisso `/decision` e `ouf.semantic.approve`. Il limite della decisione dal
browser è 60 KiB. Le tre rotte esistenti conservano il bearer verso Semantic.

Il Gateway effettua un solo inoltro. Sulle quattro rotte MCP, 408, 425, 429,
502, 503 e 504 producono 503 con il `Retry-After` ricevuto o 5 secondi in sua
assenza. Resta escluso l'avvio dichiarato invalido. Dopo un esito ambiguo
rileggere la bozza prima di decidere se ripetere il comando con la stessa chiave.
[Prove offline del bundle e degli hook Lua](../tests/test_table_review.py)

## Superficie di risoluzione

Il Gateway materializza e distribuisce le tre rotte di risoluzione. `trusted-human-resolution-review` inoltra a Onboarding le cinque richieste browser sotto `/trusted-human/resolution/`, preservando il percorso e la sessione della pagina. Per le chiamate da Onboarding a UDP, `ths-resolution-package-read` richiede lo scope `resolution.issue.read` e `ths-resolution-package-confirm` richiede `resolution.match.approve`. Entrambe verificano il bearer OIDC dell’attore HUMAN. [Inventario del bundle](GATEWAY_RELEASE_BUNDLE.md)

Il piano `ouf-deploy/tools/resolution_ths_update` resta come storico dell’installazione originale. Il test applica una copia di `compile_routes` alle rotte Gateway di onboarding e preflight UDP e confronta ogni campo con la materializzazione corrente e con il bundle risolto. Con una checkout locale di Deploy confronta anche la funzione e le costanti della copia con il sorgente originale ed esegue il verificatore del bundle. [Test di equivalenza](../tests/test_resolution_ths.py)

```powershell
$env:OUF_DEPLOY_CHECKOUT = 'C:\dev\ouf\ouf-deploy'
python -m pytest -q tests/test_resolution_ths.py
```

## Regressione del 21 novembre

Onboarding incorpora `session.js` nello script della pagina. Il controller espone anche `GET /trusted-human/authorization/session.js`, registrato in `additionalAssets`. Se un HTML torna a richiederlo direttamente, spostarlo in `scripts` per verificare anche l'ordine di caricamento.
