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

## Superficie di risoluzione

Il Gateway materializza e distribuisce le tre rotte di risoluzione. `trusted-human-resolution-review` inoltra a Onboarding le cinque richieste browser sotto `/trusted-human/resolution/`, preservando il percorso e la sessione della pagina. Per le chiamate da Onboarding a UDP, `ths-resolution-package-read` richiede lo scope `resolution.issue.read` e `ths-resolution-package-confirm` richiede `resolution.match.approve`. Entrambe verificano il bearer OIDC dell’attore HUMAN. [Inventario del bundle](GATEWAY_RELEASE_BUNDLE.md)

Il piano `ouf-deploy/tools/resolution_ths_update` resta come storico dell’installazione originale. Il test applica una copia di `compile_routes` alle rotte Gateway di onboarding e preflight UDP e confronta ogni campo con la materializzazione corrente e con il bundle risolto. Con una checkout locale di Deploy confronta anche la funzione e le costanti della copia con il sorgente originale ed esegue il verificatore del bundle. [Test di equivalenza](../tests/test_resolution_ths.py)

```powershell
$env:OUF_DEPLOY_CHECKOUT = 'C:\dev\ouf\ouf-deploy'
python -m pytest -q tests/test_resolution_ths.py
```

## Regressione del 21 novembre

Onboarding incorpora `session.js` nello script della pagina. Il controller espone anche `GET /trusted-human/authorization/session.js`, registrato in `additionalAssets`. Se un HTML torna a richiederlo direttamente, spostarlo in `scripts` per verificare anche l'ordine di caricamento.
