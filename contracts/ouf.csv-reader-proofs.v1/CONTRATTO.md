# ouf.csv-reader-proofs.v1

Per le prove incrociate copiare **01.json** senza ricodificarlo. Contiene il CSV come stringa UTF-8 con LF finale, la sorgente v2, il documento privato P (`proofs`), quello di trasporto S (`transport`), `fullHash` e `proofHash`. I quattro materiali sono disponibili separatamente in `vectors/`. I JSON hanno un LF finale escluso dal calcolo delle impronte canoniche. Solo per i byte del CSV il terminatore fa parte dell'impronta.

Usare H del modello di riga, con chiavi ordinate per unità UTF-16, array in ordine e nessuno spazio. Nella prima colonna la mappa è `{"+12":1,"-7":1,"42":1}`. Attenzione ai serializzatori che anticipano le chiavi numeriche. Le impronte corrette sono in `impronte.json`.

Eseguire `node verify.mjs` per ricostruire le impronte dai vettori. Lo SHA-256 dei byte di `01.json` è `eafa90c6a3246340dbf78dd7cf2b416c8816c97ef710c0481bcd984eb1e5f2cd`.

P e S hanno schemi chiusi separati. Rifiutare chiavi duplicate e numeri frazionari prima della validazione. Controllare anche calendario gregoriano, ordinali consecutivi da zero, corrispondenza con l'intestazione, profilo nativo e file, somme dei conteggi e limiti UTF-8. Il conteggio fisico dei nulli coincide con quello della sorgente. Gli spazi Unicode da soli contribuiscono a blankCount. Ogni altro valore contribuisce una volta a validCount oppure invalidCount per ciascun lettore.

Dopo il trim Unicode, INTEGER_V1 ammette un segno facoltativo e cifre ASCII. Oltre 256 cifre entrambi gli estremi sono nulli. DATE_ISO_V1 richiede YYYY-MM-DD negli anni 0001–9999. Senza valori validi entrambi gli estremi sono nulli. Per una lettura tipizzata servono valori significativi e nessun invalido in tutta la colonna. Chiavi, identificativi e interi con zeri iniziali restano testo. Gli interi oltre i limiti a 32 bit ammettono solo xsd:integer. Nel vettore sono candidati l'intero alla posizione 0 e la data alla posizione 1. Le ultime due colonne restano testo.

Per ottenere S calcolare per ogni colonna C di P `columnHash = H([P.contract,P.profileHash,C])`, eliminare gli estremi e aggiungere columnHash. Il pin compatto incorpora `typedColumns = {contract,proofHash: H(S)}`. Il pin tecnico aggiunge readerProofs con S. Non pubblicare mai P. L'esempio è sintetico.

## Corrispondenza R1 di ouf.csv-reader-proofs.v1

La create negozia il profilo con `readerProofsContract="ouf.csv-reader-proofs.v1"`. La migrazione `csv_reader_context` conserva la revisione MCP iniziale e, per ogni verifica, la revisione e lo scope indicizzato. Onboarding verifica il mandato della discovery per titolare, batch, asset e profilo prima di associare la pratica. L'associazione è immutabile. Per le pratiche storiche restano in vigore le forme precedenti.

`binding.schema.json` descrive la proiezione dei quattro campi sul messaggio, senza un nuovo oggetto contenitore. `practiceRef` è l'UUID assegnato da Onboarding, `analysisId` l'UUID R1 assegnato da MCP. Entrambi sono stringhe canoniche minuscole con trattini. `batchId` è la stringa `[0-9a-f]{64}` identica all'analysisId della discovery. `expectedRevision` è un intero JSON da 0 a 2147483647 inclusi, senza frazione o esponente. Identifica la revisione MCP usata per l'assess di discovery. `basis.revision` numera le basi R1 e `expectedVersion` controlla la versione della pratica. Nessuno dei due sostituisce la revisione MCP.

| Messaggio | Mittente → destinatario tramite Gateway | Trasporto tipizzato |
|---|---|---|
| Create | MCP → Onboarding | In Arguments aggiungere batchId, analysisId R1 ed expectedRevision al comando negoziato. Usare onboardingVersionId della risposta come practiceRef. |
| GET pin | MCP o Semantic → Onboarding | Query esatta `profileId=…&profileVersion=…&practiceRef=…&batchId=…&analysisId=…&expectedRevision=…`. Decimali canonici, zero solo per expectedRevision. Gateway vincola l'intero target nella delega GET di MCP. |
| GET source | MCP → Onboarding | Selettori storici. Restituisce la sorgente e S nella variante negoziata. |
| Assess discovery v2 | MCP → Semantic | analysisId resta il batch esadecimale. Confrontare expectedRevision e batch con le ricevute. Per la lettura del pin trasmettere anche practiceRef e UUID R1 nel contesto autenticato della richiesta. |
| POST propose | MCP → Onboarding | In Arguments aggiungere expectedRevision. Ripetere practiceRef, batchId e analysisId R1 originali. |
| POST assess R1 | Onboarding → Semantic | Aggiungere batchId ed expectedRevision alla radice accanto a practiceRef, analysisId R1, expectedVersion e basis. Semantic verifica la corrispondenza con tutte le ricevute di discovery. |
| POST csv-evidence | Semantic → Onboarding | Corpo invariato. |
| POST attest | Semantic → Onboarding | Riportare batchId ed expectedRevision alla radice insieme ai sei campi storici. model.analysisId deve coincidere con analysisId R1. Il replay usa la stessa versione e lo stesso corpo. |

A richiesta autenticata e ben formata, una discordanza con l'associazione registrata produce HTTP 422 `CSV_READER_BINDING_MISMATCH`, definitivo. Le autorizzazioni e il controllo della sintassi precedono il confronto. Gateway conserva il codice e non riprova. Il vettore `vectors/02-binding.json` usa revisione MCP 17, base 2 e versione 5. Include sei casi da rifiutare. Le due nuove impronte in `impronte.json` coprono i byte UTF-8 con LF finale.

## Sonde HEAD

Gateway verifica il certificato del chiamante e delega il permesso indicato. Nessun corpo, query o chiave di idempotenza. Una sola intestazione per nome. La richiesta porta `OUF-Ready-Scope` nel formato `sha256:[0-9a-f]{64}` e `OUF-Ready-Cause`. Solo HTTP 204 senza corpo, con eco esatta di entrambe, `OUF-Ready-Profile: ouf.csv-reader-proofs.v1` e `OUF-Ready-Epoch` decimale positivo entro int64, indica disponibilità. Vietata la cache. La sonda non conferisce autorizzazioni. Prima dell’esecuzione restano obbligatorie le verifiche di accesso e mandato.

| Destinatario e rotta | Causa | Permesso delegato |
|---|---|---|
| Onboarding /pin | PIN | ouf.onboarding.row-model.pin.read |
| Onboarding /csv-evidence | EVIDENCE | ouf.onboarding.row-model.evidence.read |
| Onboarding /attest | ATTEST | ouf.onboarding.row-model.attest |
| Semantic /catalog | CATALOG_UNAVAILABLE, SOURCE_UNAVAILABLE, SOURCE_RATE_LIMITED, SOURCE_OUTCOME_UNKNOWN | ouf.semantic.row-model.read |
| Semantic /assess | SOURCE_UNAVAILABLE, SOURCE_RATE_LIMITED, SOURCE_OUTCOME_UNKNOWN | ouf.semantic.row-model.read |

La prenotazione registra `SOURCE_OUTCOME_UNKNOWN` fino alla registrazione dell'esito. Dopo un arresto la sonda usa la rotta della chiamata interrotta. Il 429 registra `SOURCE_RATE_LIMITED`, anche sulla sonda. Rispettare Retry-After. In sua assenza o a budget esaurito, solo un 204 per quella causa e quello scope attesta la disponibilità di capacità. Il rinnovo HUMAN non rimuove la pressione.

Semantic usa `H([H([tenant,practiceRef]),expectedVersion])`. Onboarding verifica il mandato e il pin della verifica corrente, interroga il catalogo con HEAD e, per evidenze e attestazione, rilegge l'asset. Controlla la paginazione oppure la base e la disponibilità in scrittura della tabella delle ricevute. L'epoca deriva dallo stato persistente di scope, permesso, pin, revisione MCP, numero di pagine registrate, epoca locale del catalogo ed epoca restituita da Semantic. A parità di stato sopravvive al riavvio. È un identificatore opaco, senza ordinamento temporale. Per le sonde verso Semantic Onboarding usa `H([tenant,chiaveDipendenza])`.

## Installazione

La proprietà `ouf.onboarding.row-model.csv-reader-proofs-v1` vale false per difetto. Solo una coorte qualificata può impostarla a true. La create deve chiedere esplicitamente `readerProofsContract` e conservare la stessa commandKey nei replay. L'interruttore `ouf.onboarding.row-model.codelist-v1-enabled` resta indipendente e spento per difetto. Colonne diverse della stessa pratica possono usare lettori tipizzati e vocabolari. Il pin tecnico riunisce S e le attestazioni dopo il controllo del mandato corrente. Con i vocabolari attivi MCP riceve il pin compatto e, tramite GET source, S invariato e la proiezione ridotta della sorgente.

Applicare nell'ordine `codelist_exchange`, `csv_reader_proofs` e `csv_reader_context`. La migrazione `csv_reader_proofs` conserva P e S immutabili e registra H del pin persistito per versione. Per tornare al predecessore disattivare la capacità, arrestare i worker e isolare le esecuzioni tipizzate ancora aperte prima del cambio di binario. Conservare le migrazioni e i dati per la ripresa. Il digest della policy distingue le bozze. Il trigger csv_reader_lease scarta le acquisizioni di esecuzioni tipizzate senza un nuovo reader_claim. Il predecessore potrebbe selezionare ripetutamente il primo lavoro sospeso, quindi verificare lo svuotamento delle code prima del ritorno.

Dopo esaurimento, catalogo e verifica richiedono una risposta HEAD 204 mTLS della dipendenza interessata con profilo `ouf.csv-reader-proofs.v1`, ambito, causa ed epoca positiva. Il servizio prenota su database al massimo una sonda all’ora per incidente prima dell’I/O e rispetta Retry-After. La risposta positiva apre automaticamente una sola finestra di un tentativo entro 24 ore (D-155, D-174). Entro un’ora e prima del primo tentativo, un operatore HUMAN autorizzato può fissare i limiti della stessa finestra con generazione attesa, motivazione e decisionRef. Errori definitivi e accessi negati bloccano la ripresa. L’incidente resta aperto fino al primo successo e lo storico conserva il totale dei tentativi. Verificare il supporto di Gateway e Semantic prima dell'attivazione. Il completamento del primo pin richiede il replay MCP dello stesso intento autorizzato. Semantic verifica il binding opaco dell'assess e l'esatto intervallo della proprietà nella ricevuta R1.
