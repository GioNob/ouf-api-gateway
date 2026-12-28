# Versione di un elenco completo · ouf.csv-version.v1

Una fonte identifica l’elenco. Ogni versione ha un proprio file, una pratica, una decisione, un pacchetto e un lotto. UDP conserva il registro delle identità e pubblica una generazione alla volta. Fino alla promozione resta leggibile la generazione precedente nei limiti dei permessi correnti. I caricamenti parziali sono esclusi.

Si valida ogni messaggio contro la voce omonima di `$defs` in `ouf.csv-version.v1.schema.json`. Si rifiutano nomi duplicati, campi ignoti e valori fuori limite.

Le operazioni usano canali privati cifrati e autenticati. Il Gateway controlla forma, dimensione e autorizzazione della rotta. Il proprietario verifica ogni volta tenant, soggetto, scopo, custodia, permessi, prove e ritiro.

`H(x)` indica SHA-256 del JSON canonico UTF-8 di RowJson, con prefisso `sha256:` ed esadecimale minuscolo. Le proprietà sono in ordine UTF-16, gli array conservano l’ordine e non ci sono spazi di formattazione. Per il file si usano i byte originali. Un’impronta serve al confronto di uguaglianza. Non offre riservatezza né attesta la provenienza.

## 1. Scegliere l’elenco

| MCP o pagina → Onboarding | Regola di `create` |
|---|---|
| Base | Si inviano `contract=ouf.row-model.v2`, `commandKey`, `assetId`, `unitProfileRef` della tabella e `destination`. |
| Con lettori | Alla base si aggiungono insieme `readerProofsContract` (v1, v2 o v3), `batchId` esadecimale minuscolo di 64 cifre, `analysisId` UUID ed `expectedRevision` positiva, inizialmente 1. |
| Con vocabolario | Alla base si aggiungono `extensions` con il solo profilo v2 o v3 e `sourceCurrent` booleano. L’eventuale `confirmedDateField` deve appartenere all’intestazione. |
| Con entrambi | Si aggiungono entrambe le serie complete. Ogni profilo deve essere abilitato e resta fissato sulla pratica. |

La persona conferma la destinazione. `NEW` crea una fonte distinta. `REPLACE` indica `sourceId`, `basePracticeRef` e `basePublicationRef` della versione corrente. La somiglianza del nome o del contenuto permette solo di suggerire la scelta. Una sostituzione conserva fonte, tipo tecnico e partizione.

Dopo i controlli di autorità e ritiro, Onboarding riserva atomicamente (tenant, issuer, subject, commandKey) con `requestHash=H(create)`. Una richiesta diversa sulla stessa chiave dà 409 `IDEMPOTENCY_KEY_REUSE`. Una ripetizione identica ritrova la pratica o la risposta già registrata, anche se la base è poi cambiata.

Con un nuovo comando REPLACE si verifica prima la base. A parità di intenzione Onboarding risponde `current` senza avviare un lotto, inviare consegne o incrementare numeri. Se l’intenzione cambia serve una nuova approvazione.

Si confrontano sulla stessa fonte i profili scelti, `fileHash`, `planHash`, il piano delle identità senza `correspondences`, `review.rows`, `review.open` e `confirmUncertainCessations`. Gli identificativi di comando, deposito e pratica non incidono.

## 2. Verificare chi rimane lo stesso

| Onboarding ↔ Semantic | Regola per il piano |
|---|---|
| Profilo | `unitProfileRef.schemaHash` identifica la struttura nativa di SourceUnitProfiles. `source.schemaHash=H({schemaVersion,projection})`. Le foglie devono seguire l’intestazione anche dopo un riordino. |
| Chiave tecnica | Per `LOCAL_KEY`, `roots.dataset` vale `http://www.w3.org/ns/dcat#Dataset`. La foglia di tipo stringa appartiene a `record`, resta riservata e serve solo alla chiave di radice. Serve almeno una proprietà della radice. |
| Continuità | Onboarding verifica `continuity` contro tenant, fonte, pratica, pacchetto, esito, piani e decisione precedenti. La prova di necessità si eredita per le chiavi con gli stessi tipi di prima, anche se cambia il lettore. Unicità e, per le chiavi nuove, minimalità si verificano su tutti i gruppi interessati. |
| Corrispondenze | Ogni voce di `identityPlan.correspondences` contiene `kind`, `from`, `to` e `decisionRef`. Per `RENAME` si usano i nomi di colonna. Per `COMPONENT` e `ROLE` si usano gli UUID precedenti e proposti. Senza cambi la lista è vuota. |

Il piano contiene una voce per `group` incluso e una per coppia (node, step) viva. In `retired` conserva le voci di gruppi e collegati non più presenti nel modello, prima quelle già ritirate e poi le nuove. Il ruolo del padre, la relazione e il verso individuano un solo percorso. Tutte le radici condividono lo stesso ruolo e ambito LOT. Gruppi diversi non separano chiavi uguali. Il numero di lotto non entra in LOT.

Ogni componente conserva il proprio `componentRef`. Fra le corrispondenze la v1 accetta solo rinomine biunivoche confermate dalla persona e verificate sulla coppia di modelli. Si sostituiscono simultaneamente i nomi, anche in `retired`, e si controllano ordine della chiave, riferimenti, tipi, ambiti, ruoli e percorsi. La decisione riguarda la fonte, la base e i due campi. Entra in `identityPlanHash=H(identityPlan)` e quindi nel confronto.

Il modello può crescere o ridursi. Le voci note sono quelle vive e quelle ritirate, dopo le rinomine. Una versione di assenza non cambia la regola: una colonna di chiave nota conserva il tipo, e una rinomina non può dare a una colonna il nome di un’altra colonna di chiave nota. Vale questa tabella.

| Parte del modello | Regola |
|---|---|
| Gruppo con lo stesso nome, anche se era stato tolto | Conserva la voce, chiave compresa. |
| Gruppo nuovo | Riceve nuovi `componentRef` e lo stesso ruolo di radice. Una riga che vi passa con la stessa chiave conserva l’UUID. Se una chiave nota, anche ritirata, ha gli stessi tipi nello stesso ordine, il gruppo nuovo legge le stesse colonne di una di queste. Altrimenti due oggetti diversi potrebbero fondersi. |
| Gruppo tolto | Passa in `retired`. Almeno un gruppo del nuovo piano usa una chiave della versione precedente. |
| Collegato con lo stesso percorso (ruolo del padre, relazione, verso), anche se era stato tolto | Conserva ruolo, strategia, ambito e chiave, quindi gli UUID di prima. Nome del nodo, passo e gruppo di destinazione possono cambiare. `singlePerParent` si prova di nuovo a ogni versione. |
| Collegato nuovo | Riceve un ruolo nuovo. |
| Collegato tolto | Il ruolo passa in `retired`. I suoi oggetti seguono la regola degli assenti: restano con le radici tenute, cessano con quelle rappresentate. |

Una rinomina senza prova dà `CSV_RENAME` con l’istruzione «Conferma quale colonna ha cambiato nome». Ogni altro cambio d’identità, anche con una corrispondenza, dà `CSV_KEY_CHANGE` con l’istruzione «Ripristina la chiave e i ruoli precedenti. Se hai un altro elenco, crealo come elenco distinto». Quando il motivo è il tipo di una colonna o la chiave di un gruppo nuovo, Onboarding lo dice nominando la colonna o il gruppo. Un piano ambiguo si ferma prima del confronto.

UDP confronta il valore canonico completo di `["ouf.csv-version.v1",tenant,sourceId,roleRef,scope,parts]`. Ogni elemento di `parts` contiene `type` e `value` nell’ordine della chiave. Il registro riservato resta in UDP anche dopo la cessazione. Componenti, impronte delle identità e righe non entrano nei log, in MCP o nelle pagine pubbliche.

Nell’identità conta il tipo del valore, non il lettore. Lo stesso valore scritto in un altro formato è lo stesso oggetto. Un tipo diverso è un cambio di chiave.

| Tipo | Lettori | Valore canonico |
|---|---|---|
| `TEXT` | IDENTITY, TEXT_NFC_TRIM_V1, VALUE_MAP_V1, VALUE_MAP_V2 | Testo in NFC. `007` e `7` sono diversi. Per le mappe vale il codice prima della mappa. |
| `NUMBER` | INTEGER_*, DECIMAL_* | Stringa decimale esatta senza zeri superflui. `007`, `7` e `7,0` coincidono. |
| `BOOLEAN` | BOOLEAN_IT_V1 | Valore JSON. |
| `DATE` | DATE_* | Data ISO, senza ora né fuso. |
| `INSTANT` | DATETIME_* | Istante UTC. L’ora locale si legge con il fuso di Roma. |

Una data non è un istante: passare dall’una all’altro è un cambio di chiave. I lettori di geometrie non formano una chiave. Si eliminano alle estremità gli spazi Unicode di CellWhitespace, incluso U+0085. Una chiave mancante o illeggibile ferma la riga.

Una radice o un collegato riconosciuto recupera il suo UUID anche dopo una cessazione. Un collegato con chiave usa `identityScope`, oppure ruolo e ambito del gruppo indicato da `recordGroup`. Senza chiave, `singlePerParent=true` consente di usare UUID del padre e ruolo se l’occorrenza è unica. Con `false` o più occorrenze indistinguibili si ferma l’intera riga con `!NODE_IDENTITY_AMBIGUOUS`. Non si assegna un UUID per tentativi.

## 3. Preparare il confronto

| Onboarding → UDP | Apertura con `start` |
|---|---|
| Richiesta | Si fissano tenant, fonte, pratica, revisione, destinazione, numero di righe, piano e impronte. In sostituzione si aggiungono sequenza, esito, `baseGenerationRef` della generazione dati corrente e prova di continuità. |
| Risposta | UDP riserva un solo `comparisonRef` per tenant, fonte, pratica e revisione. Risponde con `progress` in RECEIVING. Una nuova apertura con contenuto diverso per la stessa revisione dà `CSV_DRIFT`. |

`basisHash` vincola il modello senza `result`, `profileHash` la sorgente, `planHash` il piano del modello e `choicesHash` le scelte sulle righe. `rowHashesHash` e `rowGroupsHash` sono H delle rispettive liste complete di impronte e classificazioni in ordine di file. Onboarding congela il file, le liste e i confini dei gruppi prima di inviarli.

UDP fissa `openedAt` alla prima apertura e `expiresAt` sette giorni dopo, in UTC. Replay, riavvio e attesa non prolungano questo termine. Dalla scadenza inclusa una preparazione non applicata diventa EXPIRED. Si conservano prove e stato terminale, si riconciliano gli effetti dubbi e si richiedono un nuovo confronto e una nuova approvazione. Le autorizzazioni hanno scadenze autonome.

| Onboarding → UDP | Invio con `group` |
|---|---|
| Richiesta | I numeri partono da 1. Gli ordinali partono da 0 e gli estremi sono inclusivi. `itemsHash=H(items)`. Ogni posizione porta `rowHash`, esito, identità se leggibile anche per una ferma e passi vivi solo per le entrate. |
| Risposta | UDP salva atomicamente il gruppo immutabile e restituisce `progress` con la prima pagina. L’ordine di arrivo è libero. Stesso numero e stesso contenuto hanno lo stesso effetto. Un contenuto diverso dà `CSV_GROUP_CONFLICT`. |

Si applicano CsvFormatAdapter, RowCsv e RowCsvRows. Una riga corta o con celle eccedenti non vuote dà `!COLUMN_COUNT`. L’intestazione ripetuta dà `!HEADER_REPEATED`. In entrambi i casi tutte le celle valgono null. Anche le posizioni escluse hanno `rowHash=H(proiezione INCLUDE)`. Le frequenze contano le grafie originali non vuote prima della lettura della chiave.

| Onboarding → UDP | Ripresa con `resume` |
|---|---|
| Richiesta | `after` vale 0 all’inizio e poi l’ultimo numero ricevuto. |
| Risposta | UDP restituisce fino a 1.000 coppie (groupNo, itemsHash) in ordine crescente, con numero maggiore di `after`. Se `more` è vero si chiede la pagina successiva. |

Il mittente conserva il cursore e le coppie riscontrate, verifica le impronte e invia solo i gruppi mancanti. Un arrivo concorrente dietro il cursore produce al più un replay identico, senza ripetere la scansione.

| Onboarding → UDP | Conclusione con `finish` |
|---|---|
| Richiesta | Si inviano `groupCount` e `groupsHash=H([{groupNo,itemsHash},…])` in ordine numerico. |
| Risposta | UDP verifica atomicamente gruppi consecutivi, ordinali senza buchi o sovrapposizioni, entrambe le liste e impronte. Se mancano gruppi risponde `CSV_INCOMPLETE` e resta in ricezione. Altrimenti congela base, visibilità, effetti e conteggi in `result` READY. |

| Chiamante autorizzato → UDP | Consultazione con `lookup` |
|---|---|
| Richiesta | Si invia `comparisonRef`. UDP verifica l’appartenenza alla pratica autorizzata. |
| Risposta | In ricezione torna la prima pagina di `progress`. Poi torna `result` nello stato corrente. Dopo READY anche i replay identici di apertura, gruppi e conclusione e le riprese restituiscono questo risultato. |

Prima si controllano autorizzazione, revoca e ritiro. Seguono stato terminale, scadenza e verifica di identità della richiesta. Solo un replay identico può recuperare l’esito. BLOCKED, STALE ed EXPIRED non ripartono. APPLIED resta consultabile senza rinnovare permessi né ripetere la promozione.

## 4. Mostrare e approvare le differenze

| THS tramite Onboarding → UDP | Lettura con `differences` |
|---|---|
| Richiesta | Per ogni pagina si controllano il diritto di revisione sulla fonte e l’accesso agli oggetti. Servono `comparisonRef`, `comparisonHash`, `offset` inizialmente 0 e `limit` da 1 a 1.000. |
| Risposta | `page` restituisce le differenze congelate nell’ordine degli effetti, senza `keyHash`. Si usa `nextOffset` fino a null. Un riferimento discordante o la perdita di accesso interrompe la lettura e impedisce l’approvazione. |

Per ogni radice UDP registra azione, ordinale nuovo oppure null, incertezza e `previous` oppure null. Il riferimento precedente identifica UUID, collegati, stato attivo, sequenza e ordinale dell’ultima rappresentazione valida. THS mostra gli oggetti che cessano con questi riferimenti e solo i dati ancora autorizzati. UDP congela anche la provenienza dei collegati nella generazione di base.

`effectsHash=H(effects)` include per ogni differenza anche `keyHash`, H del valore canonico completo. L’ordine è crescente per impronta. Se valori diversi producono la stessa impronta il confronto si blocca. UDP non assegna UUID definitivi durante il confronto.

`comparisonHash=H({start,groupsHash,comparisonRef,counts,effectsHash,visibilityBase,uncertain,openedAt,expiresAt})`. La visibilità di base contiene numero e impronta, oppure null alla creazione.

| Persona in THS → Onboarding | Decisione sulla scheda `review` |
|---|---|
| Conteggi | `rows = represented + heldRows + excluded + identicalCopies + notRecords`. Vale `represented = new + recognized`. I ritorni sono inclusi in `recognized`. Con zero entrate si rifiuta la pubblicazione. |
| Assenti | Una ferma leggibile conserva una volta l’oggetto precedente e i collegamenti validi. Se esiste una ferma senza chiave leggibile, gli altri assenti sono incerti. Esclusioni deliberate, copie garantite e non dati non generano incertezza. |
| Scelta | `uncertain` conta gli assenti incerti prima della scelta. Restano tenuti salvo `confirmUncertainCessations=true`, che richiede una nuova revisione e un nuovo risultato. Gli altri assenti cessano solo con approvazione degli effetti esatti. |
| Destinazione | Se `recognized=0` e `ceased>0`, THS chiede «Stai sostituendo un elenco con un altro completamente diverso?» e richiede una conferma distinta, `confirmReplacement=true`. Altrimenti il valore è falso in REPLACE e assente in NEW. |

La decisione THS vincola `configurationHash=H(review)`. La scheda contiene batch, riferimento della ricevuta, pin, modello prima dell’approvazione, configurazione dei termini, scelte e impronta degli esiti in `rows`, `version` e aperture esplicite in `open`. La versione include confronto e conteggi confermati. Cambiare gli oggetti a parità di conteggi richiede una nuova decisione.

## 5. Installare e pubblicare

| Ingestion → UDP | Lettura delle liste con `lists` |
|---|---|
| Richiesta | Il consumatore autorizzato alla preparazione invia riferimento e impronta del confronto e numero di gruppo. |
| Risposta | Da READY, `listGroup` restituisce gli stessi estremi e solo ordinale, impronta di riga e gruppo di ogni posizione. La sua `itemsHash` copre questa proiezione. |

| Onboarding → Ingestion e UDP | CHECK |
|---|---|
| Candidato | `asset` contiene riferimento di unità, impronta del file, numero di righe e gruppi, impronte dei gruppi e delle due liste, più `version` con piano integrale. Le liste non si incorporano nel candidato. |
| Controllo | Prima di attestare, ciascun consumatore verifica la copertura e ricalcola le due impronte complete. UDP confronta le identità con il registro e le righe disponibili. Alla consegna riscontra anche gli originali delle entrate. Ingestion conserva i gruppi verificati per la ripresa. |

| Onboarding → UDP | Installazione |
|---|---|
| Richiesta | Si ricostruisce il CHECK originale senza le attestazioni aggiunte in archivio. Si verificano `candidateHash=H(candidate)`, prove attuali e uguaglianza delle due copie dell’asset. |
| Risposta | UDP vincola il confronto a quel solo candidato in BOUND. |

| Ingestion → UDP e Onboarding | Lotto |
|---|---|
| Avvio | Si segue CsvPublication. La base porta lo scope candidato e i dati tecnici del lotto precedente verificati nel giornale e nelle due ricevute. La sequenza cresce di uno. La testa tecnica vale `H(["visible",outcomeHash])`, inizialmente null. |
| Consegna | Si inviano solo le entrate. `commandHash=H({lot})`. `handoffsHash` copre gli item per handoffId crescente. In `ouf.lot-outcome.v1`, `excluded` è l’istogramma di tutti i motivi di mancata consegna. `checksum`, `bundleHash` e `outcomeHash` escludono solo se stessi. |

| UDP | Promozione |
|---|---|
| Controlli | UDP ricontrolla lavoratore, autorità, ritiro, generazione dati, esito, completezza, identità, effetti e visibilità. |
| Scrittura | Registra UUID v4 casuali per i nuovi oggetti, generazione, puntatore e APPLIED con `generationRef` nella stessa transazione. |

Due pratiche possono prepararsi sulla stessa base. La prima promozione valida vince il confronto atomico sulla testa. Una correzione dei dati cambia anch’essa la generazione. Chi perde riceve STALE e 409 `CSV_BASE_CHANGED` con «L’elenco è cambiato nel frattempo. Rifai il confronto e approva le differenze». Onboarding riconcilia la testa prima di passare alla nuova configurazione o liberare una prenotazione.

Le radici finali sono `represented + kept`. Un collegato condiviso rimane finché una radice valida o tenuta lo sostiene. Prevale la rappresentazione valida corrente. Un riferimento irrisolto rimane aperto fino a corrispondenza certa.

## 6. Conservare le chiusure e leggere

| Onboarding → UDP | Visibilità e `close` |
|---|---|
| Eredità | Per colonne e relazioni già note si intersecano aperture di base, richiesta THS e stato corrente. La storia distingue le voci già chiuse dalle nuove. Quelle nuove sono riservate salvo apertura esplicita nella decisione. La riapertura richiede un’azione THS dedicata. |
| Chiusura | UDP verifica `eventId`, pacchetto, `baseNumber`, `baseHash` e `number=baseNumber+1` sulla base storica, ricava ciò che era aperto e manca da `open`, poi lo sottrae allo stato corrente. Valgono anche numero superato e vecchio pacchetto. Non si applica al nuovo elenco l’intera fotografia passata. |
| Concorrenza | Si registra durevolmente la chiusura prima di confermarne la presa in carico. Si impedisce nel frattempo l’accesso interessato. Si riconcilia sulla generazione corrente fino alla chiusura effettiva. Lo stesso `eventId` non produce un secondo salvataggio. |

Ogni modifica ricalcola dipendenze, derivati e collegamenti anche per tenuti, quarantena e file aperti. Il ritiro è definitivo. `stateHash=H({contract:"ouf.visibility.v1",columns,links,withdrawn})` usa insiemi ordinati.

La prima visibilità è implicita con numero 0. Ogni sostituzione salva una revisione per il nuovo pacchetto anche ad aperture uguali. Una chiusura salva solo se cambia le aperture. Ogni salvataggio aumenta di uno numero di visibilità e `readNumber`. Ogni promozione aumenta inoltre `readNumber` di uno.

| UDP → MCP | Ricevuta `receipt` |
|---|---|
| Risposta | I sette campi sono `publicationRef`, `lotId`, `sequenceNo`, `state`, `visibleHash`, `count` e `heldRows`. Si contano solo radici leggibili dal richiedente. A zero si restituisce 404 `UDP_OBJECT_NOT_VISIBLE`. |
| Pagine | L’impronta di lettura è SHA-256 del testo UTF-8 `ouf.read.v1|testa|readNumber|stateHash` in formato OUF. L’ultimo campo è vuoto per lo stato implicito. Una pagina superata dà 409 `PUBLISHED_DATA_CHANGED`. |

## 7. Errori, attese e limiti

Restano i codici nativi, inclusi 422 `ROW_ARGUMENTS` e `CSV_ALL_ROWS_QUARANTINED`, 503 `CSV_SERVICE_WAIT` e i codici di lettura.

Nelle nuove operazioni `CSV_AUTHORITY` dà 403, `CSV_EXPIRED` e `CSV_WITHDRAWN` danno 410, `UDP_LOT_TOO_LARGE` dà 413. Oltre ai conflitti già descritti, `CSV_REF`, `CSV_DRIFT`, `CSV_GROUP_CONFLICT` e `CSV_INCOMPLETE` danno 409. Gli altri rifiuti di contenuto danno 422.

Un servizio assente mette in attesa il solo lavoro dipendente con ripresa automatica. Il chiamante conserva `Retry-After` e distingue `RATE_LIMITED` (429) da `SERVICE_UNAVAILABLE`. Prima si guarda lo stato, poi il corpo. 408, 425, 429, 5xx e la connessione persa sono sempre attese, qualunque codice indichi il corpo. Bloccano solo un rifiuto con un altro stato, una revoca o un’incoerenza accertata. Davanti a un effetto dubbio si riconciliano confronto, giornale e testa prima di ripetere. Non si riusano attivazioni consumate.

Tentativi, intervalli e durata sono quelli del modulo che chiama e si definiscono lì, non in questo contratto. Il chiamante conserva incidente, checkpoint, tentativi e chiave idempotente anche al riavvio. Attende senza lock, con intervalli crescenti, jitter e rispetto del termine indicato dal servizio. Ripete solo letture e operazioni idempotenti o deduplicate. Rivalida sempre permessi, generazioni e capacità.

Un servizio assente non chiude mai la pratica. Versioni interne e controlli atomici escludono i lavoratori superati.

Vale il limite più basso della catena. CsvLimits ammette normalmente 10.000 righe, 10 MiB e 2 milioni di celle, configurabili fino a un milione di righe, 100 MiB e 20 milioni di celle. Il Gateway arriva a 146.800 righe configurate e con il profilo grande ammette 16 MiB per CHECK e 32 MiB per installazione. Si applicano anche RowJson.fileBytes e LotOccurrence.bodyLimit sul numero di righe dichiarato e verificato.

Si misurano i byte UTF-8 serializzati. I limiti sono 2 MiB per apertura e confronto iniziale, 262.144 byte per la visibilità e 4.096 per la ricevuta. Ogni gruppo o pagina contiene al massimo 1.000 elementi ed è limitato a 1 MiB. Si chiude prima di oltrepassare il primo limite, senza spezzare un elemento. Un elemento che non entra da solo dà `UDP_LOT_TOO_LARGE`.

## Riscontro locale

`node verify.mjs` controlla cinque esempi sintetici, mutazioni, scenari e impronte dei file UTF-8 con LF. Ogni esempio raccoglie più messaggi. `input`, `effects`, `objects`, `inheritance`, `generationRef` e `readNumber` sono riscontri di prova. Il verificatore non importa il generatore. La lettura CSV di prova è limitata al dialetto testuale degli esempi.

I moduli devono adottare insieme destinazione, continuità, confronto e pagine. Ingestion, UDP e Gateway devono riconoscere espressamente `asset.version`, liste a gruppi e `!NODE_IDENTITY_AMBIGUOUS`. Le prove locali esercitano le regole dei consumatori, senza attestare esecuzione dei servizi, persistenza o concorrenza reale.
