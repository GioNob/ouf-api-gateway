# ouf.csv-reader-proofs.v1

Per le prove incrociate copiare **01.json** senza ricodificarlo. Contiene il CSV come stringa UTF-8 con LF finale, la sorgente v2, il documento privato P (`proofs`), quello di trasporto S (`transport`), `fullHash` e `proofHash`. I quattro materiali sono disponibili separatamente in `vectors/`. I JSON hanno un LF finale escluso dal calcolo delle impronte canoniche. Solo per i byte del CSV il terminatore fa parte dell'impronta.

Usare H del modello di riga, con chiavi ordinate per unità UTF-16, array in ordine e nessuno spazio. Nella prima colonna la mappa è `{"+12":1,"-7":1,"42":1}`. Attenzione ai serializzatori che anticipano le chiavi numeriche. Le impronte corrette sono in `impronte.json`.

Eseguire `node verify.mjs` per ricostruire le impronte dal solo vettore. Lo SHA-256 dei byte di `01.json` è `eafa90c6a3246340dbf78dd7cf2b416c8816c97ef710c0481bcd984eb1e5f2cd`.

P e S hanno schemi chiusi separati. Rifiutare chiavi duplicate e numeri frazionari prima della validazione. Controllare anche calendario gregoriano, ordinali consecutivi da zero, corrispondenza con l'intestazione, profilo nativo e file, somme dei conteggi e limiti UTF-8. Il conteggio fisico dei nulli coincide con quello della sorgente. Gli spazi Unicode da soli contribuiscono a blankCount. Ogni altro valore contribuisce una volta a validCount oppure invalidCount per ciascun lettore.

Dopo il trim Unicode, INTEGER_V1 ammette un segno facoltativo e cifre ASCII. Oltre 256 cifre entrambi gli estremi sono nulli. DATE_ISO_V1 richiede YYYY-MM-DD negli anni 0001–9999. Senza valori validi entrambi gli estremi sono nulli. Per una lettura tipizzata servono valori significativi e nessun invalido in tutta la colonna. Chiavi, identificativi e interi con zeri iniziali restano testo. Gli interi oltre i limiti a 32 bit ammettono solo xsd:integer. Nel vettore sono candidati l'intero alla posizione 0 e la data alla posizione 1. Le ultime due colonne restano testo.

Per ottenere S calcolare per ogni colonna C di P `columnHash = H([P.contract,P.profileHash,C])`, eliminare gli estremi e aggiungere columnHash. Il pin compatto incorpora `typedColumns = {contract,proofHash: H(S)}`. Il pin tecnico aggiunge readerProofs con S. Non pubblicare mai P. L'esempio è sintetico.

## Installazione

La proprietà `ouf.onboarding.row-model.csv-reader-proofs-v1` vale false per difetto. Solo una coorte qualificata può impostarla a true. La create deve chiedere esplicitamente `readerProofsContract` e conservare la stessa commandKey nei replay. La proiezione ridotta dei vocabolari esclude questa variante.

V85 conserva P e S immutabili e registra H del pin persistito per versione. Per tornare al predecessore disattivare la capacità, arrestare i worker e isolare le esecuzioni tipizzate ancora aperte prima del cambio di binario. Conservare V85 e i dati per la ripresa. Il digest della policy distingue le bozze. Il trigger csv_reader_lease scarta le acquisizioni di esecuzioni tipizzate senza un nuovo reader_claim. Il predecessore potrebbe selezionare ripetutamente il primo lavoro sospeso, quindi verificare lo svuotamento delle code prima del ritorno.

Dopo esaurimento, catalogo e verifica richiedono una risposta HEAD 204 mTLS della dipendenza interessata con profilo `ouf.csv-reader-proofs.v1`, ambito, causa ed epoca positiva. Verificare il supporto di Gateway e Semantic prima dell'attivazione. Il completamento del primo pin richiede il replay MCP dello stesso intento autorizzato. Semantic verifica il binding opaco dell'assess e l'esatto intervallo della proprietà nella ricevuta R1.
