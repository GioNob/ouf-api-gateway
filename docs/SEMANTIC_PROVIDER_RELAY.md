# Contratto SPARQL del relay Semantic R3

L’adapter R3 valida il form `query` e `format=application/sparql-results+json`
prima della chiamata all’endpoint configurato. La grammatica comprende le
ricerche storiche di Semantic #75 e le forme inviate da Semantic #79 sul
percorso `SchemaGovProvider.searchWithNamespaceFilter`.

| Forma #79 | Limite di righe |
| --- | ---: |
| Ricerca autonoma per frase o parole, con `FROM`, copertura su label e descrizioni e ranking canonico | 50 |
| Ricerca testuale H_lazy e risoluzione di classe nel `GRAPH` | 400 |
| Profilo delle proprietà e classi dell’ontologia nel `GRAPH` | 2001 |
| Evidenza da label, SKOS e notazioni nel `GRAPH` | 200 |

Il relay verifica il limite di risposta del template ammesso. Per il profilo,
la riga 2001 è la sentinella con cui Semantic rileva il superamento del suo
limite di 2000. I limiti di byte e ammissione dell’installazione si applicano
a tutte le forme.

I parametri #79 ammettono al massimo otto parole radice con le espansioni
italiane previste, otto valori di 128 unità UTF-16 e 32 token full-text dei
campioni. Ogni lista di prefissi ammette fino a 32 elementi. Gli identificatori
HTTP(S) hanno host DNS puntato, lunghezza massima 2048 e caratteri ASCII
controllati, con escape percentuali validi. I prefissi terminano con `/` o
`#`. La grammatica fissa il layout, i letterali Jena, gli operatori di
`bif:contains`, il fallback `CONTAINS`, l’ordinamento e i `LIMIT`.
Le violazioni del template producono `SEARCH_GRAMMAR_REJECTED`. Il budget
dell’intento continua a produrre `INTENT_INVALID`.

## Note per il reviewer

- **Installazione R3.** Costruire e qualificare una nuova immagine dell’adapter
  a partire dal Gateway aggiornato. La ricetta R3 esistente include boundary e
  relay. Pubblicare il nuovo digest con i riferimenti di sorgente e payload,
  quindi usarlo in una nuova testa R3 con i binding d’installazione governati
  (D-058). L’immagine e la testa precedenti costituiscono il percorso D-080.
  I nuovi limiti della grammatica sono fissi e usano i budget esistenti.
- **Provider SPARQL.** Qualificare `FROM` e `GRAPH` come selezioni di un dataset
  locale dell’endpoint registrato. Entrambi i dialetti sono ammessi dal
  validatore. Nel percorso R3 attuale un 400/422 del provider viene tradotto
  in 502, mentre Semantic passa a `CONTAINS` solo su 400/422. La prova del
  fallback automatico richiede una decisione sul contratto degli esiti
  upstream se l’endpoint rifiuta `bif:contains`.
- **Fetch.** Per aggiungere namespace HTTP(S) compatibili basta allineare i
  prefissi configurati in Semantic e in `provider.namespace_prefixes` R3.
  `validate_fetch_form` continua a validare l’IRI candidato tramite il binding.
  Il relay esegue il `CONSTRUCT` nel dataset predefinito del provider. Occorre
  verificare che le nuove ontologie espongano lì le triple del soggetto. La
  disponibilità delle triple solo in un grafo nominato richiede un contratto
  di fetch dedicato.
