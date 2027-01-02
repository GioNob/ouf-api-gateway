# `ouf.csv-row-outcome.v1`: quante righe entrano, quante no e perché

Onboarding aggiunge l'oggetto chiuso `rowOutcome` alle risposte sulle pratiche CSV, così nessuno ricava numeri da una frase.
I testi per la persona restano. I numeri sono quelli della pagina: la funzione che conta le righe è la stessa.
Non contiene mai valori di celle né numeri di riga. Contiene i nomi delle colonne della chiave.

Schema: [ouf.csv-row-outcome.v1.schema.json](ouf.csv-row-outcome.v1.schema.json).
Esempi: [examples.json](examples.json). Una prova verifica che il codice produca esattamente quegli esempi.

## Dove si trova

| Risposta | Quando c'è | Domande |
|---|---|---|
| Proposta rifiutata, 422 `KEY_UNIQUENESS_OR_MINIMALITY` o `KEY_INCOMPLETE` | Quando il rifiuto è una domanda | Quelle da fare in chat |
| Proposta rifiutata, 422 `CSV_ALL_ROWS_QUARANTINED` | Sempre, insieme a `reviewUrl` | Quelle della pagina |
| Stato della pratica dopo quel rifiuto | Finché non passa un'altra proposta | Quelle della pagina, con la risposta già data |
| Stato della pratica in revisione | Dopo il controllo di Semantic | Quelle della scheda, se la persona può ancora rispondere |
| Stato della pratica approvata, in caricamento o pubblicata | Sempre | Nessuna |

I due codici della chiave arrivano anche senza `rowOutcome`, quando la proposta va corretta: allora non c'è una domanda.

## Numeri

`rows` è la somma di `entered`, `held`, `identicalCopies`, `notRecords` ed `excluded`.

| Campo | Righe |
|---|---|
| `entered` | Entrano |
| `held` | Ferme in quarantena: aspettano una correzione |
| `identicalCopies` | Copie di una riga che entra |
| `notRecords` | Non sono dati: lo ha detto la persona |
| `excluded` | Escluse da una regola della proposta |

`reasons` spiega solo le righe ferme e la somma dei `count` è `held`. Al massimo 6 voci, dalla più numerosa.
A parità vale l'ordine della tabella.

| `code` | Motivo |
|---|---|
| `COLUMN_COUNT` | Numero di celle diverso dall'intestazione |
| `HEADER_REPEATED` | Intestazione ripetuta dentro il file |
| `NO_GROUP` | Nessuna regola riguarda la riga |
| `KEY_MISSING` | Manca il codice che la identifica |
| `KEY_REPEATED` | Stesso codice di altre righe |
| `NODE_KEY_MISSING` | Manca il codice di un elemento collegato |

## Domande

`questions` ne contiene al massimo 8 e `questionCount` dice quante sono in tutto. Nella pagina ci sono tutte.
`rows` e `groups` dicono quante righe riguarda la domanda e quanti gruppi con la stessa chiave.
`yes` e `no` dicono che cosa succede e quante righe del file entrerebbero in tutto.

| `code` | Domanda | Sì | No |
|---|---|---|---|
| `KEY_UNIQUENESS_OR_MINIMALITY` | `key` è assegnata dalla fonte, diversa per ogni riga? | `SAME_PROPOSAL`: ripresentare la stessa proposta | `ALTERNATIVE_KEY`: usare la colonna `alternative` |
| `KEY_INCOMPLETE` | L'elemento collegato, con chiave `key`, può mancare? | `OPTIONAL_KEY`: rendere facoltativa la sua chiave | `SAME_PROPOSAL`: ripresentare la stessa proposta |
| `IDENTICAL_ROWS` | `key` è assegnata dalla fonte, diversa per ogni cosa? | `ONE_ROW_PER_GROUP`: ne entra una per gruppo | `ALL_HELD`: restano ferme tutte |

- `answeredIn` è `CHAT` per le prime due. Si fanno una volta per pratica: ripresentare la proposta con un nuovo `commandKey` è già la risposta.
- `answeredIn` è `PAGE` per `IDENTICAL_ROWS`: risponde solo la persona, nella pagina. Il chatbot la annuncia e dà il link, non risponde al suo posto.
- `confirmed` è `true` se la persona ha già detto di sì, `false` se no o se non ha risposto. È `null` per le domande in chat.
- Per `KEY_INCOMPLETE`, `groups` è 0 e `key` elenca le colonne di tutti gli elementi mancanti.
- I numeri di `IDENTICAL_ROWS` valgono cambiando solo quella risposta. Quelli delle domande in chat sono la stima scritta nella frase.

## Un file di sole copie identiche

Non nasce una scheda, perché non entra nessuna riga. La domanda sta nella pagina di `reviewUrl`:

1. La persona risponde. La risposta è conservata con il rifiuto, vale per quella bozza e si può cambiare. Non parte nulla.
2. Lo stato della pratica riporta `rowOutcome` aggiornato. Con il sì `entered` è maggiore di 0.
3. MCP ripresenta la stessa proposta con un nuovo `commandKey`: passa, e la risposta è salvata con la revisione.
4. La persona vede la scheda, dove la domanda è ancora modificabile, e approva.

Con il no, o senza risposta, la proposta riceve lo stesso rifiuto.

Se una riga per gruppo possa entrare lo decide un solo metodo, `oneEnters` in `RowCsvRows`. Se non lo permettesse,
le copie resterebbero tutte ferme e la domanda sparirebbe sia dalla pagina sia da qui.
