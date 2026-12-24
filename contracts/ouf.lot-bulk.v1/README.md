# ouf.lot-bulk.v1

Consegna di un lotto a UDP con poche chiamate grandi: un originale, un annuncio, gruppi di elementi. Lo leggono
Ingestion (mittente), il Gateway (trasporto) e UDP (destinatario).

Le rotte sono **spente per difetto** (`ouf.udp.lot-bulk.enabled=false`): da spente rispondono 404. La consegna singola
(`ouf.lot-handoff.v1`) e l'esito (`ouf.lot-outcome.v1`) non cambiano.

## File

| File | Che cosa dice |
|---|---|
| `routes.json` | rotte, intestazioni, limiti, codici di errore e che cosa fa il mittente |
| `ouf.lot-manifest.v1.schema.json` | corpo dell'annuncio |
| `ouf.lot-handoff-group.v1.schema.json` | corpo del gruppo |
| `responses.schema.json` | risposte delle tre rotte ed errore |
| `vectors/csv.json` | lotto da file: un originale, intervalli di byte, vocabolario, oggetti collegati |
| `vectors/api.json` | lotto da interfaccia: due pagine, annuncio parziale e finale, ritiro, numero `1e2` |
| `vectors/reject.json` | variazioni dei due lotti da rifiutare, con stato e codice |
| `vectors/responses.json`, `vectors/ordering.json` | risposte valide; ordine degli elementi |
| `verify.mjs` | verificatore, solo moduli standard: `node verify.mjs` |
| `manifest.json` | impronta di ogni file |

## Ordine delle chiamate

1. **Originale**, una chiamata per parte. File: una parte. Interfaccia: ogni pagina, come ricevuta.
2. **Esito**, sulla rotta attuale. Prima dell'annuncio finale: senza, la risposta è `UDP_LOT_OUTCOME_REQUIRED`.
3. **Annuncio**. Per un'interfaccia possono precederlo annunci parziali (`final: false`), anche prima dell'esito.
4. **Gruppi**, in parallelo e in qualunque ordine.

Un annuncio contiene sempre l'elenco completo dei gruppi e delle parti conosciuti. Le parti annunciate e `common` non
cambiano da un annuncio all'altro. Un annuncio parziale può solo aggiungere. Quello finale dice il totale, e si può
mandare di nuovo con gruppi composti diversamente, per esempio dopo un riavvio: i gruppi non ancora ricevuti che non vi
compaiono non valgono più, quelli ricevuti restano e i loro elementi non si contano due volte.

## Impronte

- `canonical(x)`: JSON con chiavi ordinate, senza spazi, UTF-8, come nella consegna singola. `H(x)` è `sha256:` seguito
  dall'impronta in esadecimale minuscolo di `canonical(x)`.
- `itemsHash = H(item ordinati per handoffId)`. L'ordine è quello dei byte; `handoffId` è ASCII stampabile.
- `recordHash` è l'impronta dei **byte UTF-8 di `record`**. `record` è testo, non JSON annidato: così `1e2` resta `1e2`.
  Per un file coincide con l'impronta della riga approvata da Onboarding.
- `X-OUF-Content-Hash` è l'impronta dei byte del corpo trasmesso.

## Il payload si ricompone

`payload = common + payload dell'elemento + rawObjectRef della parte indicata dalla riga`

Il risultato è **byte per byte** il payload della consegna singola con lo stesso `rawObjectRef`, e `item.payloadHash` lo
dimostra. Una chiave presente in due posti si rifiuta. `rawObjectRef` non si scrive mai: lo aggiunge UDP.

In `common` vanno `ingestionRunId`, `contractRefs`, `dataAccessLabels` e, se uguali in tutto il lotto, `publicationRef` e
`acquiredAt`. Se `acquiredAt` cambia con la pagina, resta in ogni elemento.

## Regole che lo schema non esprime

- Le parti sono numerate da 1 senza salti. Un file ha una sola parte e la sua impronta è `fileHash`.
- Un gruppo contiene una volta ogni riga usata dai propri elementi, e nessun'altra.
- `bytes` è l'intervallo della riga nella parte: inizio compreso, fine esclusa. È facoltativo: XLSX, GeoPackage e alcune
  interfacce non lo hanno. Non cambia nessuna impronta.
- `EXCLUSIVE` contiene solo ritiri, `SHARED` solo aggiornamenti. Un file ha solo gruppi `SHARED`.
- Nell'annuncio finale la somma di `elements` è `handoffCount` dell'esito. `outcomeHash` c'è se e solo se `final` è vero.

## Ripetizioni

Stessa chiave e stesso contenuto: stessa risposta, con `duplicate: true`. Un gruppo si ripete **identico**, mai diviso
diversamente dopo l'annuncio; per dividerlo dopo un 413 si manda prima un nuovo annuncio finale. Un 409
`UDP_LOT_GROUP_UNKNOWN` dice che il gruppo non è nell'annuncio corrente: si rimanda l'annuncio, poi il gruppo.

Un errore non dice mai quale elemento è sbagliato. Un elemento non valido ma integro non ferma gli altri: la risposta è 200
e lo elenca in `rejected`, con riga e codice, senza valori.

## Copia in un altro modulo

Si copia la cartella intera, senza modifiche, con fine riga LF (`text eol=lf` in `.gitattributes`). Il modulo che la copia
verifica in CI l'impronta di `manifest.json` e lancia `node verify.mjs`, che controlla tutte le altre.
L'impronta corrente di `manifest.json` è quella stampata da `verify.mjs` e fissata nella CI di questo repository.
