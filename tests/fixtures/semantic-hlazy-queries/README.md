# Fixture d’oro del relay Semantic

Le 17 fixture sono copie byte per byte degli export di `SchemaGovGeneratedQueriesTest`
in `src/test/resources/discovery/generated-queries/` al commit Semantic
[`0987835df29caf8dc8da3f589d8b6fc4561a7a51`](https://github.com/GioNob/ouf-semantic-registry/commit/0987835df29caf8dc8da3f589d8b6fc4561a7a51)
della [PR #79](https://github.com/GioNob/ouf-semantic-registry/pull/79).
Le fixture contengono il valore UTF-8 del campo `query`, con gli spazi e gli
a capo prodotti dal generatore.

| Fixture | Origine e parametri |
| --- | --- |
| `standalone-address-*` | `SchemaGovProvider.standaloneQuery` e `SchemaGovRanking.sparqlOrder`, caso `Address` con lingua `en` in `SchemaGovHLazyTest`, nei due dialetti |
| `standalone-denomination-native` | Ricerca `PROPERTY` per `denominazione` in `SchemaGovHLazyTest`, con esclusioni metadata e sinonimi |
| `standalone-theatre-eight-words` | `THEATRE_INTENT` di `SchemaGovProviderTest`, ripreso da `SchemaGovProviderIntegrationTest`, nella variante portabile |
| `standalone-quoted-identifier` | Ricerca autonoma con virgolette e backslash sul modello di `literalsAreEscapedInBothQueries` in `SchemaGovProviderTest` |
| `standalone-stop-word` | Ricerca letterale `di`, caso `searchTerms("di")` di `SchemaGovProviderTest`, senza espansione full-text |
| `profile-*` | `SchemaGovSparql.properties` e `classes`, profilo scuola con metadata esclusi e variante culturale sul namespace `cis/` |
| `text-*` | `SchemaGovSparql.text`, risoluzione testuale della classe, fallback globale per una colonna scuola, sinonimi PEC e namespace culturale dai casi di `SchemaGovHLazyTest` |
| `values-*` | `SchemaGovSparql.values`, esempi scuola, notazione `032006` e variante portabile con accenti, virgolette e backslash |

Il grafo dei test è quello di `SchemaGovHLazyTest`. I casi autonomi del teatro
e dell’identificatore usano il grafo predefinito di `SchemaGovProperties.HLazy`.
