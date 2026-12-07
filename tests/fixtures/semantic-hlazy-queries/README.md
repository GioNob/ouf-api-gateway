# Fixture d’oro del relay Semantic

Query ricostruite dalle stringhe e dai parametri del commit Semantic
[`469aef82aecd640f7ec32d1939c40380a918e0ce`](https://github.com/GioNob/ouf-semantic-registry/commit/469aef82aecd640f7ec32d1939c40380a918e0ce)
della [PR #79](https://github.com/GioNob/ouf-semantic-registry/pull/79).
Le fixture contengono il valore del campo `query` prima della codifica form,
in UTF-8. Il ritorno a capo finale fa parte dei text block Java di `SchemaGovSparql`.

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

Il grafo dei test è quello di `SchemaGovHLazyTest`. I casi autonomi del teatro,
dell’identificatore e della parola ignorata usano il grafo predefinito di
`SchemaGovProperties.HLazy`.
