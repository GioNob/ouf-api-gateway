# Registro della configurazione Gateway

## Primo avvio interno · D-058 e D-065

Inventario per tipo. Valori, riferimenti di custodia, digest e distinta delle
istanze restano nella cattura privata. Conservare separatamente il materiale
segreto in custodia cifrata. Le prove indicate sono locali e sintetiche.

| Tipo e responsabile | Contenuto e segreti | Cattura | Ripristino e prova |
|---|---|---|---|
| Bundle v3 · Gateway | Risorse, ritiri e dichiarazioni tipizzate, senza valori di sito | Conservare i tre file del pacchetto con provenienza CI e digest approvati | Verificare provenienza, somme e digest interni. `test_rebuild_from_checkout` confronta due rigenerazioni e i ritiri, `test_tampered_checksum` prova il diniego |
| Proiezione privata · installatore e Gateway | Identità, URL, quote, listener e nomi dei binding. Solo riferimenti per i campi `secret` | Associare revisione del profilo, contratto, distinta CI, flussi, SAN e riferimenti CA al piano | Rigenerare e verificare tipi, autorità e destinazioni prima dell'uso. Prove `test_private_projections_and_status_owner`, `test_bad_projection_stops_before_materialization` e `test_proxy_to_remote_mcp_over_tls` |
| Credenziali e chiavi · custode, IAM e rispettivi owner | Segreti OIDC, delega, firme delle ricevute e chiavi TLS | Inventario privato per scopo, versione, emittente e verificatore. Cattura cifrata separata a cura del custode | Ripristinare gli abbinamenti prima dei listener. Riprovare fiducia, firma, dinieghi e rotazione con gli owner. In locale si provano i nomi ammessi e TLS effimero. Ripristino delle credenziali da qualificare sul banco |
| SQLite WAL del collector · Gateway | Incidenti normalizzati, transizioni e freschezza APISIX/ETCD per tenant, senza credenziali | Backup SQLite coerente con identificativo del tenant e revisione. Evitare la copia del solo file principale a WAL attivo | Ripristinare in directory dedicata a scrittori fermi, verificare integrità e ID, riavviare collector e attendere osservazioni fresche. `test_empty_collectors_restart_and_recover` prova riapertura, deduplica e chiusura. Ripristino di volume da provare sul banco |
| SQLite WAL di riferimento · owner Python | Incidenti riservati, cursori e segnalibri legati a identità e policy. Dati privati, senza credenziali IAM | Backup SQLite coerente separato da quello del collector | Riaprire con la policy corrente. `test_private_owner_cold_start_and_restore` prova backup, ripristino, identità dell'incidente e diniego fra tenant |

## Binding per 15 e 22

La fonte per ogni versione è `bundle.json.placeholders`. La prova in memoria
di `gateway.values` copre le chiavi dichiarate, compresi i metadati delle
rotte pubbliche. L'ingresso pubblico resta chiuso. Nessun opt-in T2.
I due blocchi seguenti impediscono di consegnare un piano applicabile.

- `installationId` e `revision` sono stringhe nel bundle. La revisione del profilo è un intero positivo da rappresentare in decimale.
- `gateway.issuerUrl` e `caddy.oidcDiscoveryUrl` sono URL. `gateway.requiredAudience`, `gateway.managedUploadMediaTypes`, `gateway.publicApiHost`, `gateway.publicMcpChallenge` e `gateway.publicMcpMetadataJson` sono stringhe. Usare issuer, audience e client espliciti in entrambe le modalità IAM.
- `iam.workloadClients.` richiede i suffissi `mcpServer`, `ingestion`, `udp`, `semantic`, `onboarding` e `sourceOnboarding`.
- Per ogni gruppo dichiarato in `gateway.rateLimits.` fornire `count` e `timeWindowSeconds` interi positivi e, ove dichiarato, `key` stringa. [Contratto delle quote](GATEWAY_RELEASE_BUNDLE.md)

| Gruppi sotto `gateway.rateLimits.<gruppo>` | Suffissi obbligatori |
|---|---|
| `r2bHandoffWrite`, `r2bLakeWrite`, `r2bPublication`, `r2bSemanticBatch`, `r2bSemanticGet`, `semanticSearch`, `semanticSearchBatch` | `.count`, `.timeWindowSeconds`, `.key` |
| `authorizationPolicyRead`, `moduleApiOnboarding`, `moduleApiPreflight`, `onboardingMcp`, `publicMcp`, `publicMcpMetadata`, `readOperationsMcp`, `semanticMcp`, `semanticRestApi` | `.count`, `.timeWindowSeconds` |
| `thsApprovals`, `thsAuthorization`, `thsIdentityPreflight`, `thsIngestionReadiness`, `thsInstallation`, `thsOnboardingRest`, `thsSemantic` | `.count`, `.timeWindowSeconds` |

**BLOCKED · 15 e 22 · C1** — Segreti a runtime. Nel bundle v3 il Lua di
delega e verifica delle ricevute usa `os.getenv`. Anche il riferimento
APISIX `$ENV://<nome>` per `gateway.oidcClientSecretRef` dipende dall'ambiente.
La fixture verifica solo nomi sintetici e tipi (`test_runtime_bindings_blocked_for_installers`).
I file privati da soli non alimentano questi consumatori. È vietato copiare
i valori in ambiente, argomenti, piano o ricevute. Tenere sospesi attivazione
e traffico fino a quando Gateway e 15 avranno qualificato la lettura da bind
privati in sola lettura per OIDC e tutte le chiavi elencate, inclusi i dinieghi
con file assente o errato e la rotazione. A quel punto 22 potrà validare la
proiezione con i riferimenti del custode.

| Uso | Campi di tipo `secret` oltre al riferimento OIDC |
|---|---|
| Delega | `gateway.delegationKeyEnv` |
| Operazioni | `gateway.gatewayOperationalOwnerKeyEnv`, `gateway.ingestionOperationalOwnerKeyEnv` |
| Letture | `gateway.ingestionReadOwnerKeyEnv`, `gateway.udpReadOwnerKeyEnv` |
| Semantic | `gateway.semanticDiscoveryOwnerKeyEnv`, `gateway.semanticProposalOwnerKeyEnv`, `gateway.semanticReadOwnerKeyEnv` |
| Onboarding | `gateway.sourceRevisionOwnerKeyEnv` |

Per ciascun suffisso in tabella occorrono **entrambi** i campi
`services.bindings.<suffisso>` (host, stringa) e `services.ports.<suffisso>`
(porta intera da 1 a 65535).

| Destinazione | Suffisso |
|---|---|
| Stato MCP e protocollo MCP | `ouf-mcp-server` |
| Aggregazione operativa MCP | `mcp-operational-aggregate` |
| Owner operativo Gateway | `ouf-gateway-control-plane` |
| Lettori di acquisizione | `ingestion-acquisition-reader`, `udp-acquisition-reader` |
| Moduli | `ouf-ingestion-runtime`, `ouf-onboarding`, `ouf-semantic-registry`, `ouf-udp-object-resolution` |

Per MCP remoto la fixture usa due listener proxy distinti sullo stesso host
di APISIX per gli upstream HTTP v3. Tra host richiede HTTPS, DNS instradabile,
flusso autorizzato, CA e SAN verificati. La configurazione e il collaudo del
proxy reale spettano a 15. Nella direzione inversa associare ogni client
all'origine interna HTTPS del proprio listener. Verificare ciascuna rotta e
relativa autorizzazione prima di ammettere il traffico. La prova locale usa
porte effimere distinte per gli upstream HTTP e i quattro listener HTTPS di
stato, aggregazione, esecuzione e lettura delle policy. Le richieste incrociate
devono fallire. Il test esclude recovery e non prova APISIX reale.

**BLOCKED · 15 e 22 · MCP_GATEWAY_RECOVERY_ENDPOINT** — Il compilato descrive
`mcp-generic-recovery`, assente dalle risorse del bundle base. Il percorso
in tabella identifica il requisito. Non proiettarlo, riutilizzare il listener
di esecuzione o dichiarare pronto MCP. Prima dello sblocco occorrono un
responsabile della pubblicazione, la rotta interna attiva riletta dall'Admin
API, il listener dedicato e prove di TLS e autorizzazione con dinieghi.
`test_recovery_requires_materialized_route` verifica il rifiuto del lotto completo.

| Client MCP | Ruolo | Percorso |
|---|---|---|
| `MCP_GATEWAY_ENDPOINT` | `gateway` | `/internal/capabilities/v1/execute` |
| `MCP_GATEWAY_RECOVERY_ENDPOINT` | `recovery` · **BLOCKED** | `/internal/capabilities/v1/recovery` |
| `MCP_AUTHORIZATION_BUNDLE_ENDPOINT` | `authorizationBundle` | `/internal/capabilities/v1/authorization/policy-bundle/active` |

## Precondizioni degli store

Predisporre directory locali distinte, con percorsi espliciti, UID/GID e
permessi per il servizio, spazio e supporto al locking SQLite e ai file WAL/SHM.
Al primo avvio i writer creano i file. Per il collector usare lo stesso
`--store` per `apisix` ed `etcd`, con `--container` esplicito per ciascuno.
Un archivio vuoto non attesta la disponibilità dei produttori.

L'owner Java apre **in sola lettura** lo store del collector. Avviare prima i
writer e verificare la leggibilità dello snapshot WAL. Vincolare un tenant per
store. Fornire `server.port`, `ouf.summary.database-file`,
`ouf.summary.max-evidence-age-seconds` (1–3600), `ouf.summary.tenant-id`,
`ouf.summary.issuer`, `ouf.summary.audience`, `ouf.summary.workload` e
`ouf.summary.receipt-key-file` su bind privato ro per la chiave corrispondente
a `gateway.gatewayOperationalOwnerKeyEnv`. L'adattatore Python di riferimento
richiede il proprio archivio RW e una decisione locale aggiornata per ogni
richiesta e risorsa. La prova Python non qualifica l'immagine Java.
