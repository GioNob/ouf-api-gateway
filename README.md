# ouf-api-gateway

Questo repository fa parte di **ouf**, piattaforma aperta per dare significato, qualità e provenienza ai dati della pubblica amministrazione. Contiene la parte che fa da porta di ingresso di ouf: controlla identità, permessi, limiti e scadenze di ogni chiamata.

- **Autore:** Giovanni Enrico Nobili
- **Licenza:** [Apache 2.0](LICENSE)
- **Da dove cominciare:** [installare ouf](https://github.com/GioNob/ouf-deploy/blob/main/docs/INSTALLARE_OUF.md)

---

**Bookmark di copertura:** [contratto reference persistente](docs/OPERATIONAL_PUBLICATION_BOOKMARKS_REFERENCE.md), distinto da cursor di pagina e conferma di consultazione. Host/SDK, Ingestion e checkpoint MCP restano gate separati.

> **Policy di piattaforma vigente:** [Resilienza, quarantena, incidenti e alert — v3](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_RESILIENCE_POLICY.md). Obbligatoria per sviluppo e revisione; [adozione e prove](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_RESILIENCE_ADOPTION.md).


**Resilience v3 — prima tranche integrata:** priorità incidenti e catch-up qualificati per i perimetri MCP/Ingestion/Gateway; [prove e limiti](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_RESILIENCE_ADOPTION.md), [piano operativo](https://github.com/GioNob/ouf-deploy/blob/main/docs/OUF_OPERATIONAL_RESILIENCE_PLAN.md). Cursor/memoria operatore, correlazione dipendenze e alert restano aperti.

# OUF Urban API Gateway

Gateway 1A/1B/1C establishes the PET v1.3 configuration, controlled-publication and MCP capability-binding boundary for Apache APISIX 3.18.x. It validates versioned runtime projections, resolves their references fail-closed and deterministically compiles APISIX routes. Publication is serialized, hash-pinned and can become ACTIVE only after all verification gates pass; failures preserve the last-known-good revision. It contains no ETL, semantic mapping, object resolution or direct database access.

The first micro-pairwise fixture preserves the existing Onboarding contract:

`GET /internal/object-storage/v1/content?ref=object://...`

Only an authenticated internal service identity may use that route. The caller cannot supply an upstream URL, host or port.

Run `scripts/verify.sh`. Generated artifacts are evidence and are not committed.

Per aggiornare le risorse richieste dalle pagine THS e verificarne il routing offline, consultare il [contratto delle rotte browser THS](docs/THS_PAGE_ROUTE_CONTRACT.md).

Gateway 1B provides the publication state machine and a test control-plane adapter. A real APISIX/etcd adapter, infrastructure fault injection and production activation evidence are deliberately not claimed by this increment.

Gateway 1C adds the governed MCP dispatch adapter and exact MCP→Gateway→UDP contract fixture. Authenticated identity and authorization references must match the admitted envelope; backend destinations remain registry-owned and backend governance errors are returned without retry or reinterpretation.

Gateway 1D adds deterministic MCP attempt-recovery mediation. The owner service and outcome path are compiled from registry configuration; callers cannot supply a physical target. See `docs/GATEWAY_1D_TRACEABILITY.md`.

### MCP public system status deployment

The closed execute profile and coordinated MCP upgrade are documented in
[the status deployment runbook](docs/MCP_STATUS_EXECUTE_DEPLOYMENT.md), including
Gateway-only delegation key provisioning, route snapshots and rollback.
