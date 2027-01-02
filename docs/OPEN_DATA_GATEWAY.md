# Open data Gateway

The release defaults to **off**. A disabled bundle contains no public open data selector, no open data THS routes and no new private calls. To withdraw, publish the disabled bundle and verify removal of previously installed IDs on every replica. An owner withdrawal takes effect on the next request without waiting for a Gateway release.

## Configuration register

| Setting | Projection and bounds |
|---|---|
| `gateway.openData.enabled` | `--open-data` only for literal `true` in `OUF_GATEWAY_INCLUDE_OPEN_DATA`. Adds `public-open-data` on `gateway.publicApiHost`. |
| `gateway.openData.prefix` | `--open-data-prefix` from `OUF_GATEWAY_OPEN_DATA_PREFIX`, default `/opendata`. Lowercase alphanumeric segments with internal hyphens, no trailing slash. Reserve a separate prefix. |
| `gateway.openData.fileStem` | `--open-data-file-stem` from `OUF_GATEWAY_OPEN_DATA_FILE_STEM`, default `dati`. One segment. Match UDP and the public links in its catalog. |
| `gateway.rateLimits.openData.count`, `timeWindowSeconds` | Required positive integer placeholders for APISIX local limit-count per client network. Rejection returns 429 and a conservative Retry-After of one window. |
| `gateway.rateLimits.openData.downloadsPerAddress`, `downloadsTotal` | Required decimal strings in route labels, 1–4096. Per-address limit at most total. A full address pool returns 429 with Retry-After of one second, a full total pool 503 with five. Reserve headroom for other clients. |
| `gateway.rateLimits.openData.maxDurationSeconds` | Required decimal string in a route label, 1–86400. One deadline includes the UDP connection and downstream waits. UDP gets at most 5 seconds to accept the connection and 30 seconds for each read. |
| `gateway.openData.trustedProxies` | Explicit proxy CIDRs, empty by default. Pass the parsed list to `tools.release_family_open_data.nginx_configuration`. Reject all-address networks. Restart after changes. |

The generator validates path components before compiling the selector. Pass the existing UDP service binding and port through the release profile. The public handler uses HTTP on the isolated owner network. Do not expose the UDP listener. Use the existing private HTTPS and mTLS settings for exchange.

Merge the helper's output into **nginx_config** on the public data plane. Append snippets to existing directives and preserve APISIX shared dictionaries and TLS configuration. It declares `lua_shared_dict ouf_open_data 2m;`, enables `lua_check_client_abort on;` in the proxy location, and projects the explicit NGINX real IP trust list with recursive X-Forwarded-For processing. Only trust proxies that replace or safely append the peer address. Both limits use the resulting remote address: a whole IPv4 address, also when written inside IPv6 (`::ffff:a.b.c.d`), or the /64 network of an IPv6 address. Different spellings give the same key. A request without a readable address, for example from a local socket, gets 503.

The helper leaves the access log alone: all routes, this one included, keep the log of the installation. The APISIX default records address, time, request line, status, bytes, referrer and user agent. To leave out only these downloads, add `if ($uri ~ ^/opendata/) { access_log off; }` (with the configured prefix) to the location snippet. Keep credentials and response bodies out of logging and tracing. Verify proxy normalization, trusted hops, filters and abort propagation at the outermost ingress. Disable cache and buffering there.

Slots cover all public transfers, including slow pages. Atomic reservations are shared by workers of one APISIX instance and released in log phase even on disconnect. Orphaned reservations expire one second after the deadline. Size limits across replicas at deployment. This release has no cluster-wide counter. Missing slot storage, abort monitoring or invalid slot limits prevent forwarding.

## Public transport

Only GET and HEAD match. The root requires the final slash. The other paths are `catalogo.{ttl,rdf,jsonld}`, one nonreserved table name of at most 80 characters, and its current file with extension `csv`, `jsonld` or `ttl`. The Lua handler checks the raw target against the normalized path and the closed selector. Even an empty query returns 400. Bodies and transfer encoding are refused.

The handler constructs a fresh request to `/api/public/v1/open-data/` with only Range, If-Range, If-None-Match and If-Modified-Since from the client. It streams UDP bytes through a cosocket, flushing the first byte separately and then at most 16 KiB per read. There is no response collector, proxy cache, disk spool, redirect, automatic retry or authorization decision in this path. Each subsequent request consults UDP, including conditional reads. UDP controls the edition, grants and client cache policy.

Only representation, cache, range, Retry-After and CORS headers in the contract cross the boundary. Pages receive a script-free CSP. All matched responses receive nosniff. Owner errors have fixed bodies, short Italian sentences for citizens (`TEXTS` in `tools/release_family_open_data.py`), also when limit-count refuses. The only exception is the HTML page of a withdrawn table, which passes with its 410 status, the same header filter and the same CSP. A withdrawn file has the fixed text. UDP accepts a slashless index too. The Gateway follows the narrower contract. Transport failures before response return 503 with Retry-After. So does a duration limit before headers. Any other UDP status outside the contract also becomes 503. After headers the only safe action is to abort the stream. A client must discard incomplete downloads.

## Public objects

`--open-data-object-url` requires `--open-data` and defaults to off. Set
`OUF_GATEWAY_INCLUDE_OPEN_DATA_OBJECT_URL` to literal `true` for CI packaging.
Both GET and HEAD use the configured public host and prefix followed by
`/{stableSlug}/oggetti/{objectId}`. The only upstream is the corresponding
public UDP path under `/api/public/v1/open-data`. Keep the HTTPS origin and
prefix aligned with UDP. Remove `public-open-data-object-refusal` and update
`public-open-data` together when disabling the option.

The object handler discards credentials, conditional headers and ranges.
It checks the complete GET representation (at most 3 MiB) before responding.
HEAD calls UDP directly without returning a body. UDP checks the approved
edition and current visibility of the object, columns and link targets on
every request. An absent, excluded, revoked or withdrawn object returns
the same 404. Responses use `no-store`, `nosniff` and anonymous CORS.
Only UDP can establish that a field was approved for publication.

## Authenticated routes

With `--publishedData`, two separate session routes add GET `api/open-data?practice=…` and POST `api/open-data/{prepare,preview,decide,stop}` under the published-data THS root. For "Aggiorna lo stato", send `api/open-data?practice=<value>&refresh=true` in that order. The raw GET requires a nonempty unreserved practice value. Encoded fragments, duplicate or extra parameters, other refresh values and any POST query return 400. The existing session and XSRF headers reach Onboarding, which owns validation. HUMAN POST `/api/udp/v1/open-data/preview` uses the published read OIDC chain and `urban.object.search`. The selector is `ouf.open-data.v1`, up to 4096 bytes with a required nullable cursor. UDP owns cursor validation, 50-row and 3 MiB limits and stale-draft 409.

With v2 private exchange, three additional POSTs bring the complete [matrix](../tests/fixtures/row-model-exchange.json) to 48 channels. Only the Onboarding service can send events or lookups to UDP. Both require `ouf.udp.onboarding.open-data.write`, the original event ID as Idempotency-Key, and bundleRef. Event and declared response ceilings are 262144 bytes. Lookup requests allow 4096. The owner enforces response sizes and validates vocabulary membership, office keys, state and visibility. Semantic families uses the terms authority and ordering with up to 512 terms and 32 roots. No new Ingestion path exists. No Gateway job or incident is created. Onboarding owns durable retry budgets and lookup reconciliation. Recheck authority before resuming.

## Qualification and handoff

The canonical SHA-256 values for deployment are `48460bbf05efaa2f89b14a0f5e748b798601f51b0a5288d2c09c9e5dc99ffc65` for the exchange matrix and `45869aeb15c8f0a10316111693a0c29bc137b66d836653664f00ef9f2c9ecde3` for [open-data.json](../tests/fixtures/open-data.json). The latter is also pinned by file bytes.

Run the following in the coordinator environment. The last gate needs a dedicated Linux Docker host with loopback host networking, the APISIX 3.18 image and free local ports. Its owner and signed token are synthetic.

```bash
python -m pytest -q tests/test_release_family_open_data.py tests/test_row_model_qualification.py
bash scripts/verify.sh
OUF_APISIX_LIVE_TEST=1 python -m pytest -q tests/test_open_data_apisix_live.py
OUF_APISIX_LIVE_TEST=1 python -m pytest -q tests/test_execute_apisix_live.py::test_real_apisix_loads_entire_csv_bundle
```

The live gate samples RSS during a 200 MiB transfer, checks a stalled first block, disconnect, concurrent clients, quotas, revocation between requests and unavailable UDP. It does not certify the deployed proxy chain, real IAM or owner state transitions. The disabled bundle test compares all three generated files against the 512 commit using identical metadata. It skips if that commit is missing from a shallow checkout. Enable Semantic and UDP before the Gateway, then MCP and finally Onboarding.
