# Bulk delivery of a lot (ouf.lot-bulk.v1)

Off by default. Only the literal `true` in the CI variable `OUF_GATEWAY_INCLUDE_LOT_BULK` passes `--lot-bulk` to the release
generator, which also needs `--include-row-model-exchange`. Without it the bundle is byte for byte the previous one.
Regenerate and publish the bundle to add or withdraw the routes. The runtime name is `lotBulk`.

| Route | Scope | Body | Limit |
|---|---|---|---|
| PUT `/api/internal/v1/lake/originals/{runId}/parts/{n}` | `datalake.write` | The original bytes | 10 MiB |
| POST `/api/internal/v1/udp/lot-manifests` | `udp.candidate.write` | The announcement | 2 MiB |
| POST `/api/internal/v1/udp/lot-handoff-groups` | `udp.candidate.write` | Up to 1000 elements | 8 MiB |
| POST `/api/internal/v1/lake/original-custody` | `ouf.udp.original-custody.read` | The question of Onboarding | 4 KiB |

Paths, scopes, media types, limits and required headers of the first three routes come from
`contracts/ouf.lot-bulk.v1/routes.json`. Their caller is the Ingestion workload with its certificate, on the private host, and
none of their scopes is new.

The fourth route carries `ouf.original-custody.v1`: Onboarding asks UDP whether the original of a run is safe before it deletes
its own copy. The caller is the Onboarding workload with its certificate, and the scope is new. The Gateway reads this small JSON
body and applies the admission and the quota of the lot head (`gateway.rateLimits.rowModel`). The token must not name a source.
The rest of this page concerns the three delivery routes.

## What the Gateway decides

It reads the request line, the headers and the token, never the body:

| Answer | When |
|---|---|
| 411 `UDP_LOT_LENGTH_REQUIRED` | `Content-Length` is absent, also for a chunked body |
| 413 `UDP_LOT_TOO_LARGE` | `Content-Length` is above the limit of the route |
| 400 `UDP_LOT_HEADER_INVALID` | A header is absent, repeated, malformed or forbidden, or the path is not the exact one |
| 401, 403 without a code | Token, certificate, scope or tenant, or a token bound to a source other than `X-OUF-Source-Id` |
| 429 | More requests than the quota of the route |

A token without a source passes with `X-OUF-Source-Binding: OWNER`: UDP must find the approval of that source.
The first three answers come before authentication. They depend only on what the caller sent.

## What stays with UDP

UDP compares source, run, part and idempotency key of the headers with the path and the content. It verifies the hashes, the
JSON form and its duplicate keys. It discards a body that ends before `Content-Length`: without buffering, a caller that
disappears halfway is visible to UDP. UDP should also read the body before it refuses. An answer sent while the body is still
arriving can be lost if the connection closes at once, and the caller then sees 502.

## Body and times

`proxy-control` turns the request buffering off for these three routes. Otherwise NGINX writes each large body to a temporary
file and calls UDP only at its end. A chunked body is refused because NGINX would forward it up to the limit before cutting it.
The Gateway never retries. UDP has 30 seconds to answer after the last byte.

## Installation values

`gateway.rateLimits.lotBulk.count` and `gateway.rateLimits.lotBulk.timeWindowSeconds` are required only when the family is on.
Each route has its own counter, and only admitted requests count. The plugins `proxy-control` and `client-control` must be
enabled in APISIX.

Enable UDP first, then the Gateway, then Ingestion, and last the cleanup of Onboarding. To withdraw, go in the opposite order.
