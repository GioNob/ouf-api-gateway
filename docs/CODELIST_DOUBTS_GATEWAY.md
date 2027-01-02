# Codelist doubts (ouf.codelist-doubts.v1)

Off by default. Only the literal `true` in the CI variable `OUF_GATEWAY_INCLUDE_CODELIST_DOUBTS` passes `--codelist-doubts`
to the release generator. Without it the bundle is byte for byte the previous one. Regenerate and publish the bundle to add
or withdraw the routes. The runtime name is `codelistDoubts`.

| Route | Who | Carries |
|---|---|---|
| GET `/trusted-human/codelist-doubts/`, `review.js`, `review.css`, `api/page` | THS session | The page of a person |
| POST `/trusted-human/codelist-doubts/api/approve` | THS session and CSRF | The choices of one page, up to 128 KiB |
| POST `/api/udp/v1/governance/codelist/doubts/read` | HUMAN bearer, `codelist.doubt.read` | Values of one page |
| POST `/api/udp/v1/governance/codelist/doubts/approve` | HUMAN bearer, `codelist.doubt.read` and `codelist.doubt.decide` | Choices |
| POST `/internal/capabilities/v1/execute/codelist.doubt.count` | MCP workload with a HUMAN delegation, `codelist.doubt.count` | Counts and column titles only |

The person's bearer reaches UDP only from Onboarding. The page routes drop Authorization and X-OUF headers. The values have
no route for MCP, so give `codelist.doubt.read` and `codelist.doubt.decide` only to the THS client, never to the chat client.
The count route signs a receipt for UDP (`X-OUF-UDP-Codelist-Doubts-Receipt`, purpose `udp-codelist-doubts-owner`, body hash,
30 seconds) with `gateway.udpReadOwnerKeyEnv`. It uses the `readOperationsMcp` limit. The two bearer routes use
`thsIdentityPreflight`. No new installation value is needed.

All routes use no-store and zero upstream retries. The four page and bearer routes stop a response above 4 MiB with an empty
body. UDP checks source and access label of every column on each call.

Enable UDP and Onboarding first, then the Gateway, then MCP. To withdraw, go in the opposite order. No doubt is lost while
the routes are off: UDP keeps collecting them.
