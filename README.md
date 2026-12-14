# drop-radar

Dated .ee DNS delegation removals, sampled archive evidence, and saved shortlists.

**Live instance:** https://consensus-protocol-v4.org ([get a free key](https://consensus-protocol-v4.org/docs#get-access))

## Quick start
```bash
# request a mailbox code
curl -X POST https://consensus-protocol-v4.org/keys/self-serve -H 'Content-Type: application/json' -d '{"email":"you@example.com"}'

# confirm the returned challenge_id and emailed code at /keys/self-serve/confirm

# MCP endpoint (streamable-HTTP JSON-RPC: initialize / tools/list / tools/call)
curl -X POST https://consensus-protocol-v4.org/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Deployment shape
- FastAPI gateway (systemd user service) on the VPS, fronted by a Cloudflare Tunnel
- SQLite (WAL) for keys, metering, watches, invoices; Stripe (LIVE) subscriptions for paid tiers
- Port 8802; per-product data dir `/home/hermes/apps/dropradar/data/`
- Shared MCP transport: `gateway/../_shared/mcp_transport.py` (mirrored here)

## Operations
- `GET /health` — liveness
- `GET /.well-known/mcp-manifest.json` — tool discovery document
- `POST /mcp` — MCP streamable-HTTP transport (protocol 2025-03-26)
- `GET /docs` — OpenAPI docs; `GET /openapi.json` — raw schema

## Status
Live in production since 2026-11-30. All endpoints verified with real upstream data
(FRED, CoinGecko, DefiLlama, crt.sh, RDAP, Internet Archive, public RPCs).

Operated by Open Agents · contact: 6neonedge9@gmail.com


### Sourced candidates

The live source covers dated .ee DNS delegation removals. [Ando Roots, ee-domains](https://ee-domains.sqroot.eu/) publishes differences from the [Estonian Internet Foundation zone file](https://www.internet.ee/domains/ee-zone-file) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Published rows are validated, capped direct second-level names. They do not establish registry deletion or purchase availability.

### Plan access on REST and MCP

Scout can page through the latest .cl and .fr lists, check one exact domain (including .fr `all_months`), and resume or delete owned shortlists.
Starter, Builder and Pro can also save shortlists and replay older .cl snapshots or .fr archives, including via cursors.
Pro adds niche filtering and `deep=1` for backlinks and spam score on domain reports and `drop_grade`. Legacy Radar and Desk keep these features.
A plan denial returns 403 with the required plan and [pricing](https://consensus-protocol-v4.org/#pricing) and costs no call.

Use `drop_recent`, `drop_source_replay`, `drop_search`, `drop_grade` and `drop_shortlist` with the product key. See the [live source and shortlist guide](https://consensus-protocol-v4.org/docs#source-and-shortlist).
