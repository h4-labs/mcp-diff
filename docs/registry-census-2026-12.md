# Official MCP Registry Metadata Census (2026-12-23, 25,000 Servers)

Read-only passive metadata census of the official Model Context Protocol Registry (`https://registry.modelcontextprotocol.io/v0.1/servers?version=latest&limit=100`). No third-party MCP endpoints were contacted, probed, or executed. No secret values or full query strings are collected or stored.

## Reproduce

```bash
python3 scripts/registry_census.py \
  --max-servers 25000 \
  --limit 100 \
  --sleep 0.05 \
  --out docs/census_2026-12-23_summary.json
```

Raw machine-readable summary: [`census_2026-12-23_summary.json`](census_2026-12-23_summary.json).

## Snapshot Comparison: `2026-12-15` (5k) vs `2026-12-23` (25k)

*(Note: the 2026-12-15 baseline comes from `h4-labs/agenttap`'s `docs/mcp-registry-audit-2026-12.md` across 5,000 unique latest servers via `/v0/servers`; the 2026-12-23 census samples the first 25,000 unique latest servers returned by `/v0.1/servers` in 250 pages.)*

| Metric | 2026-12-15 (n=5,000) | 2026-12-23 (n=25,000) |
|---|---:|---:|
| Servers with remote endpoints | 4,704 (94.1%) | 23,850 (95.4%) |
| Servers with local packages | 513 (10.3%) | 2,159 (8.6%) |
| Missing `repository.url` | 3,138 (62.8%) | 16,819 (67.3%) |
| Legacy `sse` servers | 51 (1.0%) | 153 (0.6%) |
| Unflagged secret header servers | 122 (2.4%) | 258 (1.0%) |
| Unflagged secret env servers | 5 (0.1%) | 37 (0.15%) |
| Unflagged secret query servers | 2 (0.04%) | 3 (0.01%) |
| Plaintext `http://` remote endpoints (non-localhost) | n/a | **0 (0.0%)** |
| Remote URLs with embedded userinfo | n/a | **0 (0.0%)** |
| OCI packages pinned with `@sha256:` | 0 / 14 (0.0%) | **6 / 141 (4.3%)** |

## Key Findings

### 1. Remote-first and largely without source links
- **95.4%** (`23,850 / 25,000`) publish remote endpoints; only **8.6%** (`2,159 / 25,000`) publish local packages.
- **67.3%** (`16,819 / 25,000`) omit `repository.url`. Among the 8,181 servers that include a repository link, **8,150 (99.6%)** point to `github.com` and **31 (0.4%)** to `gitlab.com`.

### 2. Operator diversity (not dominated by one host)
- Across **24,490** remote endpoint references, there are **20,220 unique hostnames**.
- Top 3 hosts (`apick.app`: 626, `a2awire.com`: 236, `server.smithery.ai`: 213) represent **4.39%** of remote endpoint references; top 10 represent **7.86%**.

### 3. Transport hygiene is mostly clean; package pinning is not
- `streamable-http` accounts for **24,311 / 24,490 (99.3%)** remote endpoint references; legacy `sse` accounts for **179 (0.7%)** across 153 servers.
- **0** remote endpoints use plaintext `http://` (excluding localhost) and **0** embed userinfo credentials in the URL.
- Package counts: `npm` (1,638), `pypi` (364), `mcpb` (226), `oci` (141), `nuget` (23), `cargo` (18). Only **6 / 141 (4.3%)** OCI references include a `@sha256:` digest pin (`132` servers unpinned), and `npm`/`pypi` entries carry **0** `@sha256:` pins.

### 4. Credential metadata flags (`isSecret`)
- **258 servers** declare credential-like remote headers without `isSecret: true`: `authorization` (249), `cloudinary-api-key` (5), `x-api-key` (4), `x-token-oracle-subject` (1).
- **37 servers** declare credential-like env vars without `isSecret: true` (top names: `cloudinary_api_key`: 10, `google_application_credentials`: 4, `cohere_api_key`: 2, `gemini_api_key`: 2, `google_api_key`: 2, `hf_token`: 2, `mistral_api_key`: 2, `tavily_api_key`: 2).
- **3 servers** declare credential-like query parameters (`api_key`, 4 occurrences total).

## Methodological Caveats

- This is a **25,000-server slice** (first 250 pages in registry cursor order), not the entire registry; pass `--max-servers 0` to paginate until exhaustion.
- The `isSecret` keyword matcher flags variable names containing `api_key`, `token`, or `secret`, which can catch non-secret metadata fields such as `garmin_api_key_expires` (2) and `fl_api_key_header` (1).
- No endpoint behavior, OAuth enforcement, or live tool schemas were probed; these metrics reflect published manifest hygiene only.
