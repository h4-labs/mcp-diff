# Exhaustive Official MCP Registry Metadata Census (2026-12-23, 103,983 Servers)

Complete read-only passive metadata census of the official Model Context Protocol Registry (`https://registry.modelcontextprotocol.io/v0.1/servers?version=latest&limit=100`), paginated to exhaustion (`1,040` pages, `stoppedReason: "exhausted"`). No third-party MCP endpoints were contacted, probed, or executed. No secret values or full query strings were collected or stored.

## Reproduce

```bash
python3 scripts/registry_census.py \
  --max-servers 0 \
  --limit 100 \
  --sleep 0.05 \
  --out docs/census_full_2026-12-23_summary.json \
  --csv-out docs/census_full_2026-12-23.csv
```

- Aggregate JSON: [`census_full_2026-12-23_summary.json`](census_full_2026-12-23_summary.json)
- Anonymized per-server CSV (`103,983` rows, compressed): [`census_full_2026-12-23.csv.gz`](census_full_2026-12-23.csv.gz) (`1.2 MiB`)
- Run window: `2026-12-23T23:11:18Z` → `2026-12-23T23:29:55Z` (`18m 37s`, zero errors / zero 429s)

## Why Full Exhaustion Matters: Cursor-Order Bias (`25k` Slice vs `103,983` Full)

Comparing our earlier [25,000-server slice](registry-census-2026-12.md) against the exhaustive registry shows strong cursor-order skew in the first 250 pages:

| Metric | First 25,000 Slice | Full Registry (`n = 103,983`) |
|---|---:|---:|
| Servers with remote endpoints | 23,850 (95.4%) | **75,198 (72.3%)** |
| Servers with local packages | 2,159 (8.6%) | **34,605 (33.3%)** |
| Missing `repository.url` | 16,819 (67.3%) | **41,857 (40.3%)** |
| Legacy `sse` servers | 153 (0.6%) | **1,157 (1.1%)** |
| Plaintext non-localhost `http://` endpoints | 0 (0.0%) | **0 (0.0%)** |
| Remote URLs with embedded userinfo | 0 (0.0%) | **0 (0.0%)** |
| Unflagged credential headers (`isSecret != true`) | 258 (1.0%) | **425 (0.41%)** |
| Unflagged credential env vars (`isSecret != true`) | 37 (0.15%) | **553 (0.53%)** |
| Unflagged credential query params | 3 (0.01%) | **17 (0.02%)** |
| OCI references pinned with `@sha256:` | 6 / 141 (4.3%) | **29 / 2,990 (0.97%)** |

*Lesson:* never generalize from the first slice of a cursor-paginated registry. The first 25k pages were heavily skewed toward hosted/aggregator remote servers lacking `repository.url`, while local `npm`/`pypi`/`oci` packages live deeper in the cursor sequence.

## Key Findings Across All `103,983` Servers

### 1. Package Supply Chain Pinning Is Near Zero
- Published package references (`37,101` total across `34,605` servers): `npm` (`23,893`), `pypi` (`7,102`), `mcpb` (`3,654`), `oci` (`2,990`), `cargo` (`234`), `nuget` (`228`).
- Only **`29 / 2,990` OCI references (`0.97%`)** carry an immutable `@sha256:` digest pin (`2,937` servers reference unpinned OCI tags).
- `npm` (`23,603` unpinned servers) and `pypi` (`7,076` unpinned servers) carry **`0`** `@sha256:` pins in registry metadata.

### 2. Transport Hygiene Is Clean; Provenance Is Split
- **`76,447 / 77,636` (`98.5%`)** remote endpoint references use `streamable-http`; **`1,189` (`1.5%`)** use legacy `sse` across **`1,157`** servers.
- **`0`** non-localhost remote endpoints use plaintext `http://`, and **`0`** embed userinfo (`user:pass@`) in URLs.
- **`41,857` (`40.3%`)** omit `repository.url`. Among the `62,126` with repository URLs, **`62,011` (`99.8%`)** point to `github.com` and **`115` (`0.2%`)** to `gitlab.com`.

### 3. Remote Host Distribution (`57,823` Unique Hosts)
Across `77,636` remote endpoint references, the top 3 hosts account for **`9.24%`** and the top 10 account for **`14.27%`**:

| Rank | Host | Refs |
|---:|---|---:|
| 1 | `mcp.apify.com` | 2,554 |
| 2 | `agent-observatory-sensor.nolimit-observatory.workers.dev` | 2,365 |
| 3 | `gateway.pipeworx.io` | 2,254 |
| 4 | `api.mcp.ai` | 1,132 |
| 5 | `cotlet.dev` | 984 |
| 6 | `apick.app` | 626 |
| 7 | `radarbg.com` | 436 |
| 8 | `api.m2mcent.com` | 277 |
| 9 | `a2awire.com` | 236 |
| 10 | `server.smithery.ai` | 216 |

### 4. Credential Metadata Hygiene (`isSecret`)
- **425 servers** declare credential-like remote headers without `isSecret: true`: `authorization` (389), `x-api-key` (27), `cloudinary-api-key` (5), `apikey` (2), plus 6 singletons.
- **553 servers** declare credential-like package env vars without `isSecret: true` (top names: `google_application_credentials`: 55, `cloudinary_api_key`: 10, `miro_access_token`: 6, `gemini_api_key`: 4).
- **17 servers** declare credential-like query parameter names (`api_key`: 7, `token`: 7, `apikey`: 3, `allow_secrets`: 1).
- Adding metadata suffix filtering (`_ttl`, `_expires`, `_expiry`, `_header`, `_hint`, `_label`, `_enabled`, `_format`, `_version`, `-expires`, `-expiry`, `-header`) removed **25** false positives (`docspace_oauth_auth_token_ttl`: 4, `docspace_oauth_state_token_ttl`: 4, `docspace_request_authorization_header`: 4, `garmin_api_key_expires`: 2, `hostkey_token_ttl`: 2, etc.).

## Honest Caveats

- A small tail of non-secret env var names still matches substring heuristics (e.g., `teams_token_file`: 4, `docspace_oauth_auth_token_algorithm`: 4, `docspace_oauth_state_token_algorithm`: 4, `docspace_server_rate_limits_oauth_token_capacity`: 4, `docspace_server_rate_limits_oauth_token_window`: 4, `proxmox_token_name`: 4). Treat `553` as an upper bound pending exact-name review.
- This census reflects published manifest metadata only. It does **not** probe live MCP servers, OAuth enforcement, or `tools/list` descriptions.
- The anonymized CSV stores server `name`, `version`, host classification, and aggregate counts — no URL query strings, headers, or secret values.

## Publisher Concentration & De-Skewed Rates (`64,044` Unique Namespaces)

Checking namespace concentration prevents single bulk publishers from distorting ecosystem percentages:

- **Overall distribution:** `58,064 / 64,044` namespaces (`90.7%`) publish a single server; the top 10 namespaces account for `15,645 / 103,983` (`15.0%`) of all servers.
- **Unpinned OCI references:** `io.github.CloudCorpRecords` alone accounts for `1,047 / 2,937` (`35.6%`) unpinned-OCI servers. Excluding that namespace still leaves only **`29 / 1,943` (`1.49%`)** OCI references pinned with `@sha256:` (vs `0.97%` raw), confirming digest pinning is rare across the broader ecosystem.
- **Unflagged credential headers:** `ai.smithery` accounts for `109 / 425` (`25.6%`); excluding it leaves `316` servers across other namespaces.
- **Legacy `sse`:** the top two namespaces account for `475 / 1,157` (`41.1%`) of legacy-`sse` servers (`io.github.Evozim`: `374`, `io.github.Br0ski777`: `101`).
- **Missing `repository.url` is broad:** the top 10 namespaces missing `repository.url` represent only `1,949 / 41,857` (`4.7%`).

## Longitudinal Comparison

Compare two census runs (`.csv` or `.csv.gz`) offline with:

```bash
python3 scripts/diff_censuses.py docs/census_full_2026-12-23.csv.gz docs/census_next.csv.gz
```

*(Verified as an exact zero-change self-diff across all `103,983` rows.)*
