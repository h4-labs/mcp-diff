# 25-Hour Longitudinal Official MCP Registry Drift (2026-12-23 → 2026-12-25)

Comparison of two exhaustive, error-free crawls of `https://registry.modelcontextprotocol.io/v0.1/servers` separated by **25.0 hours**, produced with [`scripts/registry_census.py`](../scripts/registry_census.py) and [`scripts/diff_censuses.py`](../scripts/diff_censuses.py):

- **Baseline (`2026-12-23`):** `2026-12-23T23:11:18Z` → `23:29:55Z` · `1,040` pages (`exhausted`) · **`103,983`** unique servers · [`census_full_2026-12-23_summary.json`](census_full_2026-12-23_summary.json) · [`census_full_2026-12-23.csv.gz`](census_full_2026-12-23.csv.gz)
- **Follow-up (`2026-12-25`):** `2026-12-25T00:11:17Z` → `00:29:38Z` · `1,052` pages (`exhausted`) · **`105,145`** unique servers · [`census_full_2026-12-25_summary.json`](census_full_2026-12-25_summary.json) · [`census_full_2026-12-25.csv.gz`](census_full_2026-12-25.csv.gz)
- **Raw diff output:** [`census_drift_2026-12-23_to_25.json`](census_drift_2026-12-23_to_25.json)

## Summary Delta

| Metric | `2026-12-23` | `2026-12-25` | Delta |
|---|---:|---:|---:|
| Unique servers (`latest`) | `103,983` | `105,145` | **`+1,162`** (`+1,285` added, `-123` removed) |
| Common servers across both snapshots | — | `103,860` | `1,743` version changes |
| Servers with remote endpoints | `75,198` | `76,169` | `+971` |
| Servers with packages | `34,605` | `34,834` | `+229` |
| Servers missing `repository.url` | `41,857` | `42,614` | `+757` (`65.1%` of net growth) |
| Legacy `sse` servers | `1,157` | `1,157` | `0` |
| Plaintext non-localhost `http://` remote servers | `0` | `0` | `0` |
| Unflagged credential-like headers (`isSecret != true`) | `425` | `355` | **`-70`** (see attribution below) |
| Unflagged credential-like env vars (keyword upper bound) | `553` | `554` | `+1` |
| Unflagged credential-like query params | `17` | `17` | `0` |
| OCI refs pinned with `@sha256:` | `29 / 2,990` (`0.97%`) | `31 / 3,014` (`1.03%`) | **`+2`** (`+24` total OCI refs) |
| OCI pinned excl. `io.github.CloudCorpRecords` (`1,047` unpinned) | `29 / 1,943` (`1.49%`) | `31 / 1,967` (`1.58%`) | `+2` |

## Key Findings (With Publisher Attribution)

1. **The `-70` drop in unflagged credential headers came from deletions, not remediation.**
   - Across all `103,860` common servers, **`0` fixed their `isSecret: true` header flag** and **`0` regressed**.
   - Instead, `73` of the `123` removed servers carried unflagged credential headers — and **`74 / 123` (`60.2%`) of all removals belonged to a single namespace (`com.clauxel.*`, `71` with unflagged headers, `0` remaining)**, plus `2` `ai.smithery/*` entries (`ai.smithery/kesslerio-attio-mcp-server`, `ai.smithery/kesslerio-attio-mcp-server-beta`). The remaining `47` removed servers had `0` unflagged secret headers.
   - Live spot-checks against `/v0.1/servers/<name>/versions/latest` returned **`HTTP 404`** for all 5 sampled removed servers, confirming actual removal rather than crawl cursor dropout.
   - Meanwhile, **`3` newly added servers** declared unflagged secret headers (`com.finchroam`, `com.intolayers`, `dev.vehicles`).
2. **All `+2` newly pinned OCI digests came from a single server.**
   - `io.github.jmrplens/arcane-mcp` (`v3.0.0`) launched with `2/2` OCI refs pinned via `@sha256:`. Zero existing servers migrated from mutable tags to `@sha256:` digests during this 25-hour window.
3. **Top bulk additions in 25 hours:** `com.cubelv` (`+38`), `io.github.epistemedeus` (`+37`), `com.darbujan` (`+25`), `store.chaladshop.www` (`+15`), `io.github.benthepythondev00` (`+14`), `com.mcpstamp.www` (`+12`), `io.github.qxm1501649328` (`+12`).
4. **Repository provenance churn:** `+23` existing servers added `repository.url`, `-3` removed it; overall missing-provenance share rose from `40.25%` to `40.53%` (`42,614 / 105,145`).

## Reproduce

```bash
python3 scripts/diff_censuses.py \
  docs/census_full_2026-12-23.csv.gz \
  docs/census_full_2026-12-25.csv.gz \
  --out docs/census_drift_2026-12-23_to_25.json
```

## Methodology Notes & Caveats

- **`remoteHostsAvailable` is `false` for this pair** because `census_full_2026-12-23.csv.gz` did not record per-server `remote_hosts`. Starting with `census_full_2026-12-25.csv.gz`, future diffs will track silent remote endpoint host migrations per server.
- **Keyword upper bounds:** `unflaggedSecretEnvServers` (`554`) is an unreviewed keyword match that includes file-path/config names such as `google_application_credentials` (`55` servers) and `teams_token_file` (`4`). Likewise, `allow_secrets` appears in `topUnflaggedQueryNames` (`1` server) and is a boolean flag rather than a credential.
- **OCI vs npm/PyPI pinning:** `@sha256:` digest pinning applies directly to OCI image references (`31 / 3,014 = 1.03%`). npm and PyPI packages use version pins / registry lockfiles rather than OCI `@sha256:` syntax, so they are intentionally omitted from the headline digest-pinning rate.
- **Non-atomic crawl:** Each full census took ~18.5 minutes over public pagination; a small number of publishes or deletions occurring mid-crawl may shift snapshot boundaries.
- **Parser note:** The `2026-12-25` run started before the `registry_census.py` hardening commit (exact `github.com` host suffix check, `ws://` scheme check, `parse_qs` query decoding, strict 64-hex `@sha256:` validation, and CSV formula neutralization); future runs will use those stricter checks.
