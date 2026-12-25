# 3-Point Longitudinal Official MCP Registry Drift (2026-12-23 → 2026-12-25)

Comparison of three exhaustive, error-free crawls of `https://registry.modelcontextprotocol.io/v0.1/servers` spanning **31.3 hours** (`3,147` pages total, zero errors), produced with [`scripts/registry_census.py`](../scripts/registry_census.py) and [`scripts/diff_censuses.py`](../scripts/diff_censuses.py):

- **Baseline (`2026-12-23`):** `2026-12-23T23:11:18Z` → `23:29:55Z` · `1,040` pages (`exhausted`) · **`103,983`** unique latest servers · [`census_full_2026-12-23_summary.json`](census_full_2026-12-23_summary.json) · [`census_full_2026-12-23.csv.gz`](census_full_2026-12-23.csv.gz)
- **Snapshot `25a` (`2026-12-25T00:11Z`):** `2026-12-25T00:11:17Z` → `00:29:38Z` · `1,052` pages (`exhausted`) · **`105,145`** unique latest servers · [`census_full_2026-12-25_summary.json`](census_full_2026-12-25_summary.json) · [`census_full_2026-12-25.csv.gz`](census_full_2026-12-25.csv.gz)
- **Snapshot `25b` (`2026-12-25T06:26Z`):** `2026-12-25T06:26:53Z` → `06:45:46Z` · `1,055` pages (`exhausted`) · **`105,422`** unique latest servers · [`census_full_2026-12-25b_summary.json`](census_full_2026-12-25b_summary.json) · [`census_full_2026-12-25b.csv.gz`](census_full_2026-12-25b.csv.gz)
- **Diff JSONs:** [`census_drift_2026-12-23_to_25.json`](census_drift_2026-12-23_to_25.json) (`25h` pair) · [`census_drift_2026-12-25a_to_25b.json`](census_drift_2026-12-25a_to_25b.json) (`6.3h` pair, **`remoteHostsAvailable: true`**)

## Summary Table

| Metric | `2026-12-23` | `2026-12-25a` (`00:11Z`) | `2026-12-25b` (`06:26Z`) | `25a → 25b` Delta |
|---|---:|---:|---:|---:|
| Unique servers (`latest`) | `103,983` | `105,145` | `105,422` | **`+277`** (`+284` / `-7`) |
| Common servers (version bumps) | — | `103,860` (`1,743`) | `105,138` (`481`) | `481` bumps |
| Servers with remote endpoints | `75,198` | `76,169` | `76,393` | `+224` |
| Servers with local packages | `34,605` | `34,834` | `34,908` | `+74` |
| Servers missing `repository.url` | `41,857` (`40.25%`) | `42,614` (`40.53%`) | `42,766` (`40.57%`) | `+152` |
| Legacy `sse` servers | `1,157` | `1,157` | `1,157` | `0` |
| Plaintext non-localhost `http://`/`ws://` | `0` | `0` | `0` | `0` |
| Embedded userinfo in remote URL | `0` | `0` | `0` | `0` |
| Unflagged credential headers (`isSecret != true`) | `425` | `355` | `355` | `0` (`0` fixes, `0` new)\* |
| Unflagged credential env vars (keyword upper bound) | `553` | `554` | `555` | `+1` |
| Unflagged credential query params | `17` | `17` | `17` | `0` |
| OCI refs pinned (`@sha256:`) | `29 / 2,990` (`0.97%`) | `31 / 3,014` (`1.03%`) | `31 / 3,025` (`1.02%`) | `0` pinned / `+11` refs |
| OCI pinned excl. `io.github.CloudCorpRecords` (`1,047`) | `29 / 1,943` (`1.49%`) | `31 / 1,967` (`1.58%`) | `31 / 1,978` (`1.57%`) | `0` pinned / `+11` refs |
| Common servers changing `remote_hosts` | n/a | n/a | **`14`** (`10` added, `4` modified) | tracked |

## First `remote_hosts` Migration Tracking (`25a → 25b`, 6.3 Hours)

Because both `2026-12-25a` and `2026-12-25b` record sorted per-server `remote_hosts`, this is the first window capable of measuring silent endpoint changes on existing registry names:

- **`10` servers added a remote host where previously none was listed (`"" → host`):** `ai.luroa/luroa-mcp` (`luroa.ai`), `com.chartforgeai/chartforge` (`chartforgeai.com`), `io.github.Backspace-me/sportscore-mcp` (`mcp.sportscore.com`), `io.github.ImpulseHosting/impulsewatch-mcp` (`mcp.impulsewatch.io`), `io.github.binbin7418-dotcom/emailcheck-diagnose` (`emailcheck-api.pages.dev`), `io.github.binbin7418-dotcom/page2md-mcp` (`page2md-api.pages.dev`), `io.github.cnohall/emptyinbox` (`emptyinbox.me`), `io.github.cyanheads/dwd-weather-mcp-server` (`dwd-weather.caseyjhand.com`), `io.github.cyanheads/satellite-imagery-mcp-server` (`satellite-imagery.caseyjhand.com`), and `io.github.riv-lc/areacode-mcp` (`mcp.areacode.fyi`).
- **`3` servers shifted between subdomain and apex host:** `com.litmiq/litmiq` (`mcp.litmiq.com → litmiq.com`), `com.sugaree/cache` (`sugaree.com → api.sugaree.com`), and `io.github.goldmarklabs/crispparse` (`api.crispparse.com → crispparse.com`).
- **`1` server added a second distinct remote host:** `io.github.95xp4qk8y5-code/axivault-mcp-toolkit` (`x402.0xyyf.com → switch402.fly.dev|x402.0xyyf.com`).

These observations represent public registry metadata updates only (not evidence of compromise); for example, `io.github.goldmarklabs/crispparse-mcp` was removed in the same window as `crispparse` shifted from `api.crispparse.com` to `crispparse.com`. They demonstrate why clients pinning only server names miss endpoint-level host changes that `mcp-diff diff` flags via `MCP-DIFF-001`.

## Other `25a → 25b` Highlights

- **Zero remediation across existing servers:** `0` existing servers fixed unflagged credential headers (`authorization`: 319, `x-api-key`: 27, `cloudinary-api-key`: 5), and `0` existing servers migrated OCI image refs to `@sha256:` digests. All `11` new OCI refs used mutable tags.
- **Top bulk namespaces added (`284` total):** `io.github.pipeworx-io` (`+13`), `io.github.surendranb` (`+12`), `io.github.WYRE-AI` (`+9`), `io.github.mrfentmen` (`+9`), `io.github.benthepythondev00` (`+5`), `io.github.iix-ai` (`+4`).
- **Top remote hosts among newly added servers:** `mcp.apify.com` (`18`), `gateway.pipeworx.io` (`13`), `connect.repository.business` (`2`), `www.kreydlabs.com` (`2`), `api-oiyo.861106.workers.dev` (`2`), `api.oiyo.net` (`2`).
- **Removals (`7`):** `com.adityaarsharma.audit/sitewalk`, `com.jeyaya/botverse`, `com.zhiyuanv/aigccheck`, `dev.workers.perpgap.perp-gap-api/perp-gap`, `io.github.goldmarklabs/crispparse-mcp`, `io.leadsail.api/store-audit`, `net.turingcorp.mcp/decider` (`0` had unflagged secret headers).
- **Prior `2026-12-23 → 25a` attribution retained in full in** [`registry-drift-24h-2026-12.md`](registry-drift-24h-2026-12.md) (notably the `-70` drop in unflagged headers driven by the `74` `com.clauxel.*` deletions, and `+2` pinned OCI refs from `io.github.jmrplens/arcane-mcp`).
- **\*`isSecret` upper-bound caveat (now measured live across all 355 servers, `0` errors — [`header_355_breakdown_2026-12-25.json`](header_355_breakdown_2026-12-25.json)):** The three snapshots above checked top-level `headers[].isSecret` only. Re-querying all `355` flagged servers on `2026-12-25T19:38Z` with referenced-variable checking showed **`133/355` (`37.5%`)** legitimately nest `"isSecret": true` inside `headers[].variables.{key}` (e.g., `dev.e2a/mcp-server`, `ai.bowmark/bowmark`, `ai.beliefstate/investor-research`), leaving **`222/355` (`62.5%`) genuinely unflagged** everywhere (e.g., `ai.packmind/mcp-server`, `com.pentest-tools/mcp-server`). Both `scripts/registry_census.py` and Go `internal/snapshot` (`72e66d4`) now honor referenced `variables.*.isSecret`.

## Reproduce

```bash
python3 scripts/diff_censuses.py \
  docs/census_full_2026-12-25.csv.gz \
  docs/census_full_2026-12-25b.csv.gz \
  --out docs/census_drift_2026-12-25a_to_25b.json

python3 scripts/build_census_site.py \
  --base-json docs/census_full_2026-12-23_summary.json \
  --prev-json docs/census_full_2026-12-25_summary.json \
  --full-json docs/census_full_2026-12-25b_summary.json \
  --drift-base-json docs/census_drift_2026-12-23_to_25.json \
  --drift-json docs/census_drift_2026-12-25a_to_25b.json \
  --csv-gz docs/census_full_2026-12-25b.csv.gz \
  --slice-json docs/census_2026-12-23_summary.json \
  --site-dir docs/site
```
