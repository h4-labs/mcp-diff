# mcp-diff

[![CI](https://github.com/h4-labs/mcp-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/mcp-diff/actions/workflows/ci.yml)

Compares two Model Context Protocol (MCP) JSON snapshots offline (`mcp-diff diff`) or audits a single snapshot directly (`mcp-diff audit`) — registry manifests, local client configs, or `tools/list` schemas — without printing raw secret values.

## What It Detects

### Single-Snapshot Audit (`mcp-diff audit`)

| Rule | Severity | Description |
|---|---|---|
| `MCP-AUDIT-001` | `HIGH` | Plaintext non-localhost `http://` or `ws://` remote MCP endpoint |
| `MCP-AUDIT-002` | `HIGH` | Embedded URL userinfo (`scheme://user:pass@host`) |
| `MCP-AUDIT-003` | `HIGH` | Credential-like header, query param, or env var without `isSecret: true` |
| `MCP-AUDIT-004` | `MEDIUM` | Unpinned OCI image (missing `@sha256:`) or mutable `npx`/`uvx` invocation |
| `MCP-AUDIT-005` | `MEDIUM` | Deprecated legacy `sse` transport instead of `streamable-http` |
| `MCP-AUDIT-006` | `HIGH` | Risky shell/runtime execution or high-risk env key (`NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`, `LD_PRELOAD`, etc.) |
| `MCP-AUDIT-007` | `CRITICAL` | Tool description matching prompt-override/exfiltration indicators or hidden/bidi/tag-plane Unicode smuggling (emoji-safe on ZWJ/VS-16/RGI flags; decodes printable Tag-plane ASCII) |
| `MCP-AUDIT-008` | `LOW` | Official MCP Registry manifest missing `repository.url` provenance |
| `MCP-AUDIT-009` | `HIGH` / `CRITICAL` | SSRF, cloud IMDS (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`, alternate-base/IPv4-mapped encodings), dangerous scheme (`file://`, `gopher://`, `dict://`, etc.), or internal/loopback host in registry endpoints (`CWE-918`) |

### Two-Snapshot Drift (`mcp-diff diff`)

| Rule | Severity | Description |
|---|---|---|
| `MCP-DIFF-001` | `HIGH` | Remote MCP endpoint or local server URL added or silently changed |
| `MCP-DIFF-002` | `HIGH` | Transport downgraded (`streamable-http` → `sse`) or scheme downgraded (`https://` → `http://`) |
| `MCP-DIFF-003` | `HIGH` | New credential-like header, query param, or env var declared without `isSecret: true` |
| `MCP-DIFF-004` | `MEDIUM` | Immutable `@sha256:` package pin removed or new unpinned OCI image added |
| `MCP-DIFF-005` | `HIGH` / `CRITICAL` | Tool definition/schema digest changed (potential rug pull); `CRITICAL` when prompt-override, exfiltration indicators, or hidden/bidi/variation-selector/tag-plane Unicode are introduced (emoji-safe on ZWJ/VS-16/RGI flags; decodes printable Tag-plane ASCII) |
| `MCP-DIFF-006` | `MEDIUM` / `HIGH` | Local `stdio` MCP server command/arguments added or changed (`HIGH` on shell wrappers, `curl\|sh`, `NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`) |
| `MCP-DIFF-007` | `LOW` | Source repository provenance URL changed or removed |
| `MCP-DIFF-008` | `MEDIUM` / `HIGH` | New env var key added to local MCP server (`HIGH` for 31 runtime/hijack keys including `NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONSTARTUP`, `PYTHONPATH`, `NODE_TLS_REJECT_UNAUTHORIZED`, `SSL_CERT_FILE`, `UV_EXTRA_INDEX_URL`, `GIT_SSH_COMMAND`, `HF_ENDPOINT`, etc.) |
| `MCP-DIFF-009` | `LOW` / `MEDIUM` | MCP tool added (`MEDIUM`) or removed (`LOW`) in `tools/list` snapshots |
| `MCP-DIFF-010` | `MEDIUM` | Remote MCP header definition or local `headers` key added relative to baseline (`CWE-522`, names only; never leaks values) |
| `MCP-DIFF-011` | `HIGH` / `CRITICAL` | Added or changed MCP endpoint targeting cloud IMDS, alternate-encoded non-public IP, dangerous URL scheme, or registry loopback/private host (`CWE-918`) |

## Supported Formats (Auto-Detected)

1. **Official MCP Registry snapshots** (`{"servers": [{"server": {...}}]}` or flat array)
2. **Local client configs** (`{"mcpServers": {...}}`, VS Code `{"servers": {...}}` object map, Claude Code `{"projects": {"<path>": {"mcpServers": {...}}}}`, OpenCode `{"mcp": {...}}` with string/array `command` and `env`/`environment`, Zed `settings.json` `{"context_servers": {...}}` including nested `command: {"path","args","env"}`, Windsurf/Gemini CLI `serverUrl`/`httpUrl`/`endpoint`/`http_headers` aliases, and OpenAI Codex CLI `config.toml` `[mcp_servers.<name>]` with zero external dependencies)
3. **`tools/list` snapshots** (`{"tools": [{"name", "description", "inputSchema"}]}`) with canonical key-order-independent SHA-256 hashing

## Install

```bash
# Homebrew (macOS / Linux)
brew tap h4-labs/tap
brew install mcp-diff

# Scoop (Windows)
scoop bucket add h4-labs https://github.com/h4-labs/scoop-bucket
scoop install h4-labs/mcp-diff

# Go
go install github.com/h4-labs/mcp-diff/cmd/mcp-diff@latest
```

## Quick Start

```bash
# Offline synthetic demo
mcp-diff demo

# Audit a single config, registry manifest, or tools/list snapshot
mcp-diff audit ~/.cursor/mcp.json
mcp-diff audit --format sarif --out mcp-audit.sarif --fail-on high snapshot.json

# Compare two snapshots and gate CI on HIGH/CRITICAL drift
mcp-diff diff --format markdown before.json after.json
mcp-diff diff --format sarif --out mcp-diff.sarif --fail-on high before.json after.json
```

## GitHub Actions

```yaml
- uses: actions/checkout@v4
- uses: h4-labs/mcp-diff@v0.5.0
  with:
    before: "snapshots/baseline.json"
    after: "snapshots/current.json"
    format: sarif
    output: mcp-diff.sarif
    fail-on: high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: mcp-diff.sarif
```

## Research

- [Interactive MCP Registry Census Explorer](https://h4-labs.github.io/mcp-diff/) · [Exhaustive Official MCP Registry Census (2026-12-23, **103,983** servers)](docs/registry-census-full-2026-12.md) · [25-Hour Drift (2026-12-23 → 2026-12-25a, **105,145**)](docs/registry-drift-24h-2026-12.md) · [3-Point Drift (**103,983 → 105,145 → 105,422** over 31.3h)](docs/registry-drift-3point-2026-12.md) — paginated to exhaustion (`1,040 → 1,052 → 1,055` pages, zero errors), [summary JSONs](docs/census_full_2026-12-25b_summary.json), [header `isSecret` breakdown JSON](docs/header_355_breakdown_2026-12-25.json), [anonymized CSVs (`.csv.gz`)](docs/census_full_2026-12-25b.csv.gz), longitudinal comparator [`scripts/diff_censuses.py`](scripts/diff_censuses.py), and CI template [`examples/mcp-security-ci.yml`](examples/mcp-security-ci.yml). Key findings: **`31 / 3,025` (`1.02%`)** OCI refs pin `@sha256:` (`1.57%` excl. `io.github.CloudCorpRecords`), **`0`** plaintext non-localhost `http://`/`ws://` endpoints, **`222`** genuinely unflagged credential headers (`133/355` = `37.5%` validly nested `headers[].variables.*.isSecret: true`; `107/355` under `ai.smithery/`; fixed in `72e66d4`), `0` existing-server header/OCI fixes across both windows (the earlier `-70` drop from `425 → 355` came from `com.clauxel.*` deletions), and **`14` common servers changed `remote_hosts`** during the 6.3h `25a → 25b` window (`10` added a remote host, `3` shifted subdomain/apex, `1` added a second host). Earlier [25k slice](docs/registry-census-2026-12.md) retained to document cursor-order bias.

## Limitations

- Prompt-injection detection (`MCP-DIFF-005`) uses deterministic phrase matching and will miss novel or obfuscated social engineering phrasing.
- `mcp-diff` compares snapshots offline; it does not contact remote MCP servers directly.

## License

MIT — see [LICENSE](LICENSE).
