# mcp-diff

[![CI](https://github.com/h4-labs/mcp-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/h4-labs/mcp-diff/actions/workflows/ci.yml)

Compares two Model Context Protocol (MCP) JSON snapshots offline — registry manifests, local client configs, or `tools/list` schemas — and reports security drift without printing raw secret values.

## What It Detects

| Rule | Severity | Description |
|---|---|---|
| `MCP-DIFF-001` | `HIGH` | Remote MCP endpoint or local server URL added or silently changed |
| `MCP-DIFF-002` | `HIGH` | Transport downgraded (`streamable-http` → `sse`) or scheme downgraded (`https://` → `http://`) |
| `MCP-DIFF-003` | `HIGH` | New credential-like header, query param, or env var declared without `isSecret: true` |
| `MCP-DIFF-004` | `MEDIUM` | Immutable `@sha256:` package pin removed or new unpinned OCI image added |
| `MCP-DIFF-005` | `HIGH` / `CRITICAL` | Tool definition/schema digest changed (potential rug pull); `CRITICAL` when prompt-override or exfiltration indicators are introduced |
| `MCP-DIFF-006` | `MEDIUM` / `HIGH` | Local `stdio` MCP server command/arguments added or changed (`HIGH` on shell wrappers, `curl\|sh`, `NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`) |
| `MCP-DIFF-007` | `LOW` | Source repository provenance URL changed or removed |
| `MCP-DIFF-008` | `MEDIUM` / `HIGH` | New env var key added to local MCP server (`HIGH` for `NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONSTARTUP`, `PYTHONPATH`, `NODE_TLS_REJECT_UNAUTHORIZED`, `SSL_CERT_FILE`) |
| `MCP-DIFF-009` | `LOW` / `MEDIUM` | MCP tool added (`MEDIUM`) or removed (`LOW`) in `tools/list` snapshots |
| `MCP-DIFF-010` | `MEDIUM` | Remote MCP header definition added relative to baseline (`CWE-522`, names only; never leaks values) |

## Supported Formats (Auto-Detected)

1. **Official MCP Registry snapshots** (`{"servers": [{"server": {...}}]}` or flat array)
2. **Local client configs** (`{"mcpServers": {...}}` and OpenCode `{"mcp": {...}}`)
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

# Compare two snapshots and gate CI on HIGH/CRITICAL drift
mcp-diff diff --format markdown before.json after.json
mcp-diff diff --format sarif --out mcp-diff.sarif --fail-on high before.json after.json
```

## GitHub Actions

```yaml
- uses: actions/checkout@v4
- uses: h4-labs/mcp-diff@v0.3.1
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

- [Interactive MCP Registry Census Explorer](https://h4-labs.github.io/mcp-diff/) · [Exhaustive Official MCP Registry Census (2026-12-23, **103,983** servers)](docs/registry-census-full-2026-12.md) — paginated to exhaustion (`1,040` pages, zero errors), [summary JSON](docs/census_full_2026-12-23_summary.json), [anonymized CSV (`.csv.gz`, 1.2 MiB)](docs/census_full_2026-12-23.csv.gz). Key finding: only **29 / 2,990 (`0.97%`)** OCI images pin `@sha256:`, **0** `npm`/`pypi` packages pin `@sha256:`, **0** remote endpoints use plaintext non-localhost `http://`, and **425** servers declare credential headers without `isSecret: true`. Earlier [25k slice](docs/registry-census-2026-12.md) retained to document cursor-order bias.

## Limitations

- Prompt-injection detection (`MCP-DIFF-005`) uses deterministic phrase matching and will miss novel or obfuscated social engineering phrasing.
- `mcp-diff` compares snapshots offline; it does not contact remote MCP servers directly.

## License

MIT — see [LICENSE](LICENSE).
