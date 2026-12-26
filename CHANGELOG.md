# Changelog

All notable changes to `mcp-diff` are documented here.

## [0.5.0] - 2026-12-26

### Added
- **SSRF, Cloud IMDS & Dangerous-Scheme Detection (`MCP-AUDIT-009` / `MCP-DIFF-011`, `CWE-918`):** detects dangerous non-HTTP/WS schemes (`file://`, `gopher://`, `dict://`, `ftp://`, `ldap://`, `php://`, `jar://`, `netdoc://`, `expect://`), cloud metadata hosts (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`, `metadata.azure.internal`, `instance-data`), alternate-encoded IPs (decimal, hex, octal, shorthand, IPv4-mapped IPv6), and loopback/private/CGNAT/site-local hosts in registry manifests while keeping canonical local dev endpoints (`localhost`, `127.0.0.1`, `::1`, RFC 1918) noise-free.
- **Unified Multi-Agent Config Ingestion (zero external dependencies):** added Zed `settings.json` (`context_servers` including nested object `command: {"path","args","env"}`), Windsurf/Gemini CLI field aliases (`serverUrl`, `httpUrl`, `endpoint`, `http_headers`), and pure-Go OpenAI Codex CLI `config.toml` (`[mcp_servers.<name>]`, subtables, inline tables, dotted keys, multiline `args`) — retaining key names only, never raw secret values.
- **Emoji-Safe Hidden-Unicode Inspector & Tag-Plane ASCII Decoder:** zero-alloc pure-ASCII fast path, skips valid RGI subdivision flag sequences, `U+200D` ZWJ emoji joiners, and `U+FE0F` VS-16 selectors (zero false positives on compound/styled emojis), still strips ZWJ/VS-16 during prompt-injection matching, and decodes printable ASCII Tag-plane payloads (`U+E0020..U+E007E`, capped at 160B and secret-scrubbed) into `MCP-AUDIT-007` and `MCP-DIFF-005` details.
- Expanded `mcp-diff demo` to showcase an `io.example/internal-bridge` IMDS drift (`MCP-DIFF-011`) alongside `MCP-DIFF-002`.

### Fixed
- Preserved `U+200D` ZWJ and `U+FE0F` VS-16 in Markdown cell escaping (`internal/report/report.go`) while continuing to strip malicious bidi, zero-width, and tag control characters.

## [0.4.0] - 2026-12-25

### Added
- Single-snapshot `mcp-diff audit` subcommand (`MCP-AUDIT-001..008`) and `mode: audit` support in `action.yml`.
- Exhaustive **103,983-server** official MCP Registry metadata census (`1,040` pages, `18m 37s`, zero errors) with publisher-concentration analysis (`io.github.CloudCorpRecords` skew check), anonymized `.csv.gz`, and live zero-CDN GitHub Pages explorer.
- `scripts/diff_censuses.py` longitudinal snapshot comparator with strict CSV header validation, `scripts/test_census_scripts.py`, and `examples/mcp-security-ci.yml`.
- SARIF `partialFingerprints` and forward-slash URI normalization.

### Fixed
- Fixed silent-zero column name mismatch in `scripts/diff_censuses.py` and added `remote_hosts` to `scripts/registry_census.py` CSV output.
- Added local HTTP `HeaderKeys` drift detection (`MCP-DIFF-010`) and query-parameter secret checks on local `srv.URL` (`MCP-AUDIT-003`).
- Fixed package reference total typo (`37,101` -> `38,101`) in `docs/registry-census-full-2026-12.md`.
- Fixed Markdown report header for single-snapshot `audit` runs (`**Target:**` instead of empty `→`).

## [0.3.1] - 2026-12-22
- Previous tagged release.
