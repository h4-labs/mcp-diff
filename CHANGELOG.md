# Changelog

All notable changes to `mcp-diff` are documented here.

## [Unreleased]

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
