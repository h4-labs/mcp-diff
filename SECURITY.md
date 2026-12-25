# Security Policy

## Reporting a Vulnerability

To report a vulnerability in `mcp-diff`, use GitHub Private Vulnerability Reporting on `h4-labs/mcp-diff`. Do not open public issues with exploit payloads or private credentials.

## Supported Versions

Security fixes target the latest minor release and `main`.

## Design Boundaries

- `mcp-diff` parses snapshots offline with a `32 MiB` file cap and never connects to remote MCP endpoints.
- Credential-like header, query parameter, and env var findings report key names only — never raw secret values.
- `scripts/registry_census.py` performs passive read-only `GET` requests against the official MCP Registry API without recording query strings, headers, or secrets.
