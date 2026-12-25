#!/usr/bin/env python3
"""Read-only, aggregate metadata census of the official MCP Registry API.

Collects only public registry manifest metadata via GET requests.
Never contacts third-party MCP endpoints and never records secret values
or full query strings (only parameter/header/env key names and counts).
"""

from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import http.client
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

REGISTRY_URL = "https://registry.modelcontextprotocol.io/v0.1/servers"
SECRET_KEYWORDS = (
    "authorization",
    "token",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "password",
    "passwd",
    "bearer",
    "cookie",
    "credential",
    "x-auth",
)


NON_SECRET_SUFFIXES = (
    "_expires",
    "_expiry",
    "_header",
    "_hint",
    "_label",
    "_ttl",
    "_enabled",
    "_format",
    "_version",
    "-expires",
    "-expiry",
    "-header",
)


def is_secret_like(name: str) -> bool:
    low = (name or "").strip().lower()
    if any(low.endswith(suf) for suf in NON_SECRET_SUFFIXES):
        return False
    return any(k in low for k in SECRET_KEYWORDS)


def _raw_secret_keyword_match(name: str) -> bool:
    low = (name or "").strip().lower()
    return any(k in low for k in SECRET_KEYWORDS)


_VAR_PLACEHOLDER_RE = re.compile(r"\{([^{}]+)\}")


def is_kv_secret_flagged(kv: dict) -> bool:
    """Return True if a Registry KeyValueInput marks its secret at top level or via referenced variable."""
    if kv.get("isSecret") is True:
        return True
    vars_map = kv.get("variables")
    val = kv.get("value")
    if not isinstance(vars_map, dict) or not isinstance(val, str):
        return False
    refs = _VAR_PLACEHOLDER_RE.findall(val)
    return any(
        isinstance(vars_map.get(ref), dict) and vars_map[ref].get("isSecret") is True
        for ref in refs
    )


def fetch_page(cursor: str | None, limit: int, timeout: int) -> dict:
    params = {"version": "latest", "limit": str(limit)}
    if cursor:
        params["cursor"] = cursor
    url = f"{REGISTRY_URL}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "h4-labs-mcp-census/1.0 (+https://github.com/h4-labs/mcp-diff)"},
    )
    delay = 1.0
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, http.client.IncompleteRead, json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
            status = getattr(exc, "code", None)
            if status in (429, 500, 502, 503, 504) or status is None:
                if attempt == 4:
                    raise
                time.sleep(delay)
                delay = min(delay * 2, 16.0)
                continue
            raise
    raise RuntimeError("unreachable")


def run_census(
    max_servers: int,
    limit: int,
    sleep_s: float,
    timeout: int,
    csv_out: str | None = None,
) -> dict:
    started_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    seen: dict[str, dict] = {}
    raw_rows = 0
    pages = 0
    cursor = None
    stopped_reason = "exhausted"
    start_ts = time.monotonic()

    while True:
        payload = fetch_page(cursor, limit, timeout)
        pages += 1
        items = payload.get("servers") or []
        if not items:
            break
        raw_rows += len(items)
        for item in items:
            srv = item.get("server") if isinstance(item, dict) and isinstance(item.get("server"), dict) else item
            if not isinstance(srv, dict):
                continue
            name = (srv.get("name") or "").strip()
            if not name:
                continue
            if name not in seen:
                seen[name] = srv
        meta = payload.get("metadata") or {}
        next_cursor = meta.get("nextCursor")
        if pages % 20 == 0:
            elapsed = time.monotonic() - start_ts
            print(
                f"progress: pages={pages} raw={raw_rows} unique={len(seen)} elapsed={elapsed:.1f}s",
                file=sys.stderr,
                flush=True,
            )
        if max_servers > 0 and len(seen) >= max_servers:
            stopped_reason = f"max_servers={max_servers}"
            break
        if not next_cursor or next_cursor == cursor:
            break
        cursor = next_cursor
        if sleep_s > 0:
            time.sleep(sleep_s)

    finished_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Aggregate statistics (privacy-safe: counts and top hostnames only)
    transports = collections.Counter()
    pkg_registries = collections.Counter()
    pkg_pinned = collections.Counter()
    remote_hosts = collections.Counter()
    repo_hosts = collections.Counter()
    header_secret_names = collections.Counter()
    env_secret_names = collections.Counter()
    query_secret_names = collections.Counter()

    servers_with_remote = 0
    servers_with_pkg = 0
    servers_missing_repo = 0
    servers_unflagged_hdr = 0
    servers_unflagged_env = 0
    servers_unflagged_query = 0
    servers_legacy_sse = 0
    servers_plaintext_http = 0
    servers_userinfo_url = 0
    servers_unpinned_oci = 0
    servers_unpinned_npm = 0
    servers_unpinned_pypi = 0
    filtered_suffix_matches = collections.Counter()
    csv_rows: list[dict] = []

    for srv in seen.values():
        repo_url = ((srv.get("repository") or {}).get("url") or "").strip()
        repo_host_label = "none"
        if not repo_url:
            servers_missing_repo += 1
        else:
            try:
                rh = (urllib.parse.urlparse(repo_url).hostname or "").lower()
                if rh == "github.com" or rh.endswith(".github.com"):
                    repo_hosts["github.com"] += 1
                    repo_host_label = "github.com"
                elif rh == "gitlab.com" or rh.endswith(".gitlab.com"):
                    repo_hosts["gitlab.com"] += 1
                    repo_host_label = "gitlab.com"
                elif rh == "bitbucket.org" or rh.endswith(".bitbucket.org"):
                    repo_hosts["bitbucket.org"] += 1
                    repo_host_label = "bitbucket.org"
                elif rh:
                    repo_hosts["other"] += 1
                    repo_host_label = "other"
                else:
                    repo_hosts["invalid"] += 1
                    repo_host_label = "invalid"
            except ValueError:
                repo_hosts["invalid"] += 1
                repo_host_label = "invalid"

        remotes = srv.get("remotes") or []
        if remotes:
            servers_with_remote += 1
        has_hdr = False
        has_qry = False
        has_sse = False
        has_http = False
        has_userinfo = False
        srv_hdr_cnt = 0
        srv_qry_cnt = 0
        srv_transports = set()
        srv_hosts = set()
        for r in remotes:
            if not isinstance(r, dict):
                continue
            rtype = (r.get("type") or "unknown").strip().lower()
            transports[rtype] += 1
            srv_transports.add(rtype)
            if rtype == "sse":
                has_sse = True
            rurl = (r.get("url") or "").strip()
            if rurl:
                try:
                    pu = urllib.parse.urlparse(rurl)
                    host = (pu.hostname or "").lower()
                    if host:
                        remote_hosts[host] += 1
                        srv_hosts.add(host)
                    if pu.scheme.lower() in ("http", "ws") and host and host not in ("localhost", "127.0.0.1", "::1"):
                        has_http = True
                    if pu.username or pu.password:
                        has_userinfo = True
                    if pu.query:
                        for k in urllib.parse.parse_qs(pu.query, keep_blank_values=True):
                            k = k.strip()
                            if k and _raw_secret_keyword_match(k) and not is_secret_like(k):
                                filtered_suffix_matches[k.lower()] += 1
                            elif k and is_secret_like(k):
                                has_qry = True
                                srv_qry_cnt += 1
                                query_secret_names[k.lower()] += 1
                except ValueError:
                    pass
            for h in (r.get("headers") or []):
                if not isinstance(h, dict):
                    continue
                hname = (h.get("name") or "").strip()
                if hname and not is_kv_secret_flagged(h):
                    if _raw_secret_keyword_match(hname) and not is_secret_like(hname):
                        filtered_suffix_matches[hname.lower()] += 1
                    elif is_secret_like(hname):
                        has_hdr = True
                        srv_hdr_cnt += 1
                        header_secret_names[hname.lower()] += 1
        if has_hdr:
            servers_unflagged_hdr += 1
        if has_qry:
            servers_unflagged_query += 1
        if has_sse:
            servers_legacy_sse += 1
        if has_http:
            servers_plaintext_http += 1
        if has_userinfo:
            servers_userinfo_url += 1

        pkgs = srv.get("packages") or []
        if pkgs:
            servers_with_pkg += 1
        has_env = False
        has_unpin_oci = False
        has_unpin_npm = False
        has_unpin_pypi = False
        srv_env_cnt = 0
        srv_oci_cnt = 0
        srv_oci_pinned = 0
        for p in pkgs:
            if not isinstance(p, dict):
                continue
            rt = (p.get("registryType") or "unknown").strip().lower()
            ident = (p.get("identifier") or "").strip()
            ver = (p.get("version") or "").strip()
            pkg_registries[rt] += 1
            pinned = bool(re.search(r"@sha256:[0-9a-fA-F]{64}(?:[^0-9a-fA-F]|$)", ident) or re.search(r"sha256:[0-9a-fA-F]{64}(?:[^0-9a-fA-F]|$)", ver))
            if rt == "oci":
                srv_oci_cnt += 1
                if pinned:
                    srv_oci_pinned += 1
            if pinned:
                pkg_pinned[rt] += 1
            else:
                if rt == "oci":
                    has_unpin_oci = True
                elif rt == "npm":
                    has_unpin_npm = True
                elif rt == "pypi":
                    has_unpin_pypi = True
            for ev in (p.get("environmentVariables") or []):
                if not isinstance(ev, dict):
                    continue
                ename = (ev.get("name") or "").strip()
                if ename and not is_kv_secret_flagged(ev):
                    if _raw_secret_keyword_match(ename) and not is_secret_like(ename):
                        filtered_suffix_matches[ename.lower()] += 1
                    elif is_secret_like(ename):
                        has_env = True
                        srv_env_cnt += 1
                        env_secret_names[ename.lower()] += 1
        if has_env:
            servers_unflagged_env += 1
        if has_unpin_oci:
            servers_unpinned_oci += 1
        if has_unpin_npm:
            servers_unpinned_npm += 1
        if has_unpin_pypi:
            servers_unpinned_pypi += 1
        if csv_out:
            csv_rows.append(
                {
                    "name": srv.get("name", ""),
                    "version": srv.get("version", ""),
                    "has_repo": 1 if repo_url else 0,
                    "repo_host": repo_host_label,
                    "remote_count": len(remotes),
                    "remote_hosts": "|".join(sorted(srv_hosts)),
                    "transports": "|".join(sorted(srv_transports)),
                    "has_legacy_sse": 1 if has_sse else 0,
                    "has_plaintext_http": 1 if has_http else 0,
                    "has_userinfo": 1 if has_userinfo else 0,
                    "unflagged_secret_hdr_cnt": srv_hdr_cnt,
                    "unflagged_secret_env_cnt": srv_env_cnt,
                    "unflagged_secret_query_cnt": srv_qry_cnt,
                    "pkg_count": len(pkgs),
                    "oci_count": srv_oci_cnt,
                    "oci_pinned_cnt": srv_oci_pinned,
                }
            )

    if csv_out:
        os.makedirs(os.path.dirname(os.path.abspath(csv_out)), exist_ok=True)
        fieldnames = [
            "name",
            "version",
            "has_repo",
            "repo_host",
            "remote_count",
            "remote_hosts",
            "transports",
            "has_legacy_sse",
            "has_plaintext_http",
            "has_userinfo",
            "unflagged_secret_hdr_cnt",
            "unflagged_secret_env_cnt",
            "unflagged_secret_query_cnt",
            "pkg_count",
            "oci_count",
            "oci_pinned_cnt",
        ]
        def safe_csv_cell(v):
            if isinstance(v, str) and v and v[0] in ("=", "+", "-", "@", "\t", "\r"):
                return "'" + v
            return v

        with open(csv_out, "w", newline="", encoding="utf-8") as cf:
            writer = csv.DictWriter(cf, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows({k: safe_csv_cell(v) for k, v in row.items()} for row in csv_rows)

    total = len(seen)
    total_remote_refs = sum(remote_hosts.values())
    top3_refs = sum(c for _, c in remote_hosts.most_common(3))
    top10_refs = sum(c for _, c in remote_hosts.most_common(10))

    return {
        "startedAt": started_at,
        "finishedAt": finished_at,
        "registryURL": REGISTRY_URL,
        "pagesFetched": pages,
        "stoppedReason": stopped_reason,
        "rawManifestRows": raw_rows,
        "uniqueLatestServers": total,
        "serversWithRemote": servers_with_remote,
        "serversWithPackages": servers_with_pkg,
        "serversMissingRepoURL": servers_missing_repo,
        "repoHosts": dict(repo_hosts.most_common()),
        "remoteTransports": dict(transports.most_common()),
        "uniqueRemoteHosts": len(remote_hosts),
        "totalRemoteEndpointRefs": total_remote_refs,
        "top3HostsSharePct": round(100.0 * top3_refs / total_remote_refs, 2) if total_remote_refs else 0.0,
        "top10HostsSharePct": round(100.0 * top10_refs / total_remote_refs, 2) if total_remote_refs else 0.0,
        "top10RemoteHosts": [{"host": h, "count": c} for h, c in remote_hosts.most_common(10)],
        "packageRegistries": dict(pkg_registries.most_common()),
        "packagePinnedSha256": dict(pkg_pinned.most_common()),
        "hygieneFindings": {
            "missingRepoURL": servers_missing_repo,
            "unflaggedSecretHeaderServers": servers_unflagged_hdr,
            "unflaggedSecretEnvServers": servers_unflagged_env,
            "unflaggedSecretQueryServers": servers_unflagged_query,
            "legacySSEServers": servers_legacy_sse,
            "plaintextHTTPRemoteServers": servers_plaintext_http,
            "userinfoInRemoteURLServers": servers_userinfo_url,
            "unpinnedOCIServers": servers_unpinned_oci,
            "unpinnedNpmServers": servers_unpinned_npm,
            "unpinnedPyPIServers": servers_unpinned_pypi,
        },
        "topUnflaggedHeaderNames": [{"name": k, "count": v} for k, v in header_secret_names.most_common(10)],
        "topUnflaggedEnvNames": [{"name": k, "count": v} for k, v in env_secret_names.most_common(10)],
        "topUnflaggedQueryNames": [{"name": k, "count": v} for k, v in query_secret_names.most_common(10)],
        "filteredMetadataSuffixCount": sum(filtered_suffix_matches.values()),
        "filteredMetadataSuffixNames": [{"name": k, "count": v} for k, v in filtered_suffix_matches.most_common(10)],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-servers", type=int, default=20000, help="0 means paginate until exhausted")
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--sleep", type=float, default=0.05)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--out", required=True)
    ap.add_argument("--csv-out", help="Optional anonymized per-server hygiene CSV path")
    args = ap.parse_args()

    summary = run_census(args.max_servers, args.limit, args.sleep, args.timeout, args.csv_out)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
