#!/usr/bin/env python3
"""Read-only, aggregate metadata census of the official MCP Registry API.

Collects only public registry manifest metadata via GET requests.
Never contacts third-party MCP endpoints and never records secret values
or full query strings (only parameter/header/env key names and counts).
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import os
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


def is_secret_like(name: str) -> bool:
    low = (name or "").lower()
    return any(k in low for k in SECRET_KEYWORDS)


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
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as exc:
            status = getattr(exc, "code", None)
            if status in (429, 500, 502, 503, 504) or status is None:
                if attempt == 4:
                    raise
                time.sleep(delay)
                delay = min(delay * 2, 16.0)
                continue
            raise
    raise RuntimeError("unreachable")


def run_census(max_servers: int, limit: int, sleep_s: float, timeout: int) -> dict:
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

    for srv in seen.values():
        repo_url = ((srv.get("repository") or {}).get("url") or "").strip()
        if not repo_url:
            servers_missing_repo += 1
        else:
            try:
                rh = (urllib.parse.urlparse(repo_url).hostname or "").lower()
                if "github.com" in rh:
                    repo_hosts["github.com"] += 1
                elif "gitlab.com" in rh:
                    repo_hosts["gitlab.com"] += 1
                elif "bitbucket.org" in rh:
                    repo_hosts["bitbucket.org"] += 1
                elif rh:
                    repo_hosts["other"] += 1
                else:
                    repo_hosts["invalid"] += 1
            except ValueError:
                repo_hosts["invalid"] += 1

        remotes = srv.get("remotes") or []
        if remotes:
            servers_with_remote += 1
        has_hdr = False
        has_qry = False
        has_sse = False
        has_http = False
        has_userinfo = False
        for r in remotes:
            if not isinstance(r, dict):
                continue
            rtype = (r.get("type") or "unknown").strip().lower()
            transports[rtype] += 1
            if rtype == "sse":
                has_sse = True
            rurl = (r.get("url") or "").strip()
            if rurl:
                try:
                    pu = urllib.parse.urlparse(rurl)
                    host = (pu.hostname or "").lower()
                    if host:
                        remote_hosts[host] += 1
                    if pu.scheme.lower() == "http" and host not in ("localhost", "127.0.0.1", "::1"):
                        has_http = True
                    if pu.username or pu.password:
                        has_userinfo = True
                    if pu.query:
                        for kv in pu.query.split("&"):
                            k = kv.split("=", 1)[0].strip()
                            if k and is_secret_like(k):
                                has_qry = True
                                query_secret_names[k.lower()] += 1
                except ValueError:
                    pass
            for h in (r.get("headers") or []):
                if not isinstance(h, dict):
                    continue
                hname = (h.get("name") or "").strip()
                if hname and is_secret_like(hname) and not h.get("isSecret", False):
                    has_hdr = True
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
        for p in pkgs:
            if not isinstance(p, dict):
                continue
            rt = (p.get("registryType") or "unknown").strip().lower()
            ident = (p.get("identifier") or "").strip()
            ver = (p.get("version") or "").strip()
            pkg_registries[rt] += 1
            pinned = ("@sha256:" in ident) or ("sha256:" in ver)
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
                if ename and is_secret_like(ename) and not ev.get("isSecret", False):
                    has_env = True
                    env_secret_names[ename.lower()] += 1
        if has_env:
            servers_unflagged_env += 1
        if has_unpin_oci:
            servers_unpinned_oci += 1
        if has_unpin_npm:
            servers_unpinned_npm += 1
        if has_unpin_pypi:
            servers_unpinned_pypi += 1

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
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-servers", type=int, default=20000, help="0 means paginate until exhausted")
    ap.add_argument("--limit", type=int, default=100)
    ap.add_argument("--sleep", type=float, default=0.05)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    summary = run_census(args.max_servers, args.limit, args.sleep, args.timeout)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
