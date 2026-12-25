#!/usr/bin/env python3
"""Compare two anonymized MCP Registry census CSV (.csv or .csv.gz) snapshots.

Validates required CSV headers strictly so schema drift fails loudly instead of
silently reporting zero changes. Zero network access.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import sys
from collections import Counter

REQUIRED_COLUMNS = (
    "name",
    "version",
    "has_repo",
    "has_legacy_sse",
    "unflagged_secret_hdr_cnt",
    "unflagged_secret_env_cnt",
    "unflagged_secret_query_cnt",
    "oci_count",
    "oci_pinned_cnt",
)


def open_csv(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", newline="")
    return open(path, "r", encoding="utf-8", newline="")


def load_census(path: str) -> tuple[dict[str, dict[str, str]], list[str]]:
    rows: dict[str, dict[str, str]] = {}
    with open_csv(path) as fh:
        reader = csv.DictReader(fh)
        cols = list(reader.fieldnames or [])
        missing = [c for c in REQUIRED_COLUMNS if c not in cols]
        if missing:
            raise ValueError(f"{path}: missing required census column(s): {', '.join(missing)}")
        for row in reader:
            name = (row.get("name") or "").strip()
            if name:
                rows[name] = row
    return rows, cols


def to_int(val: str | None) -> int:
    try:
        return int(val or "0")
    except ValueError:
        return 0


def diff_censuses(
    before: dict[str, dict[str, str]],
    after: dict[str, dict[str, str]],
    has_hosts: bool,
) -> dict:
    b_keys = set(before)
    a_keys = set(after)
    added = sorted(a_keys - b_keys)
    removed = sorted(b_keys - a_keys)
    common = sorted(a_keys & b_keys)

    version_bumps = 0
    host_changes: list[dict[str, str]] = []
    repo_added = 0
    repo_removed = 0
    sse_added = 0
    sse_removed = 0
    oci_pinned_gained = 0
    oci_pinned_lost = 0
    oci_unpinned_added = 0
    secret_header_added = 0
    secret_header_fixed = 0
    secret_env_added = 0
    secret_env_fixed = 0
    secret_query_added = 0
    secret_query_fixed = 0
    new_hosts: Counter[str] = Counter()

    if has_hosts:
        for name in added:
            raw_h = (after[name].get("remote_hosts") or "").strip()
            for h in (x for x in raw_h.split("|") if x):
                new_hosts[h] += 1

    for name in common:
        b = before[name]
        a = after[name]
        if (b.get("version") or "") != (a.get("version") or ""):
            version_bumps += 1
        if has_hosts:
            bh = (b.get("remote_hosts") or "").strip()
            ah = (a.get("remote_hosts") or "").strip()
            if bh != ah and (bh or ah):
                host_changes.append({"name": name, "before": bh, "after": ah})
        b_repo = to_int(b.get("has_repo"))
        a_repo = to_int(a.get("has_repo"))
        if not b_repo and a_repo:
            repo_added += 1
        elif b_repo and not a_repo:
            repo_removed += 1
        b_sse = to_int(b.get("has_legacy_sse"))
        a_sse = to_int(a.get("has_legacy_sse"))
        if not b_sse and a_sse:
            sse_added += 1
        elif b_sse and not a_sse:
            sse_removed += 1
        b_pin = to_int(b.get("oci_pinned_cnt"))
        a_pin = to_int(a.get("oci_pinned_cnt"))
        if a_pin > b_pin:
            oci_pinned_gained += 1
        elif a_pin < b_pin:
            oci_pinned_lost += 1
        b_unpin = max(0, to_int(b.get("oci_count")) - b_pin)
        a_unpin = max(0, to_int(a.get("oci_count")) - a_pin)
        if a_unpin > b_unpin:
            oci_unpinned_added += 1
        b_sh = to_int(b.get("unflagged_secret_hdr_cnt"))
        a_sh = to_int(a.get("unflagged_secret_hdr_cnt"))
        if a_sh > b_sh:
            secret_header_added += 1
        elif a_sh < b_sh:
            secret_header_fixed += 1
        b_se = to_int(b.get("unflagged_secret_env_cnt"))
        a_se = to_int(a.get("unflagged_secret_env_cnt"))
        if a_se > b_se:
            secret_env_added += 1
        elif a_se < b_se:
            secret_env_fixed += 1
        b_sq = to_int(b.get("unflagged_secret_query_cnt"))
        a_sq = to_int(a.get("unflagged_secret_query_cnt"))
        if a_sq > b_sq:
            secret_query_added += 1
        elif a_sq < b_sq:
            secret_query_fixed += 1

    return {
        "beforeCount": len(before),
        "afterCount": len(after),
        "remoteHostsAvailable": has_hosts,
        "addedServers": len(added),
        "removedServers": len(removed),
        "commonServers": len(common),
        "versionBumps": version_bumps,
        "remoteHostChanges": len(host_changes) if has_hosts else None,
        "remoteHostChangeSamples": host_changes[:25] if has_hosts else [],
        "repoProvenanceAdded": repo_added,
        "repoProvenanceRemoved": repo_removed,
        "legacySSEAdded": sse_added,
        "legacySSERemoved": sse_removed,
        "ociPinGained": oci_pinned_gained,
        "ociPinLost": oci_pinned_lost,
        "ociUnpinnedAdded": oci_unpinned_added,
        "unflaggedSecretHeaderRegressions": secret_header_added,
        "unflaggedSecretHeaderFixes": secret_header_fixed,
        "unflaggedSecretEnvRegressions": secret_env_added,
        "unflaggedSecretEnvFixes": secret_env_fixed,
        "unflaggedSecretQueryRegressions": secret_query_added,
        "unflaggedSecretQueryFixes": secret_query_fixed,
        "topNewServerHosts": [{"host": h, "count": c} for h, c in new_hosts.most_common(10)] if has_hosts else [],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("before", help="Earlier census CSV (.csv or .csv.gz)")
    ap.add_argument("after", help="Later census CSV (.csv or .csv.gz)")
    ap.add_argument("--out", help="Write JSON summary to path (default: stdout)")
    args = ap.parse_args()

    before, b_cols = load_census(args.before)
    after, a_cols = load_census(args.after)
    has_hosts = ("remote_hosts" in b_cols) and ("remote_hosts" in a_cols)
    res = diff_censuses(before, after, has_hosts)
    text = json.dumps(res, indent=2) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
