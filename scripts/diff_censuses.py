#!/usr/bin/env python3
"""Compare two anonymized MCP Registry census CSV (.csv or .csv.gz) snapshots.

Reports longitudinal shifts across runs: added/removed servers, remote host
changes, transport downgrades (streamable-http -> sse), OCI digest pin changes,
and repository provenance additions/removals. Zero network access.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import sys
from collections import Counter


def open_csv(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", newline="")
    return open(path, "r", encoding="utf-8", newline="")


def load_census(path: str) -> dict[str, dict[str, str]]:
    rows: dict[str, dict[str, str]] = {}
    with open_csv(path) as fh:
        for row in csv.DictReader(fh):
            name = (row.get("name") or "").strip()
            if name:
                rows[name] = row
    return rows


def to_int(val: str | None) -> int:
    try:
        return int(val or "0")
    except ValueError:
        return 0


def diff_censuses(before: dict[str, dict[str, str]], after: dict[str, dict[str, str]]) -> dict:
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
    secret_header_added = 0
    secret_header_fixed = 0
    new_hosts = Counter()

    for name in added:
        h = (after[name].get("remote_hosts") or after[name].get("remote_host") or "").strip()
        if h:
            new_hosts[h] += 1

    for name in common:
        b = before[name]
        a = after[name]
        if (b.get("version") or "") != (a.get("version") or ""):
            version_bumps += 1
        bh = (b.get("remote_hosts") or b.get("remote_host") or "").strip()
        ah = (a.get("remote_hosts") or a.get("remote_host") or "").strip()
        if bh != ah and bh and ah:
            host_changes.append({"name": name, "before": bh, "after": ah})
        b_repo = to_int(b.get("has_repo_url"))
        a_repo = to_int(a.get("has_repo_url"))
        if not b_repo and a_repo:
            repo_added += 1
        elif b_repo and not a_repo:
            repo_removed += 1
        b_sse = to_int(b.get("has_sse"))
        a_sse = to_int(a.get("has_sse"))
        if not b_sse and a_sse:
            sse_added += 1
        elif b_sse and not a_sse:
            sse_removed += 1
        b_pin = to_int(b.get("oci_pinned"))
        a_pin = to_int(a.get("oci_pinned"))
        if a_pin > b_pin:
            oci_pinned_gained += 1
        elif a_pin < b_pin:
            oci_pinned_lost += 1
        b_sh = to_int(b.get("unflagged_secret_headers"))
        a_sh = to_int(a.get("unflagged_secret_headers"))
        if a_sh > b_sh:
            secret_header_added += 1
        elif a_sh < b_sh:
            secret_header_fixed += 1

    return {
        "beforeCount": len(before),
        "afterCount": len(after),
        "addedServers": len(added),
        "removedServers": len(removed),
        "commonServers": len(common),
        "versionBumps": version_bumps,
        "remoteHostChanges": len(host_changes),
        "remoteHostChangeSamples": host_changes[:25],
        "repoProvenanceAdded": repo_added,
        "repoProvenanceRemoved": repo_removed,
        "legacySSEAdded": sse_added,
        "legacySSERemoved": sse_removed,
        "ociPinGained": oci_pinned_gained,
        "ociPinLost": oci_pinned_lost,
        "unflaggedSecretHeaderRegressions": secret_header_added,
        "unflaggedSecretHeaderFixes": secret_header_fixed,
        "topNewServerHosts": [{"host": h, "count": c} for h, c in new_hosts.most_common(10)],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("before", help="Earlier census CSV (.csv or .csv.gz)")
    ap.add_argument("after", help="Later census CSV (.csv or .csv.gz)")
    ap.add_argument("--out", help="Write JSON summary to path (default: stdout)")
    args = ap.parse_args()

    res = diff_censuses(load_census(args.before), load_census(args.after))
    text = json.dumps(res, indent=2) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
