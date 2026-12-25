#!/usr/bin/env python3
"""Offline unit tests for scripts/diff_censuses.py (stdlib unittest, zero network)."""

from __future__ import annotations

import csv
import gzip
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import diff_censuses  # noqa: E402

COLS = [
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


def _write_csv(path: str, cols: list[str], rows: list[dict]) -> None:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "wt", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow(r)


class DiffCensusesTest(unittest.TestCase):
    def test_host_changes_fixes_and_new_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1 = os.path.join(td, "a.csv.gz")
            p2 = os.path.join(td, "b.csv.gz")
            _write_csv(p1, COLS, [
                {
                    "name": "io.example/srv1", "version": "1.0.0", "has_repo": 1, "repo_host": "github.com",
                    "remote_count": 1, "remote_hosts": "old.example.com", "transports": "sse",
                    "has_legacy_sse": 1, "has_plaintext_http": 0, "has_userinfo": 0,
                    "unflagged_secret_hdr_cnt": 1, "unflagged_secret_env_cnt": 0, "unflagged_secret_query_cnt": 0,
                    "pkg_count": 1, "oci_count": 1, "oci_pinned_cnt": 0,
                },
                {
                    "name": "io.example/gone", "version": "0.1.0", "has_repo": 0, "repo_host": "none",
                    "remote_count": 0, "remote_hosts": "", "transports": "",
                    "has_legacy_sse": 0, "has_plaintext_http": 0, "has_userinfo": 0,
                    "unflagged_secret_hdr_cnt": 0, "unflagged_secret_env_cnt": 0, "unflagged_secret_query_cnt": 0,
                    "pkg_count": 0, "oci_count": 0, "oci_pinned_cnt": 0,
                },
            ])
            _write_csv(p2, COLS, [
                {
                    "name": "io.example/srv1", "version": "1.1.0", "has_repo": 1, "repo_host": "github.com",
                    "remote_count": 1, "remote_hosts": "new.example.com", "transports": "streamable-http",
                    "has_legacy_sse": 0, "has_plaintext_http": 0, "has_userinfo": 0,
                    "unflagged_secret_hdr_cnt": 0, "unflagged_secret_env_cnt": 0, "unflagged_secret_query_cnt": 0,
                    "pkg_count": 1, "oci_count": 1, "oci_pinned_cnt": 1,
                },
                {
                    "name": "io.example/added", "version": "2.0.0", "has_repo": 1, "repo_host": "github.com",
                    "remote_count": 2, "remote_hosts": "a.example|b.example", "transports": "streamable-http",
                    "has_legacy_sse": 0, "has_plaintext_http": 0, "has_userinfo": 0,
                    "unflagged_secret_hdr_cnt": 0, "unflagged_secret_env_cnt": 1, "unflagged_secret_query_cnt": 0,
                    "pkg_count": 0, "oci_count": 0, "oci_pinned_cnt": 0,
                },
            ])
            b, bcols = diff_censuses.load_census(p1)
            a, acols = diff_censuses.load_census(p2)
            has_hosts = ("remote_hosts" in bcols) and ("remote_hosts" in acols)
            res = diff_censuses.diff_censuses(b, a, has_hosts)
            self.assertTrue(res["remoteHostsAvailable"])
            self.assertEqual(res["addedServers"], 1)
            self.assertEqual(res["removedServers"], 1)
            self.assertEqual(res["commonServers"], 1)
            self.assertEqual(res["versionBumps"], 1)
            self.assertEqual(res["remoteHostChanges"], 1)
            self.assertEqual(res["legacySSERemoved"], 1)
            self.assertEqual(res["ociPinGained"], 1)
            self.assertEqual(res["unflaggedSecretHeaderFixes"], 1)
            self.assertEqual(len(res["topNewServerHosts"]), 2)

    def test_missing_required_column_raises(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = os.path.join(td, "bad.csv")
            _write_csv(bad, ["name", "version"], [{"name": "x", "version": "1"}])
            with self.assertRaises(ValueError):
                diff_censuses.load_census(bad)

    def test_no_remote_hosts_column_disables_host_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            slim_cols = [c for c in COLS if c != "remote_hosts"]
            p = os.path.join(td, "s.csv")
            _write_csv(p, slim_cols, [{
                "name": "io.example/s", "version": "1.0.0", "has_repo": 1, "repo_host": "github.com",
                "remote_count": 0, "transports": "", "has_legacy_sse": 0, "has_plaintext_http": 0,
                "has_userinfo": 0, "unflagged_secret_hdr_cnt": 0, "unflagged_secret_env_cnt": 0,
                "unflagged_secret_query_cnt": 0, "pkg_count": 0, "oci_count": 0, "oci_pinned_cnt": 0,
            }])
            b, bcols = diff_censuses.load_census(p)
            res = diff_censuses.diff_censuses(b, b, "remote_hosts" in bcols)
            self.assertFalse(res["remoteHostsAvailable"])
            self.assertIsNone(res["remoteHostChanges"])


if __name__ == "__main__":
    unittest.main()
