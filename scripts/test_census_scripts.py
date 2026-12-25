#!/usr/bin/env python3
"""Unit tests for registry_census.py and diff_censuses.py."""

from __future__ import annotations

import csv
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import diff_censuses  # noqa: E402
import registry_census  # noqa: E402


FIELDS = [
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


class CensusScriptsTest(unittest.TestCase):
    def _write_csv(self, path: str, rows: list[dict], fields: list[str] = FIELDS) -> None:
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            w.writerows(rows)

    def test_diff_detects_every_drift_counter(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            b = os.path.join(td, "b.csv")
            a = os.path.join(td, "a.csv")
            self._write_csv(b, [
                {
                    "name": "io.example/a", "version": "1.0.0", "has_repo": 1, "repo_host": "github.com",
                    "remote_count": 1, "remote_hosts": "old.example", "transports": "streamable-http",
                    "has_legacy_sse": 0, "has_plaintext_http": 0, "has_userinfo": 0,
                    "unflagged_secret_hdr_cnt": 0, "unflagged_secret_env_cnt": 1, "unflagged_secret_query_cnt": 0,
                    "pkg_count": 1, "oci_count": 1, "oci_pinned_cnt": 1,
                },
                {
                    "name": "io.example/removed", "version": "0.1.0", "has_repo": 0, "repo_host": "none",
                    "remote_count": 0, "remote_hosts": "", "transports": "",
                    "has_legacy_sse": 0, "has_plaintext_http": 0, "has_userinfo": 0,
                    "unflagged_secret_hdr_cnt": 0, "unflagged_secret_env_cnt": 0, "unflagged_secret_query_cnt": 0,
                    "pkg_count": 0, "oci_count": 0, "oci_pinned_cnt": 0,
                },
            ])
            self._write_csv(a, [
                {
                    "name": "io.example/a", "version": "1.0.1", "has_repo": 0, "repo_host": "none",
                    "remote_count": 1, "remote_hosts": "new.example", "transports": "sse",
                    "has_legacy_sse": 1, "has_plaintext_http": 0, "has_userinfo": 0,
                    "unflagged_secret_hdr_cnt": 1, "unflagged_secret_env_cnt": 0, "unflagged_secret_query_cnt": 1,
                    "pkg_count": 1, "oci_count": 1, "oci_pinned_cnt": 0,
                },
                {
                    "name": "io.example/added", "version": "2.0.0", "has_repo": 1, "repo_host": "github.com",
                    "remote_count": 1, "remote_hosts": "added.example", "transports": "streamable-http",
                    "has_legacy_sse": 0, "has_plaintext_http": 0, "has_userinfo": 0,
                    "unflagged_secret_hdr_cnt": 0, "unflagged_secret_env_cnt": 0, "unflagged_secret_query_cnt": 0,
                    "pkg_count": 0, "oci_count": 0, "oci_pinned_cnt": 0,
                },
            ])
            before, bc = diff_censuses.load_census(b)
            after, ac = diff_censuses.load_census(a)
            res = diff_censuses.diff_censuses(before, after, ("remote_hosts" in bc and "remote_hosts" in ac))
            self.assertEqual(res["addedServers"], 1)
            self.assertEqual(res["removedServers"], 1)
            self.assertEqual(res["versionBumps"], 1)
            self.assertEqual(res["remoteHostChanges"], 1)
            self.assertEqual(res["repoProvenanceRemoved"], 1)
            self.assertEqual(res["legacySSEAdded"], 1)
            self.assertEqual(res["ociPinLost"], 1)
            self.assertEqual(res["ociUnpinnedAdded"], 1)
            self.assertEqual(res["unflaggedSecretHeaderRegressions"], 1)
            self.assertEqual(res["unflaggedSecretEnvFixes"], 1)
            self.assertEqual(res["unflaggedSecretQueryRegressions"], 1)
            self.assertEqual(res["topNewServerHosts"], [{"host": "added.example", "count": 1}])

    def test_missing_required_column_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = os.path.join(td, "bad.csv")
            self._write_csv(bad, [{"name": "x", "version": "1"}], fields=["name", "version"])
            with self.assertRaises(ValueError):
                diff_censuses.load_census(bad)

    def test_is_secret_like_filters_metadata_suffixes(self) -> None:
        self.assertFalse(registry_census.is_secret_like("docspace_oauth_auth_token_ttl"))
        self.assertTrue(registry_census.is_secret_like("authorization"))

    def test_is_kv_secret_flagged_checks_referenced_variables(self) -> None:
        # Top-level flag
        self.assertTrue(registry_census.is_kv_secret_flagged({"name": "Authorization", "isSecret": True}))
        # Nested variable referenced in value template (e.g., e2a / bowmark / beliefstate)
        self.assertTrue(registry_census.is_kv_secret_flagged({
            "name": "Authorization",
            "value": "Bearer {api_key}",
            "variables": {"api_key": {"isSecret": True}},
        }))
        # Missing variables block (e.g., packmind)
        self.assertFalse(registry_census.is_kv_secret_flagged({
            "name": "Authorization",
            "value": "Bearer {packmind_mcp_token}",
        }))
        # Unreferenced decoy variable must NOT suppress finding
        self.assertFalse(registry_census.is_kv_secret_flagged({
            "name": "Authorization",
            "value": "Bearer {api_key}",
            "variables": {"unrelated": {"isSecret": True}},
        }))
        # Variable explicitly marked false
        self.assertFalse(registry_census.is_kv_secret_flagged({
            "name": "Authorization",
            "value": "Bearer {tok}",
            "variables": {"tok": {"isSecret": False}},
        }))


if __name__ == "__main__":
    unittest.main()
