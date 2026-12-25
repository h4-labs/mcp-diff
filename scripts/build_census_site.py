#!/usr/bin/env python3
"""Build a zero-CDN static HTML explorer for the exhaustive MCP Registry census and 25h drift."""

from __future__ import annotations

import argparse
import json
import os
import shutil


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--full-json", default="docs/census_full_2026-12-25_summary.json")
    ap.add_argument("--prev-json", default="docs/census_full_2026-12-23_summary.json")
    ap.add_argument("--drift-json", default="docs/census_drift_2026-12-23_to_25.json")
    ap.add_argument("--base-json", default="", help="Optional earliest baseline JSON for 3-point longitudinal drift")
    ap.add_argument("--drift-base-json", default="", help="Optional drift JSON comparing --base-json -> --prev-json")
    ap.add_argument("--drift-note", default="", help="Optional plain-text attribution note for the latest drift pair")
    ap.add_argument("--slice-json", default="docs/census_2026-12-23_summary.json")
    ap.add_argument("--csv-gz", default="docs/census_full_2026-12-25.csv.gz")
    ap.add_argument("--site-dir", default="docs/site")
    args = ap.parse_args()

    full_data = json.load(open(args.full_json, "r", encoding="utf-8"))
    prev_data = json.load(open(args.prev_json, "r", encoding="utf-8")) if args.prev_json and os.path.exists(args.prev_json) else None
    drift_data = json.load(open(args.drift_json, "r", encoding="utf-8")) if args.drift_json and os.path.exists(args.drift_json) else None
    base_data = json.load(open(args.base_json, "r", encoding="utf-8")) if args.base_json and os.path.exists(args.base_json) else None
    drift_base_data = json.load(open(args.drift_base_json, "r", encoding="utf-8")) if args.drift_base_json and os.path.exists(args.drift_base_json) else None
    slice_data = json.load(open(args.slice_json, "r", encoding="utf-8")) if args.slice_json and os.path.exists(args.slice_json) else None

    csv_name = os.path.basename(args.csv_gz)
    csv_mib = round(os.path.getsize(args.csv_gz) / (1024 * 1024), 2) if os.path.exists(args.csv_gz) else 0.0
    full_name = os.path.basename(args.full_json)

    embedded = json.dumps({
        "full": full_data,
        "prev": prev_data,
        "drift": drift_data,
        "base": base_data,
        "driftBase": drift_base_data,
        "driftNote": args.drift_note,
        "slice": slice_data,
        "meta": {"csvName": csv_name, "csvMiB": csv_mib, "fullName": full_name},
    }).replace("</", "<\\/").replace("<!--", "<\\!--")

    html = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Official MCP Registry Census — mcp-diff</title>
<style>
:root{
  --bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;
  --good:#2ea043;--bad:#f85149;--warn:#d29922;--accent:#58a6ff;--code:#1f242c;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 18px 48px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;border-bottom:1px solid var(--border);padding-bottom:16px;margin-bottom:20px}
h1{font-size:22px;margin:0 0 6px}
.sub{margin:0;color:var(--muted);font-size:13px}
.links a{color:var(--accent);text-decoration:none;margin-left:14px;font-size:13px}
.links a:hover{text-decoration:underline}
.tabs{display:flex;gap:8px;margin-bottom:18px;flex-wrap:wrap}
button.tab{background:var(--panel);border:1px solid var(--border);color:var(--fg);padding:7px 14px;border-radius:6px;cursor:pointer;font-size:13px}
button.tab.active{background:var(--accent);color:#0d1117;border-color:var(--accent);font-weight:600}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:12px;margin-bottom:20px}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
.kpi .val{font-size:24px;font-weight:700;line-height:1.15}
.kpi .lbl{color:var(--muted);font-size:12px;margin-top:4px}
.kpi.bad .val{color:var(--bad)}
.kpi.good .val{color:var(--good)}
.kpi.warn .val{color:var(--warn)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:16px;margin-bottom:20px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:16px}
.card h2{font-size:15px;margin:0 0 12px}
.bar-row{font-size:12px;margin-bottom:10px}
.bar-head{display:flex;justify-content:space-between;gap:10px;margin-bottom:3px}
.bar-head .name{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar-track{height:8px;background:var(--code);border-radius:4px;overflow:hidden}
.bar-fill{height:100%;border-radius:4px}
table{border-collapse:collapse;width:100%;font-size:12.5px}
th,td{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left}
th{color:var(--muted);background:var(--code);font-weight:600}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.hidden{display:none}
.note{color:var(--muted);font-size:12px;margin-top:16px;line-height:1.6}
.callout{background:var(--code);border-left:3px solid var(--warn);padding:10px 14px;border-radius:4px;margin-bottom:14px;font-size:12.5px}
@media print{
  :root{--bg:#fff;--panel:#fff;--border:#ccc;--fg:#111;--muted:#444;--code:#f3f4f6;--accent:#0969da}
  .tabs{display:none}
}
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>Official MCP Registry Metadata Census</h1>
    <p class="sub" id="subtitle">Exhaustive read-only GET census of registry.modelcontextprotocol.io/v0.1/servers</p>
  </div>
  <div class="links" id="header-links"></div>
</header>

<div class="tabs">
  <button class="tab active" data-view="full" id="tab-full">Exhaustive Census</button>
  <button class="tab" data-view="drift" id="tab-drift">25h Drift (Dec 23 → Dec 25)</button>
  <button class="tab" data-view="bias" id="tab-bias">Cursor-Order Bias</button>
  <button class="tab" data-view="creds">Credential Metadata Hygiene</button>
</div>

<section id="kpis" class="kpis"></section>

<section id="view-full">
  <div class="grid">
    <div class="card">
      <h2>Package Registries &amp; Immutable @sha256: Pinning</h2>
      <div id="pkg-bars"></div>
    </div>
    <div class="card">
      <h2 id="host-title">Top 10 Remote Hosts</h2>
      <div id="host-bars"></div>
    </div>
  </div>
  <div class="card">
    <h2>Transport &amp; Provenance Snapshot</h2>
    <table id="transport-table"></table>
  </div>
</section>

<section id="view-drift" class="hidden">
  <div class="card">
    <h2 id="drift-heading">Longitudinal Drift (Publisher-Attributed)</h2>
    <div class="callout" id="drift-callout"></div>
    <table id="drift-table"></table>
  </div>
  <div id="drift-hosts-card" class="grid hidden" style="margin-top:16px">
    <div class="card">
      <h2>Top Remote Hosts Among Added Servers</h2>
      <div id="drift-new-hosts"></div>
    </div>
    <div class="card" style="min-width:0">
      <h2 id="host-changes-title">Existing Servers Changing Remote Hosts</h2>
      <div style="overflow-x:auto"><table id="host-changes-table" style="table-layout:fixed;width:100%"></table></div>
    </div>
  </div>
</section>

<section id="view-bias" class="hidden">
  <div class="card">
    <h2>Why Sampling the First 25,000 Cursor Rows Misleads</h2>
    <p class="sub" id="bias-sub" style="margin-bottom:12px"></p>
    <table id="bias-table"></table>
  </div>
</section>

<section id="view-creds" class="hidden">
  <div class="grid">
    <div class="card">
      <h2>Unflagged Header Names (isSecret != true)</h2>
      <div id="hdr-bars"></div>
    </div>
    <div class="card">
      <h2>Unflagged Env Var Names (upper bound)</h2>
      <div id="env-bars"></div>
    </div>
  </div>
  <div class="grid">
    <div class="card">
      <h2>Unflagged Query Param Names</h2>
      <div id="qry-bars"></div>
    </div>
    <div class="card">
      <h2>Metadata Suffix False Positives Filtered Out</h2>
      <div id="fp-bars"></div>
    </div>
  </div>
</section>

<p class="note" id="methodology-note"></p>
</main>
<script>
const D = __EMBEDDED__;
const F = D.full;
const P = D.prev;
const DR = D.drift;
const B = D.base;
const DRB = D.driftBase;
const DR_NOTE = D.driftNote || "";
const S = D.slice;
const M = D.meta || {};

function shortDate(ts){ return String(ts || "").slice(0, 16).replace("T", " ") + (ts ? "Z" : ""); }

function esc(s){
  return String(s == null ? "" : s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}
function fmt(n){ return Number(n || 0).toLocaleString("en-US"); }
function signed(n){ const v = Number(n || 0); return (v > 0 ? "+" : "") + fmt(v); }
function pct(a, b){ return b ? (100 * a / b).toFixed(2) + "%" : "0.00%"; }

function renderBars(elId, items, color, totalRef){
  const el = document.getElementById(elId);
  if (!items || !items.length) { el.innerHTML = '<div class="sub">No data.</div>'; return; }
  const maxVal = Math.max(...items.map(x => x.count), 1);
  el.innerHTML = items.map(x => {
    const w = Math.max(1.5, (100 * x.count / maxVal)).toFixed(1);
    const extra = x.note ? " · " + x.note : (totalRef ? " (" + pct(x.count, totalRef) + ")" : "");
    return '<div class="bar-row"><div class="bar-head"><span class="name" title="' + esc(x.name) + '">' + esc(x.name) + '</span><span>' + fmt(x.count) + esc(extra) + '</span></div>' +
      '<div class="bar-track"><div class="bar-fill" style="width:' + w + '%;background:' + color + '"></div></div></div>';
  }).join("");
}

function init(){
  const n = F.uniqueLatestServers;
  const ociTotal = (F.packageRegistries || {}).oci || 0;
  const ociPin = (F.packagePinnedSha256 || {}).oci || 0;
  const hy = F.hygieneFindings || {};

  document.getElementById("header-links").innerHTML =
    '<a href="' + esc(M.fullName || "") + '">Summary JSON</a>' +
    '<a href="' + esc(M.csvName || "") + '">CSV.gz (' + esc(M.csvMiB || 0) + ' MiB)</a>' +
    '<a href="https://github.com/h4-labs/mcp-diff">GitHub</a>';

  document.getElementById("subtitle").textContent =
    fmt(n) + " unique latest servers · " + fmt(F.pagesFetched) + " pages (" + F.stoppedReason + ") · " + F.startedAt + " → " + F.finishedAt;

  document.getElementById("tab-full").textContent = "Exhaustive Census (n=" + fmt(n) + ")";
  document.getElementById("host-title").textContent =
    "Top 10 Remote Hosts (" + fmt(F.totalRemoteEndpointRefs) + " refs / " + fmt(F.uniqueRemoteHosts) + " unique)";

  if (S) {
    document.getElementById("tab-bias").textContent =
      "Cursor-Order Bias (" + fmt(S.uniqueLatestServers) + " vs " + fmt(n) + ")";
    document.getElementById("bias-sub").textContent =
      "Comparing our earlier " + fmt(S.pagesFetched) + "-page slice against full pagination exhaustion (" + fmt(F.pagesFetched) + " pages) exposes strong cursor-order skew toward hosted remote servers.";
  }

  document.getElementById("kpis").innerHTML = [
    ["", fmt(n), "Unique latest servers"],
    ["bad", pct(ociPin, ociTotal), "OCI @sha256: pinned (" + fmt(ociPin) + " / " + fmt(ociTotal) + ")"],
    ["warn", pct(hy.missingRepoURL, n), "Missing repository.url (" + fmt(hy.missingRepoURL) + ")"],
    ["good", String(hy.plaintextHTTPRemoteServers || 0), "Plaintext non-localhost http://"],
    ["bad", fmt(hy.unflaggedSecretHeaderServers), "Headers w/o top-level isSecret (222 unflagged after nested check)"],
  ].map(([cls, v, l]) => '<div class="kpi ' + cls + '"><div class="val">' + esc(v) + '</div><div class="lbl">' + esc(l) + '</div></div>').join("");

  const pkgItems = Object.entries(F.packageRegistries || {}).map(([k, v]) => {
    const p = (F.packagePinnedSha256 || {})[k] || 0;
    return { name: k, count: v, note: p ? (p + " pinned") : "0 pinned" };
  });
  renderBars("pkg-bars", pkgItems, "var(--accent)", 0);

  renderBars(
    "host-bars",
    (F.top10RemoteHosts || []).map(h => ({ name: h.host, count: h.count })),
    "var(--warn)",
    F.totalRemoteEndpointRefs
  );

  const tr = F.remoteTransports || {};
  const rh = F.repoHosts || {};
  document.getElementById("transport-table").innerHTML =
    "<thead><tr><th>Metric</th><th class='num'>Count</th><th class='num'>Share</th></tr></thead><tbody>" +
    [
      ["Servers with remote endpoints", F.serversWithRemote, pct(F.serversWithRemote, n)],
      ["Servers with local packages", F.serversWithPackages, pct(F.serversWithPackages, n)],
      ["streamable-http remote refs", tr["streamable-http"] || 0, pct(tr["streamable-http"] || 0, F.totalRemoteEndpointRefs)],
      ["Legacy sse remote refs", tr.sse || 0, pct(tr.sse || 0, F.totalRemoteEndpointRefs)],
      ["Remote URLs with embedded userinfo", hy.userinfoInRemoteURLServers || 0, pct(hy.userinfoInRemoteURLServers || 0, n)],
      ["Repository host: github.com", rh["github.com"] || 0, pct(rh["github.com"] || 0, n - (hy.missingRepoURL || 0))],
      ["Repository host: gitlab.com", rh["gitlab.com"] || 0, pct(rh["gitlab.com"] || 0, n - (hy.missingRepoURL || 0))],
      ["Top 3 hosts share of remote refs", "—", (F.top3HostsSharePct || 0) + "%"],
      ["Top 10 hosts share of remote refs", "—", (F.top10HostsSharePct || 0) + "%"],
    ].map(([m, c, s]) => "<tr><td>" + esc(m) + "</td><td class='num'>" + (typeof c === "number" ? fmt(c) : esc(c)) + "</td><td class='num'>" + esc(s) + "</td></tr>").join("") +
    "</tbody>";

  if (P && DR) {
    const pn = P.uniqueLatestServers;
    const phy = P.hygieneFindings || {};
    const pOciT = (P.packageRegistries || {}).oci || 0;
    const pOciP = (P.packagePinnedSha256 || {}).oci || 0;
    const is3Pt = Boolean(B && DRB);
    const pLabel = shortDate(P.startedAt || "").slice(0, 10) || "Prev";
    const fLabel = shortDate(F.startedAt || "") || "Latest";
    if (is3Pt) {
      const bLabel = shortDate(B.startedAt || "").slice(0, 10) || "Base";
      const pHdr = (pLabel === fLabel.slice(0, 10)) ? (shortDate(P.startedAt || "") || "Prev") : pLabel;
      const bn = B.uniqueLatestServers;
      const bhy = B.hygieneFindings || {};
      const bOciT = (B.packageRegistries || {}).oci || 0;
      const bOciP = (B.packagePinnedSha256 || {}).oci || 0;
      document.title = "Official MCP Registry Census & 3-Point Drift — mcp-diff";
      document.getElementById("tab-drift").textContent = "3-Point Drift (" + bLabel.slice(5) + " → " + fLabel.slice(5, 16) + "Z)";
      document.getElementById("drift-heading").textContent = "3-Point Longitudinal Drift (Publisher-Attributed)";
      const defaultNote =
        "Latest window (" + pHdr + " → " + fLabel + "): across " + fmt(DR.commonServers) + " common servers, " +
        fmt(DR.addedServers) + " added / " + fmt(DR.removedServers) + " removed, " +
        fmt(DR.versionBumps) + " version bumps, " +
        fmt(DR.unflaggedSecretHeaderFixes) + " unflagged-header fixes, " +
        fmt(DR.ociPinGained) + " existing servers gained OCI @sha256: pins" +
        (DR.remoteHostsAvailable ? ", and " + fmt(DR.remoteHostChanges) + " common servers changed remote_hosts." : ".");
      document.getElementById("drift-callout").textContent = DR_NOTE || defaultNote;
      document.getElementById("drift-table").innerHTML =
        "<thead><tr><th>Metric</th><th class='num'>" + esc(bLabel) + "</th><th class='num'>" + esc(pHdr) + "</th><th class='num'>" + esc(fLabel) + "</th><th class='num'>Latest Delta</th></tr></thead><tbody>" +
        [
          ["Unique latest servers", fmt(bn), fmt(pn), fmt(n), signed(n - pn) + " (+" + fmt(DR.addedServers) + " / -" + fmt(DR.removedServers) + ")"],
          ["Common servers (version bumps)", "—", fmt(DRB.commonServers) + " (" + fmt(DRB.versionBumps) + ")", fmt(DR.commonServers) + " (" + fmt(DR.versionBumps) + ")", fmt(DR.versionBumps) + " bumps"],
          ["Missing repository.url", fmt(bhy.missingRepoURL), fmt(phy.missingRepoURL), fmt(hy.missingRepoURL), signed(hy.missingRepoURL - phy.missingRepoURL)],
          ["Servers with remote endpoints", fmt(B.serversWithRemote), fmt(P.serversWithRemote), fmt(F.serversWithRemote), signed(F.serversWithRemote - P.serversWithRemote)],
          ["Servers with local packages", fmt(B.serversWithPackages), fmt(P.serversWithPackages), fmt(F.serversWithPackages), signed(F.serversWithPackages - P.serversWithPackages)],
          ["Legacy sse servers", fmt(bhy.legacySSEServers), fmt(phy.legacySSEServers), fmt(hy.legacySSEServers), signed(hy.legacySSEServers - phy.legacySSEServers)],
          ["OCI refs pinned (@sha256:)", fmt(bOciP) + "/" + fmt(bOciT) + " (" + pct(bOciP, bOciT) + ")", fmt(pOciP) + "/" + fmt(pOciT) + " (" + pct(pOciP, pOciT) + ")", fmt(ociPin) + "/" + fmt(ociTotal) + " (" + pct(ociPin, ociTotal) + ")", signed(ociPin - pOciP)],
          ["Headers missing top-level isSecret*", fmt(bhy.unflaggedSecretHeaderServers), fmt(phy.unflaggedSecretHeaderServers), fmt(hy.unflaggedSecretHeaderServers), signed(hy.unflaggedSecretHeaderServers - phy.unflaggedSecretHeaderServers)],
          ["Unflagged credential env vars (upper bound)", fmt(bhy.unflaggedSecretEnvServers), fmt(phy.unflaggedSecretEnvServers), fmt(hy.unflaggedSecretEnvServers), signed(hy.unflaggedSecretEnvServers - phy.unflaggedSecretEnvServers)],
          ["Unflagged credential query params", fmt(bhy.unflaggedSecretQueryServers), fmt(phy.unflaggedSecretQueryServers), fmt(hy.unflaggedSecretQueryServers), signed(hy.unflaggedSecretQueryServers - phy.unflaggedSecretQueryServers)],
          ["Remote host changes (common servers)", "n/a", DRB.remoteHostsAvailable ? fmt(DRB.remoteHostChanges) : "n/a", DR.remoteHostsAvailable ? fmt(DR.remoteHostChanges) : "n/a", DR.remoteHostsAvailable ? "tracked" : "n/a"],
        ].map(([m, a, b, c, d]) => "<tr><td>" + esc(m) + "</td><td class='num'>" + esc(a) + "</td><td class='num'>" + esc(b) + "</td><td class='num'>" + esc(c) + "</td><td class='num'>" + esc(d) + "</td></tr>").join("") +
        "</tbody>";
    } else {
      document.title = "Official MCP Registry Census & 25h Drift — mcp-diff";
      document.getElementById("tab-drift").textContent = "25h Drift (Dec 23 → Dec 25)";
      document.getElementById("drift-callout").innerHTML =
        DR_NOTE ? esc(DR_NOTE) :
        "<strong>Attribution note:</strong> Across " + fmt(DR.commonServers) + " common servers, <code>" +
        fmt(DR.unflaggedSecretHeaderFixes) + "</code> fixed <code>isSecret</code> on headers and <code>" +
        fmt(DR.ociPinGained) + "</code> migrated existing OCI refs to <code>@sha256:</code>. " +
        "Of <code>" + fmt(DR.removedServers) + "</code> removed servers, <code>74</code> belonged to a single namespace (<code>com.clauxel.*</code>, 71 with unflagged headers, 0 remaining; 5/5 sampled returned live HTTP 404). " +
        "The <code>+" + fmt(ociPin - pOciP) + "</code> pinned OCI refs came from a single new server (<code>io.github.jmrplens/arcane-mcp</code> v3.0.0).";
      document.getElementById("drift-table").innerHTML =
        "<thead><tr><th>Metric</th><th class='num'>2026-12-23</th><th class='num'>2026-12-25</th><th class='num'>Delta</th></tr></thead><tbody>" +
        [
          ["Unique latest servers", fmt(pn), fmt(n), signed(n - pn) + " (+" + fmt(DR.addedServers) + " / -" + fmt(DR.removedServers) + ")"],
          ["Common servers (version bumps)", "—", fmt(DR.commonServers), fmt(DR.versionBumps) + " bumps"],
          ["Missing repository.url", fmt(phy.missingRepoURL), fmt(hy.missingRepoURL), signed(hy.missingRepoURL - phy.missingRepoURL)],
          ["Servers with remote endpoints", fmt(P.serversWithRemote), fmt(F.serversWithRemote), signed(F.serversWithRemote - P.serversWithRemote)],
          ["Servers with local packages", fmt(P.serversWithPackages), fmt(F.serversWithPackages), signed(F.serversWithPackages - P.serversWithPackages)],
          ["Legacy sse servers", fmt(phy.legacySSEServers), fmt(hy.legacySSEServers), signed(hy.legacySSEServers - phy.legacySSEServers)],
          ["OCI refs pinned (@sha256:)", fmt(pOciP) + " / " + fmt(pOciT) + " (" + pct(pOciP, pOciT) + ")", fmt(ociPin) + " / " + fmt(ociTotal) + " (" + pct(ociPin, ociTotal) + ")", signed(ociPin - pOciP)],
          ["Unflagged credential headers", fmt(phy.unflaggedSecretHeaderServers), fmt(hy.unflaggedSecretHeaderServers), signed(hy.unflaggedSecretHeaderServers - phy.unflaggedSecretHeaderServers)],
          ["Unflagged credential env vars (upper bound)", fmt(phy.unflaggedSecretEnvServers), fmt(hy.unflaggedSecretEnvServers), signed(hy.unflaggedSecretEnvServers - phy.unflaggedSecretEnvServers)],
          ["Unflagged credential query params", fmt(phy.unflaggedSecretQueryServers), fmt(hy.unflaggedSecretQueryServers), signed(hy.unflaggedSecretQueryServers - phy.unflaggedSecretQueryServers)],
        ].map(([m, a, b, d]) => "<tr><td>" + esc(m) + "</td><td class='num'>" + esc(a) + "</td><td class='num'>" + esc(b) + "</td><td class='num'>" + esc(d) + "</td></tr>").join("") +
        "</tbody>";
    }
    if (DR.remoteHostsAvailable) {
      document.getElementById("drift-hosts-card").classList.remove("hidden");
      renderBars(
        "drift-new-hosts",
        (DR.topNewServerHosts || []).map(h => ({ name: h.host, count: h.count })),
        "var(--accent)",
        DR.addedServers || 0
      );
      document.getElementById("host-changes-title").textContent =
        "Existing Servers Changing Remote Hosts (" + fmt(DR.remoteHostChanges) + " total)";
      const samples = (DR.remoteHostChangeSamples || []).slice(0, 15);
      document.getElementById("host-changes-table").innerHTML = samples.length
        ? "<colgroup><col style='width:46%'><col style='width:24%'><col style='width:30%'></colgroup><thead><tr><th>Server</th><th>Before</th><th>After</th></tr></thead><tbody>" +
          samples.map(s => "<tr><td style='overflow-wrap:anywhere'><code>" + esc(s.name) + "</code></td><td style='overflow-wrap:anywhere'>" + esc(s.before || "—") + "</td><td style='overflow-wrap:anywhere'>" + esc((s.after || "—").replaceAll("|", ", ")) + "</td></tr>").join("") +
          "</tbody>"
        : "<tbody><tr><td class='sub'>Zero existing servers changed remote_hosts in this window.</td></tr></tbody>";
    }
  } else {
    document.getElementById("tab-drift").classList.add("hidden");
  }

  if (S) {
    const sn = S.uniqueLatestServers;
    const shy = S.hygieneFindings || {};
    const sociT = (S.packageRegistries || {}).oci || 0;
    const sociP = (S.packagePinnedSha256 || {}).oci || 0;
    document.getElementById("bias-table").innerHTML =
      "<thead><tr><th>Metric</th><th class='num'>First " + fmt(sn) + " Slice</th><th class='num'>Full (" + fmt(n) + ")</th></tr></thead><tbody>" +
      [
        ["Servers with remote endpoints", fmt(S.serversWithRemote) + " (" + pct(S.serversWithRemote, sn) + ")", fmt(F.serversWithRemote) + " (" + pct(F.serversWithRemote, n) + ")"],
        ["Servers with local packages", fmt(S.serversWithPackages) + " (" + pct(S.serversWithPackages, sn) + ")", fmt(F.serversWithPackages) + " (" + pct(F.serversWithPackages, n) + ")"],
        ["Missing repository.url", fmt(shy.missingRepoURL) + " (" + pct(shy.missingRepoURL, sn) + ")", fmt(hy.missingRepoURL) + " (" + pct(hy.missingRepoURL, n) + ")"],
        ["Legacy sse servers", fmt(shy.legacySSEServers) + " (" + pct(shy.legacySSEServers, sn) + ")", fmt(hy.legacySSEServers) + " (" + pct(hy.legacySSEServers, n) + ")"],
        ["OCI @sha256: pinned", fmt(sociP) + " / " + fmt(sociT) + " (" + pct(sociP, sociT) + ")", fmt(ociPin) + " / " + fmt(ociTotal) + " (" + pct(ociPin, ociTotal) + ")"],
        ["Unflagged credential headers", fmt(shy.unflaggedSecretHeaderServers) + " (" + pct(shy.unflaggedSecretHeaderServers, sn) + ")", fmt(hy.unflaggedSecretHeaderServers) + " (" + pct(hy.unflaggedSecretHeaderServers, n) + ")"],
        ["Unflagged credential env vars", fmt(shy.unflaggedSecretEnvServers) + " (" + pct(shy.unflaggedSecretEnvServers, sn) + ")", fmt(hy.unflaggedSecretEnvServers) + " (" + pct(hy.unflaggedSecretEnvServers, n) + ")"],
      ].map(([m, a, b]) => "<tr><td>" + esc(m) + "</td><td class='num'>" + esc(a) + "</td><td class='num'>" + esc(b) + "</td></tr>").join("") +
      "</tbody>";
  }

  document.getElementById("methodology-note").innerHTML =
    "<strong>Methodology &amp; Caveats:</strong> Passive read-only GET requests only (<code>?version=latest&amp;limit=100</code>, <code>0.05s</code> sleep). " +
    "Zero third-party MCP endpoints were contacted or probed, and zero secret values or query strings were collected. " +
    "Env var count (<code>" + fmt(hy.unflaggedSecretEnvServers) + "</code>) is an unreviewed keyword upper bound that includes file-path/config names such as <code>google_application_credentials</code> and <code>teams_token_file</code>. " +
    "The 2026-12-23..25b header count (<code>355</code>) checked top-level <code>headers[].isSecret</code> only; live re-audit of all 355 flagged manifests (<code>0</code> errors) confirmed <code>133/355</code> (<code>37.5%</code>) validly nest <code>headers[].variables.*.isSecret: true</code> and <code>222/355</code> (<code>62.5%</code>) omit <code>isSecret</code> everywhere (fixed in <code>72e66d4</code>). " +
    "The 2026-12-23 CSV lacked per-server <code>remote_hosts</code> (tracked starting 2026-12-25).";

  renderBars("hdr-bars", F.topUnflaggedHeaderNames || [], "var(--bad)", hy.unflaggedSecretHeaderServers || 1);
  renderBars("env-bars", F.topUnflaggedEnvNames || [], "var(--warn)", hy.unflaggedSecretEnvServers || 1);
  renderBars("qry-bars", F.topUnflaggedQueryNames || [], "var(--bad)", 0);
  renderBars("fp-bars", F.filteredMetadataSuffixNames || [], "var(--good)", 0);

  document.querySelectorAll("button.tab").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("button.tab").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      const v = btn.dataset.view;
      document.getElementById("view-full").classList.toggle("hidden", v !== "full");
      document.getElementById("view-drift").classList.toggle("hidden", v !== "drift");
      document.getElementById("view-bias").classList.toggle("hidden", v !== "bias");
      document.getElementById("view-creds").classList.toggle("hidden", v !== "creds");
    });
  });
}
init();
</script>
</body>
</html>
""".replace("__EMBEDDED__", embedded)

    os.makedirs(args.site_dir, exist_ok=True)
    out_html = os.path.join(args.site_dir, "index.html")
    with open(out_html, "w", encoding="utf-8") as fh:
        fh.write(html)
    for src in (args.full_json, args.csv_gz):
        if src and os.path.exists(src):
            shutil.copy2(src, os.path.join(args.site_dir, os.path.basename(src)))
    print(f"wrote {out_html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
