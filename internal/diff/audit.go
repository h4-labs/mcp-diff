package diff

import (
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/h4-labs/mcp-diff/internal/snapshot"
)

// Audit inspects a single MCP snapshot (registry manifest, local client config,
// or tools/list response) without requiring a baseline file.
func Audit(snap *snapshot.Snapshot) *DiffReport {
	rep := &DiffReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		AfterSource: snap.Source,
		Format:      snap.Format,
		Findings:    []Finding{},
	}

	for _, name := range sortedKeys(snap.Servers) {
		srv := snap.Servers[name]
		if snap.Format == snapshot.FormatRegistry && strings.TrimSpace(srv.RepositoryURL) == "" {
			rep.add(Finding{
				RuleID:   "MCP-AUDIT-008",
				CWE:      "CWE-345",
				Severity: "LOW",
				Target:   name,
				Title:    "MCP Registry Server Missing repository.url",
				Detail:   "registry manifest omits source repository provenance link",
			})
		}
		for _, r := range srv.Remotes {
			auditRemoteURL(rep, name, r.URL, r.Type, false)
			if len(r.InsecureHeaders) > 0 {
				rep.add(Finding{
					RuleID:   "MCP-AUDIT-003",
					CWE:      "CWE-522",
					Severity: "HIGH",
					Target:   name,
					Title:    "Remote Credential Header Without isSecret: true",
					Detail:   "headers: " + strings.Join(r.InsecureHeaders, ", "),
					After:    r.URL,
				})
			}
			if len(r.InsecureQuery) > 0 {
				rep.add(Finding{
					RuleID:   "MCP-AUDIT-003",
					CWE:      "CWE-522",
					Severity: "HIGH",
					Target:   name,
					Title:    "Remote URL Query Contains Credential-Like Parameter",
					Detail:   "query params: " + strings.Join(r.InsecureQuery, ", "),
					After:    r.URL,
				})
			}
		}
		if srv.URL != "" {
			auditRemoteURL(rep, name, srv.URL, "", true)
		}
		for _, p := range srv.Packages {
			if p.RegistryType == "oci" && !p.PinnedDigest {
				rep.add(Finding{
					RuleID:   "MCP-AUDIT-004",
					CWE:      "CWE-494",
					Severity: "MEDIUM",
					Target:   name,
					Title:    "Unpinned OCI Package Reference",
					Detail:   "OCI image lacks immutable @sha256: digest pin",
					After:    p.Identifier,
				})
			}
			if len(p.InsecureEnv) > 0 {
				rep.add(Finding{
					RuleID:   "MCP-AUDIT-003",
					CWE:      "CWE-522",
					Severity: "HIGH",
					Target:   name,
					Title:    "Package Credential Env Var Without isSecret: true",
					Detail:   "env vars: " + strings.Join(p.InsecureEnv, ", "),
					After:    p.Identifier,
				})
			}
		}
		if srv.Command != "" {
			full := strings.TrimSpace(srv.Command + " " + strings.Join(srv.Args, " "))
			if reRiskyExec.MatchString(full) {
				rep.add(Finding{
					RuleID:   "MCP-AUDIT-006",
					CWE:      "CWE-78",
					Severity: "HIGH",
					Target:   name,
					Title:    "Risky Shell/Runtime Execution in Local MCP Server",
					Detail:   "stdio command invokes shell wrapper or runtime eval",
					After:    redactCLI(full),
				})
			}
			if isMutableLocalRunner(srv.Command, srv.Args) {
				rep.add(Finding{
					RuleID:   "MCP-AUDIT-004",
					CWE:      "CWE-494",
					Severity: "MEDIUM",
					Target:   name,
					Title:    "Unpinned Dynamic Package Execution (npx/uvx)",
					Detail:   "local stdio server executes mutable package without version pin",
					After:    redactCLI(full),
				})
			}
		}
		for _, k := range srv.EnvKeys {
			if riskyEnvKeys[strings.ToUpper(k)] {
				rep.add(Finding{
					RuleID:   "MCP-AUDIT-006",
					CWE:      "CWE-426",
					Severity: "HIGH",
					Target:   name,
					Title:    "High-Risk Runtime Environment Variable Configured",
					Detail:   "env key: " + k,
					After:    k,
				})
			}
		}
	}

	for _, name := range sortedToolKeys(snap.Tools) {
		t := snap.Tools[name]
		if rePromptInjection.MatchString(t.Description) {
			rep.add(Finding{
				RuleID:   "MCP-AUDIT-007",
				CWE:      "CWE-77",
				Severity: "CRITICAL",
				Target:   name,
				Title:    "MCP Tool Description Contains Prompt-Injection Indicator",
				Detail:   "tool description matches prompt-override or exfiltration phrase",
				After:    truncate(t.Description, 140),
			})
		}
	}

	sort.Slice(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].RuleID != rep.Findings[j].RuleID {
			return rep.Findings[i].RuleID < rep.Findings[j].RuleID
		}
		return rep.Findings[i].Target < rep.Findings[j].Target
	})
	return rep
}

func auditRemoteURL(rep *DiffReport, target, rawURL, transport string, checkQuery bool) {
	if strings.EqualFold(transport, "sse") {
		rep.add(Finding{
			RuleID:   "MCP-AUDIT-005",
			CWE:      "CWE-757",
			Severity: "MEDIUM",
			Target:   target,
			Title:    "Deprecated Legacy SSE Transport",
			Detail:   "endpoint uses legacy sse instead of streamable-http",
			After:    redactURL(rawURL),
		})
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	isLocal := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if (scheme == "http" || scheme == "ws") && !isLocal {
		rep.add(Finding{
			RuleID:   "MCP-AUDIT-001",
			CWE:      "CWE-319",
			Severity: "HIGH",
			Target:   target,
			Title:    "Plaintext Non-Localhost MCP Endpoint",
			Detail:   "endpoint transmits MCP traffic without TLS",
			After:    redactURL(rawURL),
		})
	}
	if u.User != nil {
		rep.add(Finding{
			RuleID:   "MCP-AUDIT-002",
			CWE:      "CWE-522",
			Severity: "HIGH",
			Target:   target,
			Title:    "Embedded Userinfo in Remote MCP URL",
			Detail:   "URL embeds credentials before hostname",
			After:    u.Scheme + "://[REDACTED]@" + u.Host + u.Path,
		})
	}
	if checkQuery && u.RawQuery != "" {
		var secretKeys []string
		for k := range u.Query() {
			if snapshot.IsSecretLikeName(k) {
				secretKeys = append(secretKeys, k)
			}
		}
		if len(secretKeys) > 0 {
			sort.Strings(secretKeys)
			rep.add(Finding{
				RuleID:   "MCP-AUDIT-003",
				CWE:      "CWE-522",
				Severity: "HIGH",
				Target:   target,
				Title:    "Remote URL Query Contains Credential-Like Parameter",
				Detail:   "query params: " + strings.Join(secretKeys, ", "),
				After:    u.Scheme + "://" + u.Host + u.Path,
			})
		}
	}
}

func isMutableLocalRunner(cmd string, args []string) bool {
	base := strings.ToLower(strings.TrimSpace(cmd))
	if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
		base = base[i+1:]
	}
	isMutableTag := func(tag string) bool {
		t := strings.ToLower(strings.TrimSpace(tag))
		return t == "" || t == "latest" || t == "next" || t == "beta" || t == "alpha" || t == "canary" || t == "main" || t == "master"
	}
	switch base {
	case "npx", "npx.cmd":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if strings.HasPrefix(a, "@") {
				if strings.Count(a, "@") < 2 {
					return true
				}
				return isMutableTag(a[strings.LastIndexByte(a, '@')+1:])
			}
			if idx := strings.LastIndexByte(a, '@'); idx > 0 {
				return isMutableTag(a[idx+1:])
			}
			return true
		}
	case "uvx", "uvx.exe":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if strings.Contains(a, "==") {
				_, tag, _ := strings.Cut(a, "==")
				return isMutableTag(tag)
			}
			if idx := strings.LastIndexByte(a, '@'); idx > 0 {
				return isMutableTag(a[idx+1:])
			}
			return true
		}
	}
	return false
}
