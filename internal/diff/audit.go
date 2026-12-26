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
					After:    redactURL(r.URL),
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
					After:    redactURL(r.URL),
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
			if len(p.InsecureArgs) > 0 {
				rep.add(Finding{
					RuleID:   "MCP-AUDIT-003",
					CWE:      "CWE-522",
					Severity: "HIGH",
					Target:   name,
					Title:    "Package Credential Argument Without isSecret: true",
					Detail:   "package args: " + strings.Join(p.InsecureArgs, ", "),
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
		descUni := InspectHiddenUnicode(t.Description)
		nameUni := InspectHiddenUnicode(t.Name)
		uni := combineUnicodeReports(descUni, nameUni)
		inj := rePromptInjection.MatchString(stripZeroWidth(t.Description)) ||
			(uni.DecodedTags != "" && rePromptInjection.MatchString(uni.DecodedTags))
		if inj || uni.Detected {
			title := "MCP Tool Description Contains Prompt-Injection Indicator"
			detail := "tool description matches prompt-override or exfiltration phrase"
			if uni.Detected && !inj {
				title = "MCP Tool Contains Hidden or Bidi Unicode"
				detail = "tool metadata embeds invisible/bidi/tag-plane Unicode control characters"
			}
			detail = formatUnicodeDetail(detail, uni)
			rep.add(Finding{
				RuleID:   "MCP-AUDIT-007",
				CWE:      "CWE-77",
				Severity: "CRITICAL",
				Target:   name,
				Title:    title,
				Detail:   detail,
				After:    truncate(t.Description, 140),
			})
		}
	}

	sortFindings(rep.Findings)
	return rep
}

func auditRemoteURL(rep *DiffReport, target, rawURL, transport string, isLocal bool) {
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
	if reason, sev, risky := classifyURLRisk(rawURL, !isLocal); risky {
		rep.add(Finding{
			RuleID:   "MCP-AUDIT-009",
			CWE:      "CWE-918",
			Severity: sev,
			Target:   target,
			Title:    "SSRF, Cloud Metadata, or Dangerous URL Scheme in MCP Endpoint",
			Detail:   reason,
			After:    redactURL(rawURL),
		})
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	isLocalHost := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if (scheme == "http" || scheme == "ws") && !isLocalHost {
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
	if isLocal && u.RawQuery != "" {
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
		if t == "" || t == "latest" || t == "next" || t == "beta" || t == "alpha" || t == "canary" || t == "rc" || t == "nightly" || t == "dev" || t == "head" || t == "main" || t == "master" || t == "*" {
			return true
		}
		if strings.ContainsAny(t, "^~*<>") || strings.HasSuffix(t, ".x") || strings.Contains(t, ".x.") || strings.Contains(t, "||") {
			return true
		}
		return false
	}
	isCommitPinned := func(spec string) bool {
		return reCommitPin.MatchString(strings.TrimSpace(spec))
	}
	switch base {
	case "npx", "npx.cmd":
		pkg := ""
		for i := 0; i < len(args); i++ {
			a := args[i]
			if strings.HasPrefix(a, "--package=") {
				pkg = strings.TrimPrefix(a, "--package=")
				break
			}
			if (a == "-p" || a == "--package") && i+1 < len(args) {
				pkg = args[i+1]
				break
			}
		}
		if pkg == "" {
			for _, a := range args {
				if !strings.HasPrefix(a, "-") {
					pkg = a
					break
				}
			}
		}
		if pkg == "" {
			return false
		}
		if strings.HasPrefix(pkg, "@") {
			if strings.Count(pkg, "@") < 2 {
				return true
			}
			return isMutableTag(pkg[strings.LastIndexByte(pkg, '@')+1:])
		}
		if idx := strings.LastIndexByte(pkg, '@'); idx > 0 {
			return isMutableTag(pkg[idx+1:])
		}
		return true
	case "uvx", "uvx.exe":
		spec := ""
		for i := 0; i < len(args); i++ {
			a := args[i]
			if strings.HasPrefix(a, "--from=") {
				spec = strings.TrimPrefix(a, "--from=")
				break
			}
			if a == "--from" && i+1 < len(args) {
				spec = args[i+1]
				break
			}
		}
		if spec == "" {
			for _, a := range args {
				if !strings.HasPrefix(a, "-") {
					spec = a
					break
				}
			}
		}
		if spec == "" {
			return false
		}
		if isCommitPinned(spec) {
			return false
		}
		if strings.Contains(spec, "==") {
			_, tag, _ := strings.Cut(spec, "==")
			return isMutableTag(tag)
		}
		if idx := strings.LastIndexByte(spec, '@'); idx > 0 {
			return isMutableTag(spec[idx+1:])
		}
		return true
	}
	return false
}
