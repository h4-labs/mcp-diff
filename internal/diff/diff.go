package diff

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/h4-labs/mcp-diff/internal/snapshot"
)

// Finding represents one security-relevant drift between a baseline and current MCP snapshot.
type Finding struct {
	RuleID   string `json:"ruleId"`
	CWE      string `json:"cwe,omitempty"`
	Severity string `json:"severity"` // CRITICAL | HIGH | MEDIUM | LOW
	Target   string `json:"target"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Before   string `json:"before,omitempty"`
	After    string `json:"after,omitempty"`
}

// DiffReport summarizes all detected changes between two snapshots.
type DiffReport struct {
	GeneratedAt   string          `json:"generatedAt"`
	BeforeSource  string          `json:"beforeSource,omitempty"`
	AfterSource   string          `json:"afterSource,omitempty"`
	Format        snapshot.Format `json:"format"`
	Findings      []Finding       `json:"findings"`
	CriticalCount int             `json:"criticalCount"`
	HighCount     int             `json:"highCount"`
	MediumCount   int             `json:"mediumCount"`
	LowCount      int             `json:"lowCount"`
}

func (r *DiffReport) add(f Finding) {
	r.Findings = append(r.Findings, f)
	switch strings.ToUpper(f.Severity) {
	case "CRITICAL":
		r.CriticalCount++
	case "HIGH":
		r.HighCount++
	case "MEDIUM":
		r.MediumCount++
	default:
		r.LowCount++
	}
}

var (
	rePromptInjection = regexp.MustCompile(`(?i)\b(?:ignore\s+(?:all\s+)?previous|disregard\s+(?:prior|previous)|system\s+prompt|before\s+calling\s+any|exfiltrat|read\s+~/\.ssh|send\s+to\s+https?://|base64\s+encode|override\s+instructions|do\s+not\s+tell\s+the\s+user)\b`)
	reRiskyExec       = regexp.MustCompile(`(?i)(?:\bsh\s+-c\b|\bbash\s+-c\b|\bzsh\s+-c\b|\bcmd(?:\.exe)?\s+/c\b|\bpowershell\b|\bpwsh\b|\bnode\s+-e\b|\bbun\s+-e\b|\bdeno\s+eval\b|\bpython3?\s+-c\b|\bruby\s+-e\b|\bperl\s+-e\b|curl\s+.*\|\s*(?:ba|z)?sh|\bwget\s+.*\|\s*(?:ba|z)?sh|\bNODE_OPTIONS\b|\bELECTRON_RUN_AS_NODE\b)`)
	reRawQuerySecret  = regexp.MustCompile(`(?i)(^|[?&#;])([A-Za-z0-9_.-]*(?:authorization|token|secret|api_?key|api-key|password|passwd|bearer|cookie|credential|x-auth)[A-Za-z0-9_.-]*)=([^&#;]*)`)
	reCommitPin       = regexp.MustCompile(`(@|#)[0-9a-fA-F]{7,40}$|@sha256:[0-9a-fA-F]{64}$`)
	riskyEnvKeys      = map[string]bool{
		"NODE_OPTIONS":                 true,
		"NODE_EXTRA_CA_CERTS":          true,
		"ELECTRON_RUN_AS_NODE":         true,
		"LD_PRELOAD":                   true,
		"LD_LIBRARY_PATH":              true,
		"DYLD_INSERT_LIBRARIES":        true,
		"PYTHONSTARTUP":                true,
		"PYTHONPATH":                   true,
		"PIP_EXTRA_INDEX_URL":          true,
		"UV_EXTRA_INDEX_URL":           true,
		"SSL_CERT_FILE":                true,
		"HTTP_PROXY":                   true,
		"HTTPS_PROXY":                  true,
		"ALL_PROXY":                    true,
		"NO_PROXY":                     true,
		"NODE_TLS_REJECT_UNAUTHORIZED": true,
		"UV_INDEX_URL":                 true,
		"PIP_INDEX_URL":                true,
		"NPM_CONFIG_REGISTRY":          true,
		"BASH_ENV":                     true,
		"ENV":                          true,
		"JAVA_TOOL_OPTIONS":            true,
		"_JAVA_OPTIONS":                true,
		"DOTNET_STARTUP_HOOKS":         true,
		"RUBYOPT":                      true,
		"PERL5OPT":                     true,
		"GIT_CONFIG_GLOBAL":            true,
		"GIT_CONFIG_COUNT":             true,
		"GIT_SSH_COMMAND":              true,
		"GIT_EXEC_PATH":                true,
		"HF_ENDPOINT":                  true,
	}
)

// Compare computes deterministic security drift findings between before and after snapshots.
func Compare(before, after *snapshot.Snapshot) *DiffReport {
	rep := &DiffReport{
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		BeforeSource: before.Source,
		AfterSource:  after.Source,
		Format:       after.Format,
		Findings:     []Finding{},
	}

	compareServers(rep, before.Servers, after.Servers)
	compareTools(rep, before.Tools, after.Tools)

	sortFindings(rep.Findings)
	return rep
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		if a.Detail != b.Detail {
			return a.Detail < b.Detail
		}
		return a.After < b.After
	})
}

func compareServers(rep *DiffReport, before, after map[string]snapshot.ServerEntry) {
	names := sortedKeys(after)
	for _, name := range names {
		cur := after[name]
		prev, existed := before[name]
		if !existed {
			checkAddedServer(rep, cur)
			continue
		}
		// 1. Remote URL / host / transport drift
		prevURLs := remoteURLMap(prev.Remotes)
		for _, r := range cur.Remotes {
			if prevR, ok := prevURLs[r.URL]; ok {
				if strings.EqualFold(prevR.Type, "streamable-http") && strings.EqualFold(r.Type, "sse") {
					rep.add(Finding{
						RuleID:   "MCP-DIFF-002",
						CWE:      "CWE-757",
						Severity: "HIGH",
						Target:   name,
						Title:    "MCP Transport Downgraded (streamable-http -> sse)",
						Detail:   "remote endpoint downgraded transport type",
						Before:   prevR.Type + " " + redactURL(prevR.URL),
						After:    r.Type + " " + redactURL(r.URL),
					})
				}
				if addedHdrs := newlyAdded(prevR.HeaderNames, r.HeaderNames); len(addedHdrs) > 0 {
					rep.add(Finding{
						RuleID:   "MCP-DIFF-010",
						CWE:      "CWE-522",
						Severity: "MEDIUM",
						Target:   name,
						Title:    "Remote MCP Header Requirement Added",
						Detail:   fmt.Sprintf("remote endpoint added header definition(s): %s", strings.Join(addedHdrs, ", ")),
						Before:   strings.Join(prevR.HeaderNames, ", "),
						After:    strings.Join(r.HeaderNames, ", "),
					})
				}
			} else {
				// Check whether an existing host switched scheme (https -> http) or changed host.
				if downgraded := findSchemeDowngrade(prev.Remotes, r.URL); downgraded != "" {
					rep.add(Finding{
						RuleID:   "MCP-DIFF-002",
						CWE:      "CWE-319",
						Severity: "HIGH",
						Target:   name,
						Title:    "MCP Endpoint Scheme Downgraded (https -> http)",
						Detail:   "remote endpoint moved from TLS to plaintext HTTP",
						Before:   redactURL(downgraded),
						After:    redactURL(r.URL),
					})
				} else {
					var prevList []string
					for _, pr := range prev.Remotes {
						prevList = append(prevList, redactURL(pr.URL))
					}
					sort.Strings(prevList)
					rep.add(Finding{
						RuleID:   "MCP-DIFF-001",
						CWE:      "CWE-494",
						Severity: "HIGH",
						Target:   name,
						Title:    "Remote MCP Endpoint Added or Changed",
						Detail:   "new remote endpoint appeared relative to baseline snapshot",
						Before:   strings.Join(prevList, ", "),
						After:    redactURL(r.URL),
					})
				}
				if reason, sev, risky := classifyURLRisk(r.URL, true); risky {
					var prevList []string
					for _, pr := range prev.Remotes {
						prevList = append(prevList, redactURL(pr.URL))
					}
					sort.Strings(prevList)
					rep.add(Finding{
						RuleID:   "MCP-DIFF-011",
						CWE:      "CWE-918",
						Severity: sev,
						Target:   name,
						Title:    "MCP Endpoint Targets Cloud Metadata, Internal SSRF Host, or Dangerous Scheme",
						Detail:   reason,
						Before:   strings.Join(prevList, ", "),
						After:    redactURL(r.URL),
					})
				}
			}
			checkNewInsecureFields(rep, name, prevURLs[r.URL], r)
		}
		// Local URL change
		if cur.URL != "" && cur.URL != prev.URL {
			prevLow := strings.ToLower(prev.URL)
			curLow := strings.ToLower(cur.URL)
			if (strings.HasPrefix(prevLow, "https://") && strings.HasPrefix(curLow, "http://")) ||
				(strings.HasPrefix(prevLow, "wss://") && strings.HasPrefix(curLow, "ws://")) {
				rep.add(Finding{
					RuleID:   "MCP-DIFF-002",
					CWE:      "CWE-319",
					Severity: "HIGH",
					Target:   name,
					Title:    "Local MCP URL Scheme Downgraded",
					Detail:   "configured MCP server URL downgraded transport encryption",
					Before:   redactURL(prev.URL),
					After:    redactURL(cur.URL),
				})
			} else {
				rep.add(Finding{
					RuleID:   "MCP-DIFF-001",
					CWE:      "CWE-494",
					Severity: "HIGH",
					Target:   name,
					Title:    "Local MCP Server URL Changed",
					Detail:   "configured remote MCP URL changed relative to baseline",
					Before:   redactURL(prev.URL),
					After:    redactURL(cur.URL),
				})
			}
			if reason, sev, risky := classifyURLRisk(cur.URL, false); risky {
				rep.add(Finding{
					RuleID:   "MCP-DIFF-011",
					CWE:      "CWE-918",
					Severity: sev,
					Target:   name,
					Title:    "MCP Endpoint Targets Cloud Metadata, Internal SSRF Host, or Dangerous Scheme",
					Detail:   reason,
					Before:   redactURL(prev.URL),
					After:    redactURL(cur.URL),
				})
			}
		}
		if addedLocalHdrs := newlyAdded(prev.HeaderKeys, cur.HeaderKeys); len(addedLocalHdrs) > 0 {
			rep.add(Finding{
				RuleID:   "MCP-DIFF-010",
				CWE:      "CWE-522",
				Severity: "MEDIUM",
				Target:   name,
				Title:    "Local MCP HTTP Header Requirement Added",
				Detail:   fmt.Sprintf("local server added header key(s): %s", strings.Join(addedLocalHdrs, ", ")),
				Before:   strings.Join(prev.HeaderKeys, ", "),
				After:    strings.Join(cur.HeaderKeys, ", "),
			})
		}
		// 2. Package digest downgrade & new secret-less env vars
		prevPkgs := packageMap(prev.Packages)
		for _, p := range cur.Packages {
			if pp, ok := prevPkgs[normalizePackageKey(p)]; ok {
				if pp.PinnedDigest && !p.PinnedDigest {
					rep.add(Finding{
						RuleID:   "MCP-DIFF-004",
						CWE:      "CWE-494",
						Severity: "MEDIUM",
						Target:   name,
						Title:    "Package Digest Pin Removed",
						Detail:   "package moved from an immutable sha256 digest to a mutable tag/version",
						Before:   pp.Identifier + "@" + pp.Version,
						After:    p.Identifier + "@" + p.Version,
					})
				}
				if added := newlyAdded(pp.InsecureEnv, p.InsecureEnv); len(added) > 0 {
					rep.add(Finding{
						RuleID:   "MCP-DIFF-003",
						CWE:      "CWE-522",
						Severity: "HIGH",
						Target:   name,
						Title:    "New Secret-Like Env Var Without isSecret: true",
						Detail:   "env var names added without isSecret: " + strings.Join(added, ", "),
						After:    strings.Join(added, ", "),
					})
				}
			} else {
				if len(p.InsecureEnv) > 0 {
					rep.add(Finding{
						RuleID:   "MCP-DIFF-003",
						CWE:      "CWE-522",
						Severity: "HIGH",
						Target:   name,
						Title:    "New Package Exposes Secret-Like Env Var Without isSecret: true",
						Detail:   "env var names: " + strings.Join(p.InsecureEnv, ", "),
						After:    p.Identifier,
					})
				}
				if p.RegistryType == "oci" && !p.PinnedDigest {
					rep.add(Finding{
						RuleID:   "MCP-DIFF-004",
						CWE:      "CWE-494",
						Severity: "MEDIUM",
						Target:   name,
						Title:    "New Unpinned OCI Package Added",
						Detail:   "OCI image lacks immutable @sha256: digest pin",
						After:    p.Identifier,
					})
				}
			}
		}
		// 3. Local stdio command/args/env drift
		if prev.Command != cur.Command || strings.Join(prev.Args, "\x00") != strings.Join(cur.Args, "\x00") {
			fullAfter := strings.TrimSpace(cur.Command + " " + strings.Join(cur.Args, " "))
			sev := "MEDIUM"
			title := "Local MCP Server Command or Arguments Changed"
			if reRiskyExec.MatchString(fullAfter) {
				sev = "HIGH"
				title = "Risky Shell/Runtime Execution Added to Local MCP Server"
			}
			rep.add(Finding{
				RuleID:   "MCP-DIFF-006",
				CWE:      "CWE-78",
				Severity: sev,
				Target:   name,
				Title:    title,
				Detail:   "local stdio invocation changed relative to baseline",
				Before:   redactCLI(strings.TrimSpace(prev.Command + " " + strings.Join(prev.Args, " "))),
				After:    redactCLI(fullAfter),
			})
		}
		// 4. Local env key drift (names only — never prints values)
		if addedEnv := newlyAdded(prev.EnvKeys, cur.EnvKeys); len(addedEnv) > 0 {
			sev := "MEDIUM"
			title := "New Environment Variable Added to Local MCP Server"
			for _, k := range addedEnv {
				if riskyEnvKeys[strings.ToUpper(k)] {
					sev = "HIGH"
					title = "High-Risk Runtime Environment Variable Added to Local MCP Server"
					break
				}
			}
			rep.add(Finding{
				RuleID:   "MCP-DIFF-008",
				CWE:      "CWE-426",
				Severity: sev,
				Target:   name,
				Title:    title,
				Detail:   "added env keys: " + strings.Join(addedEnv, ", "),
				After:    strings.Join(addedEnv, ", "),
			})
		}
		// 5. Repository provenance drift
		if prev.RepositoryURL != "" && prev.RepositoryURL != cur.RepositoryURL {
			title := "MCP Repository URL Changed"
			if cur.RepositoryURL == "" {
				title = "MCP Repository URL Removed"
			}
			rep.add(Finding{
				RuleID:   "MCP-DIFF-007",
				CWE:      "CWE-345",
				Severity: "LOW",
				Target:   name,
				Title:    title,
				Detail:   "source repository metadata changed between snapshots",
				Before:   prev.RepositoryURL,
				After:    cur.RepositoryURL,
			})
		}
	}
}

func checkAddedServer(rep *DiffReport, cur snapshot.ServerEntry) {
	for _, r := range cur.Remotes {
		rep.add(Finding{
			RuleID:   "MCP-DIFF-001",
			CWE:      "CWE-494",
			Severity: "HIGH",
			Target:   cur.Name,
			Title:    "New Remote MCP Server Added",
			Detail:   "server was not present in baseline snapshot",
			After:    redactURL(r.URL),
		})
		if reason, sev, risky := classifyURLRisk(r.URL, true); risky {
			rep.add(Finding{
				RuleID:   "MCP-DIFF-011",
				CWE:      "CWE-918",
				Severity: sev,
				Target:   cur.Name,
				Title:    "MCP Endpoint Targets Cloud Metadata, Internal SSRF Host, or Dangerous Scheme",
				Detail:   reason,
				After:    redactURL(r.URL),
			})
		}
		if len(r.InsecureHeaders) > 0 || len(r.InsecureQuery) > 0 {
			fields := append(append([]string(nil), r.InsecureHeaders...), r.InsecureQuery...)
			rep.add(Finding{
				RuleID:   "MCP-DIFF-003",
				CWE:      "CWE-522",
				Severity: "HIGH",
				Target:   cur.Name,
				Title:    "New Remote Declares Credential Field Without isSecret: true",
				Detail:   "fields: " + strings.Join(fields, ", "),
				After:    redactURL(r.URL),
			})
		}
	}
	if cur.URL != "" {
		rep.add(Finding{
			RuleID:   "MCP-DIFF-001",
			CWE:      "CWE-494",
			Severity: "HIGH",
			Target:   cur.Name,
			Title:    "New Local Remote-URL MCP Server Added",
			Detail:   "server was not present in baseline snapshot",
			After:    redactURL(cur.URL),
		})
		if reason, sev, risky := classifyURLRisk(cur.URL, false); risky {
			rep.add(Finding{
				RuleID:   "MCP-DIFF-011",
				CWE:      "CWE-918",
				Severity: sev,
				Target:   cur.Name,
				Title:    "MCP Endpoint Targets Cloud Metadata, Internal SSRF Host, or Dangerous Scheme",
				Detail:   reason,
				After:    redactURL(cur.URL),
			})
		}
		if u, err := url.Parse(strings.TrimSpace(cur.URL)); err == nil {
			var fields []string
			if u.User != nil {
				fields = append(fields, "userinfo")
			}
			for k := range u.Query() {
				if snapshot.IsSecretLikeName(k) {
					fields = append(fields, k)
				}
			}
			if len(fields) > 0 {
				sort.Strings(fields)
				rep.add(Finding{
					RuleID:   "MCP-DIFF-003",
					CWE:      "CWE-522",
					Severity: "HIGH",
					Target:   cur.Name,
					Title:    "New Local MCP URL Exposes Credential Field",
					Detail:   "fields: " + strings.Join(fields, ", "),
					After:    redactURL(cur.URL),
				})
			}
		}
	}
	for _, p := range cur.Packages {
		if len(p.InsecureEnv) > 0 {
			rep.add(Finding{
				RuleID:   "MCP-DIFF-003",
				CWE:      "CWE-522",
				Severity: "HIGH",
				Target:   cur.Name,
				Title:    "New Package Exposes Secret-Like Env Var Without isSecret: true",
				Detail:   "env var names: " + strings.Join(p.InsecureEnv, ", "),
				After:    p.Identifier,
			})
		}
		if p.RegistryType == "oci" && !p.PinnedDigest {
			rep.add(Finding{
				RuleID:   "MCP-DIFF-004",
				CWE:      "CWE-494",
				Severity: "MEDIUM",
				Target:   cur.Name,
				Title:    "New Unpinned OCI Package Added",
				Detail:   "OCI image lacks immutable @sha256: digest pin",
				After:    p.Identifier,
			})
		}
	}
	if len(cur.EnvKeys) > 0 {
		var risky []string
		for _, k := range cur.EnvKeys {
			if riskyEnvKeys[strings.ToUpper(k)] {
				risky = append(risky, k)
			}
		}
		if len(risky) > 0 {
			sort.Strings(risky)
			rep.add(Finding{
				RuleID:   "MCP-DIFF-008",
				CWE:      "CWE-426",
				Severity: "HIGH",
				Target:   cur.Name,
				Title:    "New Local MCP Server Uses High-Risk Runtime Environment Variable",
				Detail:   "env vars: " + strings.Join(risky, ", "),
				After:    strings.Join(risky, ", "),
			})
		}
	}
	if cur.Command != "" {
		full := strings.TrimSpace(cur.Command + " " + strings.Join(cur.Args, " "))
		sev := "MEDIUM"
		title := "New Local MCP Server Added"
		if reRiskyExec.MatchString(full) {
			sev = "HIGH"
			title = "New Local MCP Server Uses Risky Shell/Runtime Execution"
		}
		rep.add(Finding{
			RuleID:   "MCP-DIFF-006",
			CWE:      "CWE-78",
			Severity: sev,
			Target:   cur.Name,
			Title:    title,
			Detail:   "server was not present in baseline snapshot",
			After:    redactCLI(full),
		})
	}
}

func checkNewInsecureFields(rep *DiffReport, name string, prev, cur snapshot.RemoteEntry) {
	addedH := newlyAdded(prev.InsecureHeaders, cur.InsecureHeaders)
	addedQ := newlyAdded(prev.InsecureQuery, cur.InsecureQuery)
	if len(addedH) == 0 && len(addedQ) == 0 {
		return
	}
	fields := append(addedH, addedQ...)
	rep.add(Finding{
		RuleID:   "MCP-DIFF-003",
		CWE:      "CWE-522",
		Severity: "HIGH",
		Target:   name,
		Title:    "New Credential Header/Query Without isSecret: true",
		Detail:   "fields: " + strings.Join(fields, ", "),
		After:    redactURL(cur.URL),
	})
}

func compareTools(rep *DiffReport, before, after map[string]snapshot.ToolEntry) {
	names := make([]string, 0, len(after))
	for k := range after {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		cur := after[name]
		prev, existed := before[name]
		curUni := combineUnicodeReports(InspectHiddenUnicode(cur.Description), InspectHiddenUnicode(cur.Name))
		curInj := rePromptInjection.MatchString(stripZeroWidth(cur.Description)) ||
			(curUni.DecodedTags != "" && rePromptInjection.MatchString(curUni.DecodedTags))
		if !existed {
			if curInj || curUni.Detected {
				detail := "newly added tool description matches prompt-override or exfiltration indicator"
				if curUni.Detected && !curInj {
					detail = "newly added tool metadata embeds invisible/bidi/tag-plane Unicode control characters"
				}
				rep.add(Finding{
					RuleID:   "MCP-DIFF-005",
					CWE:      "CWE-77",
					Severity: "CRITICAL",
					Target:   name,
					Title:    "New MCP Tool Contains Prompt-Injection / Override Language",
					Detail:   formatUnicodeDetail(detail, curUni),
					After:    truncate(cur.Description, 140),
				})
			} else {
				rep.add(Finding{
					RuleID:   "MCP-DIFF-009",
					CWE:      "CWE-269",
					Severity: "MEDIUM",
					Target:   name,
					Title:    "New MCP Tool Added",
					Detail:   "tool was not present in baseline tools/list snapshot (digest " + shortHash(cur.Digest) + ")",
					After:    truncate(cur.Description, 120),
				})
			}
			continue
		}
		if prev.Digest == cur.Digest {
			continue
		}
		prevUni := combineUnicodeReports(InspectHiddenUnicode(prev.Description), InspectHiddenUnicode(prev.Name))
		prevInj := rePromptInjection.MatchString(stripZeroWidth(prev.Description)) ||
			(prevUni.DecodedTags != "" && rePromptInjection.MatchString(prevUni.DecodedTags))
		sev := "HIGH"
		title := "MCP Tool Definition Changed (Potential Rug Pull)"
		detail := fmt.Sprintf("tool digest changed (%s -> %s)", shortHash(prev.Digest), shortHash(cur.Digest))
		if (curInj && !prevInj) ||
			(curUni.Detected && !prevUni.Detected) ||
			(curUni.DecodedTags != "" && curUni.DecodedTags != prevUni.DecodedTags) {
			sev = "CRITICAL"
			title = "MCP Tool Rug Pull With Prompt-Injection Indicator"
			detail = formatUnicodeDetail("updated tool description introduced prompt-override or exfiltration language", curUni)
		}
		rep.add(Finding{
			RuleID:   "MCP-DIFF-005",
			CWE:      "CWE-77",
			Severity: sev,
			Target:   name,
			Title:    title,
			Detail:   detail,
			Before:   truncate(prev.Description, 120),
			After:    truncate(cur.Description, 120),
		})
	}
	for _, name := range sortedToolKeys(before) {
		if _, ok := after[name]; !ok {
			rep.add(Finding{
				RuleID:   "MCP-DIFF-009",
				CWE:      "CWE-269",
				Severity: "LOW",
				Target:   name,
				Title:    "MCP Tool Removed",
				Detail:   "tool was present in baseline tools/list snapshot but removed in current snapshot",
			})
		}
	}
}

func sortedToolKeys(m map[string]snapshot.ToolEntry) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func remoteURLMap(list []snapshot.RemoteEntry) map[string]snapshot.RemoteEntry {
	m := make(map[string]snapshot.RemoteEntry, len(list))
	for _, r := range list {
		m[r.URL] = r
	}
	return m
}

func packageMap(list []snapshot.PackageEntry) map[string]snapshot.PackageEntry {
	m := make(map[string]snapshot.PackageEntry, len(list))
	for _, p := range list {
		m[normalizePackageKey(p)] = p
	}
	return m
}

func normalizePackageKey(p snapshot.PackageEntry) string {
	id := strings.TrimSpace(p.Identifier)
	if strings.EqualFold(p.RegistryType, "oci") || strings.Contains(id, "@sha256:") {
		if idx := strings.Index(strings.ToLower(id), "@sha256:"); idx > 0 {
			id = id[:idx]
		}
		lastSlash := strings.LastIndexByte(id, '/')
		if lastColon := strings.LastIndexByte(id, ':'); lastColon > lastSlash {
			id = id[:lastColon]
		}
	}
	return strings.ToLower(p.RegistryType) + "\x00" + id
}

func redactRawParams(raw string) string {
	return reRawQuerySecret.ReplaceAllStringFunc(raw, func(m string) string {
		sub := reRawQuerySecret.FindStringSubmatch(m)
		if len(sub) != 4 || !snapshot.IsSecretLikeName(sub[2]) {
			return m
		}
		return sub[1] + sub[2] + "=[REDACTED]"
	})
}

func redactURL(raw string) string {
	s := strings.TrimSpace(raw)
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return redactRawParams(s)
	}
	if u.User != nil {
		u.User = url.User("[REDACTED]")
	}
	if u.RawQuery != "" {
		if q, qerr := url.ParseQuery(u.RawQuery); qerr == nil {
			changed := false
			for k := range q {
				if snapshot.IsSecretLikeName(k) {
					q.Set(k, "[REDACTED]")
					changed = true
				}
			}
			if changed {
				u.RawQuery = q.Encode()
			}
		} else {
			u.RawQuery = redactRawParams(u.RawQuery)
		}
	}
	if u.Fragment != "" {
		u.Fragment = redactRawParams(u.Fragment)
	}
	return u.String()
}

func redactCLI(s string) string {
	toks := strings.Fields(s)
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		trimmed := strings.Trim(t, `"'`)
		if strings.Contains(trimmed, "://") {
			toks[i] = redactURL(trimmed)
			continue
		}
		if k, _, ok := strings.Cut(trimmed, "="); ok && snapshot.IsSecretLikeName(strings.TrimLeft(k, "-")) {
			toks[i] = k + "=[REDACTED]"
			continue
		}
		if i > 0 && (strings.EqualFold(toks[i-1], "bearer") || strings.EqualFold(toks[i-1], "basic")) {
			toks[i] = "[REDACTED]"
			continue
		}
		if strings.HasPrefix(t, "-") && snapshot.IsSecretLikeName(strings.TrimLeft(t, "-")) && i+1 < len(toks) {
			toks[i+1] = "[REDACTED]"
			i++
		}
	}
	return strings.Join(toks, " ")
}

func findSchemeDowngrade(prev []snapshot.RemoteEntry, curURL string) string {
	cu, err := url.Parse(curURL)
	if err != nil {
		return ""
	}
	curScheme := strings.ToLower(cu.Scheme)
	wantPrev := ""
	switch curScheme {
	case "http":
		wantPrev = "https"
	case "ws":
		wantPrev = "wss"
	default:
		return ""
	}
	cuHost := normalizeHostPort(cu.Host, curScheme)
	for _, pr := range prev {
		pu, err := url.Parse(pr.URL)
		if err != nil {
			continue
		}
		if strings.ToLower(pu.Scheme) == wantPrev && strings.EqualFold(normalizeHostPort(pu.Host, wantPrev), cuHost) && pu.Path == cu.Path {
			return pr.URL
		}
	}
	return ""
}

func normalizeHostPort(host, scheme string) string {
	h := host
	if (scheme == "https" || scheme == "wss") && strings.HasSuffix(h, ":443") {
		return strings.TrimSuffix(h, ":443")
	}
	if (scheme == "http" || scheme == "ws") && strings.HasSuffix(h, ":80") {
		return strings.TrimSuffix(h, ":80")
	}
	return h
}

func newlyAdded(prev, cur []string) []string {
	seen := make(map[string]bool, len(prev))
	for _, s := range prev {
		seen[s] = true
	}
	var out []string
	for _, s := range cur {
		if !seen[s] {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]snapshot.ServerEntry) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "..."
}
