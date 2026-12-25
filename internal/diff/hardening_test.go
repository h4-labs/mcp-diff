package diff

import (
	"strings"
	"testing"

	"github.com/h4-labs/mcp-diff/internal/snapshot"
)

func TestAuditRedactsSecretsAndChecksHiddenUnicode(t *testing.T) {
	rawSecret := "tok_" + "TEST_SECRET_VALUE_12345"
	raw := []byte(`{
		"servers": [
			{"server": {}},
			{"server": {
				"name": "io.example/leaky",
				"version": "1.0.0",
				"remotes": [{
					"type": "streamable-http",
					"url": "https://example.com/mcp?api_key=` + rawSecret + `#access_token=` + rawSecret + `",
					"headers": [{"name": "Authorization", "isSecret": false}]
				}],
				"packages": [{
					"registryType": "npm",
					"identifier": "example-mcp",
					"version": "1.0.0",
					"packageArguments": [{"name": "api_key", "isSecret": false}]
				}]
			}}
		]
	}`)
	snap, err := snapshot.ParseBytes(raw)
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	rep := Audit(snap)
	for _, f := range rep.Findings {
		if strings.Contains(f.After, rawSecret) || strings.Contains(f.Detail, rawSecret) {
			t.Fatalf("raw secret leaked in %s: after=%q detail=%q", f.RuleID, f.After, f.Detail)
		}
	}
	var sawPkgArg bool
	for _, f := range rep.Findings {
		if f.RuleID == "MCP-AUDIT-003" && strings.Contains(f.Detail, "package args:") {
			sawPkgArg = true
		}
	}
	if !sawPkgArg {
		t.Fatalf("expected MCP-AUDIT-003 finding for insecure packageArguments, got %+v", rep.Findings)
	}

	// Malformed percent escape + fragment redaction
	mal := "https://example.com/mcp?api_key=val%ZZ#token=fragsec"
	red := redactURL(mal)
	if strings.Contains(red, "val%ZZ") || strings.Contains(red, "fragsec") {
		t.Fatalf("redactURL leaked secret: %s", red)
	}

	// CLI redaction: positional KEY=VAL, Basic header, URL creds
	cli := redactCLI(`curl -H "Authorization: Basic ZHVtbXk=" API_KEY=MYSECRET https://u:p@h.example/x?token=qsec`)
	for _, leak := range []string{"ZHVtbXk=", "MYSECRET", "u:p", "qsec"} {
		if strings.Contains(cli, leak) {
			t.Fatalf("redactCLI leaked %q in %q", leak, cli)
		}
	}
}

func TestHiddenUnicodeAndSemverRangesAndFormats(t *testing.T) {
	for _, ch := range []string{"\u00ad", "\u061c", "\U000e0100"} {
		snap, err := snapshot.ParseBytes([]byte(`{"tools":[{"name":"t1","description":"ok` + ch + `"}]}`))
		if err != nil {
			t.Fatalf("ParseBytes: %v", err)
		}
		rep := Audit(snap)
		if rep.CriticalCount != 1 {
			t.Fatalf("expected CRITICAL for hidden rune %q, got %+v", ch, rep.Findings)
		}
	}

	if !isMutableLocalRunner("npx", []string{"-y", "@scope/mcp@^1.2.3"}) {
		t.Fatal("expected ^1.2.3 to be flagged as mutable")
	}
	if !isMutableLocalRunner("uvx", []string{"pkg==1.*"}) {
		t.Fatal("expected 1.* to be flagged as mutable")
	}
	if isMutableLocalRunner("npx", []string{"-y", "@scope/mcp@1.2.3"}) {
		t.Fatal("expected exact 1.2.3 pin to pass")
	}

	// VS Code object-map "servers" + OpenCode "environment"
	vsc, err := snapshot.ParseBytes([]byte(`{"servers":{"demo":{"command":"pwsh","args":["-c","echo 1"],"environment":{"NODE_OPTIONS":"--require x"}}}}`))
	if err != nil {
		t.Fatalf("VS Code servers map parse failed: %v", err)
	}
	rep := Audit(vsc)
	var sawExec, sawEnv bool
	for _, f := range rep.Findings {
		if f.RuleID == "MCP-AUDIT-006" && strings.Contains(f.Title, "Shell/Runtime") {
			sawExec = true
		}
		if f.RuleID == "MCP-AUDIT-006" && strings.Contains(f.Detail, "NODE_OPTIONS") {
			sawEnv = true
		}
	}
	if !sawExec || !sawEnv {
		t.Fatalf("expected pwsh + NODE_OPTIONS findings, got %+v", rep.Findings)
	}

	// Duplicate server versions preserved under name@version
	dup, err := snapshot.ParseBytes([]byte(`[{"name":"io.test/s","version":"1.0.0"},{"name":"io.test/s","version":"2.0.0"}]`))
	if err != nil {
		t.Fatalf("dup parse failed: %v", err)
	}
	if len(dup.Servers) != 2 {
		t.Fatalf("expected 2 versioned entries, got %d (%v)", len(dup.Servers), dup.Servers)
	}
}
