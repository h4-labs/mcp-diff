package diff

import (
	"strings"
	"testing"

	"github.com/h4-labs/mcp-diff/internal/snapshot"
)

func TestV050DowngradesBeforeAndExpandedEnvKeys(t *testing.T) {
	// 1. Local wss:// -> ws:// downgrade
	lb, _ := snapshot.ParseBytes([]byte(`{"mcpServers":{"ws":{"url":"wss://mcp.example.com/ws"}}}`))
	la, _ := snapshot.ParseBytes([]byte(`{"mcpServers":{"ws":{"url":"ws://mcp.example.com/ws"}}}`))
	lrep := Compare(lb, la)
	if len(lrep.Findings) != 1 || lrep.Findings[0].RuleID != "MCP-DIFF-002" || lrep.Findings[0].Severity != "HIGH" {
		t.Fatalf("expected HIGH MCP-DIFF-002 for wss->ws, got %+v", lrep.Findings)
	}

	// 2. Case-insensitive streamable-http -> sse downgrade + MCP-DIFF-001 Before populated
	rb, _ := snapshot.ParseBytes([]byte(`{
		"servers": [{"server": {
			"name": "io.example/s",
			"remotes": [
				{"type": "STREAMABLE-HTTP", "url": "https://a.example.com/mcp"},
				{"type": "streamable-http", "url": "https://b.example.com/mcp"}
			]
		}}]
	}`))
	ra, _ := snapshot.ParseBytes([]byte(`{
		"servers": [{"server": {
			"name": "io.example/s",
			"remotes": [
				{"type": "SSE", "url": "https://a.example.com/mcp"},
				{"type": "streamable-http", "url": "https://c.example.com/mcp"}
			]
		}}]
	}`))
	rrep := Compare(rb, ra)
	var sawDowngrade, sawBefore bool
	for _, f := range rrep.Findings {
		if f.RuleID == "MCP-DIFF-002" && strings.Contains(f.Title, "streamable-http -> sse") {
			sawDowngrade = true
		}
		if f.RuleID == "MCP-DIFF-001" && strings.Contains(f.Before, "https://b.example.com/mcp") && f.After == "https://c.example.com/mcp" {
			sawBefore = true
		}
	}
	if !sawDowngrade || !sawBefore {
		t.Fatalf("expected case-insensitive downgrade (%v) and populated Before (%v): %+v", sawDowngrade, sawBefore, rrep.Findings)
	}

	// 3. Expanded riskyEnvKeys
	for _, key := range []string{"NODE_EXTRA_CA_CERTS", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "PIP_EXTRA_INDEX_URL", "UV_EXTRA_INDEX_URL", "BASH_ENV", "ENV", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "DOTNET_STARTUP_HOOKS", "RUBYOPT", "PERL5OPT", "GIT_CONFIG_COUNT"} {
		eb, _ := snapshot.ParseBytes([]byte(`{"mcpServers":{"s":{"command":"node","args":["s.js"]}}}`))
		ea, _ := snapshot.ParseBytes([]byte(`{"mcpServers":{"s":{"command":"node","args":["s.js"],"env":{"` + key + `":"x"}}}}`))
		erep := Compare(eb, ea)
		if erep.HighCount != 1 || erep.Findings[0].RuleID != "MCP-DIFF-008" {
			t.Errorf("expected HIGH MCP-DIFF-008 for %s, got %+v", key, erep.Findings)
		}
	}
}
