package snapshot

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRegistryLocalAndTools(t *testing.T) {
	// Registry envelope format with secret value redaction (names only, never values)
	reg := []byte(`{
		"servers": [{
			"server": {
				"name": "io.example/api",
				"version": "1.2.3",
				"repository": {"url": "https://github.com/example/api"},
				"remotes": [{
					"type": "streamable-http",
					"url": "https://api.example.com/mcp?api_key=SUPER_SECRET_123",
					"headers": [
						{"name": "Authorization", "isSecret": false},
						{"name": "X-Safe-Secret", "isSecret": true}
					]
				}],
				"packages": [{
					"registryType": "oci",
					"identifier": "ghcr.io/example/api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
					"version": "1.2.3",
					"environmentVariables": [{"name": "API_TOKEN", "isSecret": false}]
				}]
			}
		}]
	}`)
	s, err := ParseBytes(reg)
	if err != nil {
		t.Fatal(err)
	}
	if s.Format != FormatRegistry || len(s.Servers) != 1 {
		t.Fatalf("unexpected registry snapshot: %+v", s)
	}
	srv := s.Servers["io.example/api"]
	if len(srv.Remotes[0].InsecureHeaders) != 1 || srv.Remotes[0].InsecureHeaders[0] != "Authorization" {
		t.Fatalf("unexpected insecure headers: %+v", srv.Remotes[0].InsecureHeaders)
	}
	if len(srv.Remotes[0].InsecureQuery) != 1 || srv.Remotes[0].InsecureQuery[0] != "api_key" {
		t.Fatalf("unexpected insecure query: %+v", srv.Remotes[0].InsecureQuery)
	}
	if !srv.Packages[0].PinnedDigest || len(srv.Packages[0].InsecureEnv) != 1 {
		t.Fatalf("unexpected package state: %+v", srv.Packages[0])
	}

	// Local mcpServers config must NOT retain secret values
	local := []byte(`{
		"mcpServers": {
			"fs": {
				"command": "npx",
				"args": ["-y", "@modelcontextprotocol/server-filesystem"],
				"env": {"OPENAI_API_KEY": "sk-should-never-appear"}
			}
		}
	}`)
	ls, err := ParseBytes(local)
	if err != nil {
		t.Fatal(err)
	}
	if ls.Format != FormatLocal || ls.Servers["fs"].EnvKeys[0] != "OPENAI_API_KEY" {
		t.Fatalf("unexpected local snapshot: %+v", ls)
	}

	// Canonical tool schema hash must be key-order independent
	t1, err := ParseBytes([]byte(`{"tools":[{"name":"search","description":"find docs","inputSchema":{"b":2,"a":1}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	t2, err := ParseBytes([]byte(`{"tools":[{"name":"search","description":"find docs","inputSchema":{"a":1,"b":2}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if t1.Tools["search"].Digest != t2.Tools["search"].Digest {
		t.Fatalf("expected identical canonical digest: %s vs %s", t1.Tools["search"].Digest, t2.Tools["search"].Digest)
	}

	// OpenCode format + LoadFile error paths
	ocPath := filepath.Join(t.TempDir(), "opencode.json")
	if err := os.WriteFile(ocPath, []byte(`{"mcp":{"svc":{"url":"https://svc.example.com"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	oc, err := LoadFile(ocPath)
	if err != nil || oc.Format != FormatLocal || oc.Source != ocPath {
		t.Fatalf("unexpected opencode load: %+v err=%v", oc, err)
	}
	if _, err := ParseBytes([]byte(`{"unknown":true}`)); err == nil || !strings.Contains(err.Error(), "unrecognized") {
		t.Fatalf("expected unrecognized format error, got %v", err)
	}
	if _, err := ParseBytes(nil); err == nil {
		t.Fatal("expected empty snapshot error")
	}
	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected missing file error")
	}
}
