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

func TestOpenCodeArrayCommandAndClaudeProjectsAndPins(t *testing.T) {
	// OpenCode array command form + extra args merge cleanly.
	ocRaw := []byte(`{"mcp":{"fs":{"command":["npx","-y","@scope/pkg@1.2.3"],"args":["/work"]}}}`)
	oc, err := ParseBytes(ocRaw)
	if err != nil {
		t.Fatalf("opencode array command parse failed: %v", err)
	}
	fs := oc.Servers["fs"]
	if fs.Command != "npx" || len(fs.Args) != 3 || fs.Args[0] != "-y" || fs.Args[2] != "/work" {
		t.Fatalf("unexpected OpenCode command/args: cmd=%q args=%v", fs.Command, fs.Args)
	}

	// Claude Code top-level mcpServers + projects.<path>.mcpServers (with collision namespacing).
	ccRaw := []byte(`{
		"mcpServers":{"shared":{"command":"uvx","args":["srv@1.0.0"]}},
		"projects":{
			"/repo/a":{"mcpServers":{"shared":{"command":"npx","args":["other"]},"onlyA":{"url":"https://a.example/mcp"}}},
			"/repo/b":{"mcpServers":{"bad":123}}
		}
	}`)
	cc, err := ParseBytes(ccRaw)
	if err != nil {
		t.Fatalf("claude projects merge failed: %v", err)
	}
	if _, ok := cc.Servers["shared"]; !ok {
		t.Fatalf("missing top-level shared server: %+v", cc.Servers)
	}
	if _, ok := cc.Servers["/repo/a:shared"]; !ok {
		t.Fatalf("expected colliding project server namespaced as /repo/a:shared: %+v", cc.Servers)
	}
	if _, ok := cc.Servers["onlyA"]; !ok {
		t.Fatalf("missing non-colliding project server onlyA: %+v", cc.Servers)
	}

	// Standalone projects-only Claude config.
	onlyProj := []byte(`{"projects":{"/repo/z":{"mcpServers":{"zsrv":{"url":"https://z.example/mcp"}}}}}`)
	zp, err := ParseBytes(onlyProj)
	if err != nil || zp.Format != FormatLocal || len(zp.Servers) != 1 {
		t.Fatalf("projects-only Claude config failed: %+v err=%v", zp, err)
	}

	// IsSecretLikeName filters metadata suffixes while flagging real secret keys.
	if !IsSecretLikeName("GITHUB_TOKEN") || IsSecretLikeName("TOKEN_EXPIRES") || IsSecretLikeName("AUTH_HEADER") {
		t.Fatal("IsSecretLikeName misclassified credential vs metadata suffix")
	}

	// hasValidSHA256Pin rejects truncated or non-hex digests and accepts exact 64-hex pins.
	good := strings.Repeat("a1", 32)
	if !hasValidSHA256Pin("ghcr.io/x/y@sha256:"+good, "") || !hasValidSHA256Pin("", "sha256:"+good) {
		t.Fatal("expected valid 64-hex sha256 pin accepted")
	}
	if hasValidSHA256Pin("ghcr.io/x/y@sha256:"+good+"ff", "") || hasValidSHA256Pin("ghcr.io/x/y@sha256:abcd", "") {
		t.Fatal("expected overlong/truncated sha256 pin rejected")
	}
}

func TestZedWindsurfGeminiAndCodexTOML(t *testing.T) {
	// 1. Zed context_servers with nested command object (must retain env key names only, never values).
	zedRaw := []byte(`{
		"context_servers": {
			"local-zed": {
				"command": {
					"path": "npx",
					"args": ["-y", "@acme/zed-mcp@1.0.0"],
					"env": {"ZED_API_KEY": "sk-zed-never-stored"}
				},
				"args": ["--root", "/repo"]
			},
			"remote-zed": {
				"url": "https://zed.example.com/mcp",
				"headers": {"Authorization": "Bearer zed-secret"}
			}
		}
	}`)
	zs, err := ParseBytes(zedRaw)
	if err != nil {
		t.Fatalf("Zed context_servers parse failed: %v", err)
	}
	if zs.Format != FormatLocal || len(zs.Servers) != 2 {
		t.Fatalf("unexpected Zed snapshot: %+v", zs)
	}
	lz := zs.Servers["local-zed"]
	if lz.Command != "npx" || len(lz.Args) != 4 || lz.Args[0] != "-y" || lz.Args[3] != "/repo" {
		t.Fatalf("unexpected Zed command/args: cmd=%q args=%v", lz.Command, lz.Args)
	}
	if len(lz.EnvKeys) != 1 || lz.EnvKeys[0] != "ZED_API_KEY" {
		t.Fatalf("unexpected Zed env keys: %v", lz.EnvKeys)
	}
	rz := zs.Servers["remote-zed"]
	if rz.URL != "https://zed.example.com/mcp" || len(rz.HeaderKeys) != 1 || rz.HeaderKeys[0] != "Authorization" {
		t.Fatalf("unexpected Zed remote entry: %+v", rz)
	}

	// 2. Windsurf / Gemini CLI URL & header field aliases (serverUrl, httpUrl, endpoint, http_headers).
	aliasesRaw := []byte(`{
		"mcpServers": {
			"ws": {"serverUrl": "https://ws.example.com/mcp", "http_headers": {"X-Api-Key": "secret-ws"}},
			"gm": {"httpUrl": "https://gm.example.com/mcp", "headers": {"X-Auth": "secret-gm"}},
			"ep": {"endpoint": "https://ep.example.com/mcp"}
		}
	}`)
	as, err := ParseBytes(aliasesRaw)
	if err != nil {
		t.Fatalf("aliases parse failed: %v", err)
	}
	if as.Servers["ws"].URL != "https://ws.example.com/mcp" || as.Servers["ws"].HeaderKeys[0] != "X-Api-Key" {
		t.Fatalf("unexpected Windsurf entry: %+v", as.Servers["ws"])
	}
	if as.Servers["gm"].URL != "https://gm.example.com/mcp" || as.Servers["gm"].HeaderKeys[0] != "X-Auth" {
		t.Fatalf("unexpected Gemini entry: %+v", as.Servers["gm"])
	}
	if as.Servers["ep"].URL != "https://ep.example.com/mcp" {
		t.Fatalf("unexpected endpoint entry: %+v", as.Servers["ep"])
	}

	// 3. OpenAI Codex CLI config.toml (multiline args, env subtable, quoted server name, inline http_headers, dotted key).
	tomlRaw := []byte(`
model = "gpt-5"

[mcp_servers.fs]
command = "npx"
args = [
  "-y",
  "@modelcontextprotocol/server-filesystem@1.0.0",
  "/tmp/work" # trailing comment
]
env.NODE_EXTRA_CA_CERTS = "/tmp/ca.pem"

[mcp_servers.fs.env]
OPENAI_API_KEY = "sk-codex-super-secret"

[mcp_servers."remote.api"]
url = "https://api.example.com/mcp"
http_headers = { "Authorization" = "Bearer codex-bearer-secret", "X-Tenant" = "acme" }

[mcp_servers."remote.api".headers]
X-Extra = "hdr-secret"
`)
	cs, err := ParseBytes(tomlRaw)
	if err != nil {
		t.Fatalf("Codex TOML parse failed: %v", err)
	}
	if cs.Format != FormatLocal || len(cs.Servers) != 2 {
		t.Fatalf("unexpected Codex snapshot: %+v", cs)
	}
	fs := cs.Servers["fs"]
	if fs.Command != "npx" || len(fs.Args) != 3 || fs.Args[2] != "/tmp/work" {
		t.Fatalf("unexpected Codex fs command/args: cmd=%q args=%v", fs.Command, fs.Args)
	}
	if len(fs.EnvKeys) != 2 || fs.EnvKeys[0] != "NODE_EXTRA_CA_CERTS" || fs.EnvKeys[1] != "OPENAI_API_KEY" {
		t.Fatalf("unexpected Codex fs envKeys: %v", fs.EnvKeys)
	}
	rem := cs.Servers["remote.api"]
	if rem.URL != "https://api.example.com/mcp" || len(rem.HeaderKeys) != 3 {
		t.Fatalf("unexpected Codex remote.api: %+v", rem)
	}
	// Ensure no raw secret value ever appears anywhere in parsed ServerEntry.
	for _, secret := range []string{"sk-codex-super-secret", "codex-bearer-secret", "hdr-secret"} {
		for _, srv := range cs.Servers {
			if strings.Contains(srv.Command, secret) || strings.Contains(srv.URL, secret) {
				t.Fatalf("raw secret %q leaked into ServerEntry %+v", secret, srv)
			}
			for _, a := range srv.Args {
				if strings.Contains(a, secret) {
					t.Fatalf("raw secret %q leaked into Args %v", secret, srv.Args)
				}
			}
			for _, k := range append(append([]string(nil), srv.EnvKeys...), srv.HeaderKeys...) {
				if strings.Contains(k, secret) {
					t.Fatalf("raw secret %q leaked into keys %v", secret, k)
				}
			}
		}
	}

	// 4. Invalid UTF-8 bytes must fail cleanly without panicking.
	if _, err := ParseBytes([]byte{0xff, 0xfe, '[', 'm', 'c', 'p'}); err == nil {
		t.Fatal("expected error for invalid UTF-8 input")
	}
}
