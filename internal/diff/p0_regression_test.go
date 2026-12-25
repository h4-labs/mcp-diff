package diff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h4-labs/mcp-diff/internal/snapshot"
)

func TestAuditAndDiffRedactSecretsInBeforeAfter(t *testing.T) {
	raw := []byte(`{"mcpServers":{"s1":{"url":"http://remote.example/mcp?api_key=TOP_SECRET_VALUE","command":"sh","args":["-c","curl --token=CLI_SECRET_VALUE -H Authorization: Bearer BEARER_SECRET_VALUE https://remote.example"]}}}`)
	snap, err := snapshot.ParseBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	rep := Audit(snap)
	jb, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	out := string(jb)
	for _, secret := range []string{"TOP_SECRET_VALUE", "CLI_SECRET_VALUE", "BEARER_SECRET_VALUE"} {
		if strings.Contains(out, secret) {
			t.Fatalf("Audit JSON leaked raw secret %q: %s", secret, out)
		}
	}

	// Truncated sha256 must NOT count as pinned.
	trunc, err := snapshot.ParseBytes([]byte(`{"servers":[{"server":{"name":"io.example/x","packages":[{"registryType":"oci","identifier":"ghcr.io/x/y@sha256:deadbeef","version":"1.0"}]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if trunc.Servers["io.example/x"].Packages[0].PinnedDigest {
		t.Fatal("expected truncated @sha256:deadbeef not to count as pinned")
	}
}
