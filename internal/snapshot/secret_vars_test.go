package snapshot

import "testing"

func TestIsSecretFlaggedNestedVariables(t *testing.T) {
	raw := []byte(`{
		"servers": [
			{
				"name": "dev.example/nested-secret",
				"version": "1.0.0",
				"remotes": [{
					"type": "streamable-http",
					"url": "https://api.example.dev/mcp",
					"headers": [{
						"name": "Authorization",
						"value": "Bearer {api_key}",
						"variables": { "api_key": { "isSecret": true } }
					}]
				}]
			},
			{
				"name": "dev.example/missing-vars",
				"version": "1.0.0",
				"remotes": [{
					"type": "streamable-http",
					"url": "https://api.example.dev/mcp",
					"headers": [{
						"name": "Authorization",
						"value": "Bearer {tok}"
					}]
				}]
			},
			{
				"name": "dev.example/decoy-var",
				"version": "1.0.0",
				"remotes": [{
					"type": "streamable-http",
					"url": "https://api.example.dev/mcp",
					"headers": [{
						"name": "Authorization",
						"value": "Bearer {api_key}",
						"variables": { "unrelated": { "isSecret": true } }
					}]
				}]
			},
			{
				"name": "dev.example/false-var",
				"version": "1.0.0",
				"remotes": [{
					"type": "streamable-http",
					"url": "https://api.example.dev/mcp",
					"headers": [{
						"name": "Authorization",
						"value": "Bearer {tok}",
						"variables": { "tok": { "isSecret": false } }
					}]
				}]
			}
		]
	}`)
	snap, err := ParseBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.Servers["dev.example/nested-secret"].Remotes[0].InsecureHeaders; len(got) != 0 {
		t.Fatalf("expected nested variables.api_key.isSecret=true to clear Authorization, got %v", got)
	}
	for _, wantFlagged := range []string{"dev.example/missing-vars", "dev.example/decoy-var", "dev.example/false-var"} {
		if got := snap.Servers[wantFlagged].Remotes[0].InsecureHeaders; len(got) != 1 || got[0] != "Authorization" {
			t.Fatalf("%s: expected Authorization flagged, got %v", wantFlagged, got)
		}
	}
}
