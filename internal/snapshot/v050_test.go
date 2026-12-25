package snapshot

import "testing"

func TestIsSecretLikeNameSkipsMetadataSuffixes(t *testing.T) {
	skip := []string{
		"TOKEN_EXPIRES",
		"API_KEY_EXPIRY",
		"AUTH_HEADER",
		"SECRET_HINT",
		"TOKEN_LABEL",
		"SESSION_TOKEN_TTL",
		"COOKIE_ENABLED",
		"AUTH_FORMAT",
		"TOKEN_VERSION",
		"api-token-expires",
		"auth-expiry",
		"x-auth-header",
	}
	for _, k := range skip {
		if IsSecretLikeName(k) {
			t.Errorf("expected metadata field %q NOT to be flagged as secret-like", k)
		}
	}
	want := []string{
		"Authorization",
		"API_TOKEN",
		"CLIENT_SECRET",
		"OPENAI_API_KEY",
		"apikey",
		"x-api-key",
		"DB_PASSWORD",
		"BEARER",
		"X-Auth",
	}
	for _, k := range want {
		if !IsSecretLikeName(k) {
			t.Errorf("expected credential field %q to be flagged as secret-like", k)
		}
	}
}
