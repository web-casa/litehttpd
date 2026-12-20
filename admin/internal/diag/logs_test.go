package diag

import (
	"strings"
	"testing"
)

func TestRedactLogLineExpandedPatterns(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		secret string
	}{
		{"json_unclosed_quote", `{"token": "trunc_secret_abc123`, "trunc_secret_abc123"},
		{"json_unclosed_backslash", `{"api_key": "trunc_escape\`, "trunc_escape"},
		{"bare_bearer", `auth failed for Bearer eyJhbGciOiJIUzI1NiJ9.abcdef`, "eyJhbGciOiJIUzI1NiJ9.abcdef"},
		{"openai_sk", `upstream rejected sk-proj1234567890abcdef`, "sk-proj1234567890abcdef"},
		{"github_ghp", `bad credential ghp_0123456789abcdef0123`, "ghp_0123456789abcdef0123"},
		{"slack_xoxb", `webhook xoxb-1234567890-abcdef123456`, "xoxb-1234567890-abcdef123456"},
		{"google_aiza", `key=AIzaSyA1234567890abcdefghij`, "AIzaSyA1234567890abcdefghij"},
		{"aws_akia", `failed AKIAIOSFODNN7EXAMPLE in env`, "AKIAIOSFODNN7EXAMPLE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactLogLine(tc.in)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("secret %q leaked in redacted output: %q", tc.secret, got)
			}
		})
	}
}
