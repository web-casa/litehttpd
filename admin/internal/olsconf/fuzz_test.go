package olsconf

import (
	"strings"
	"testing"
)

func FuzzOLSConfRoundTrip(f *testing.F) {
	seeds := []string{
		"",
		"# comment only\n",
		"httpdWorkers 2\n",
		"virtualhost app {\n  vhRoot /var/www/app\n  configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf\n}\n",
		"rewrite {\n  enable 1\n  rules <<<END_rules\n  RewriteEngine On\n  RewriteRule ^/(.*)$ http://app/$1 [P,L]\n  END_rules\n}\n",
		"module cache { ls_enabled 1 }\n",
		"context /api/ {\n  type proxy\n  handler backend_1\n  extraHeaders <<<END_extraHeaders\n  set X-Test \"hello\"\n  END_extraHeaders\n}\n",
		"vhssl {\n  keyFile /etc/ssl/private/k.pem\n  certFile /etc/ssl/certs/c.pem\n  certChain 1\n}\n",
		"unclosed {\n  a 1\n",
		"rules <<<END_rules\nRewriteEngine On\n",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 64*1024 {
			return
		}
		doc, err := Parse(input)
		if err != nil {
			return
		}
		rendered := Render(doc)
		if rendered != input {
			t.Fatalf("lossless round-trip mismatch:\ninput:    %q\nrendered: %q", input, rendered)
		}
		// ExtractVHostDetail must never panic on any parsed document.
		_ = ExtractVHostDetail(doc)

		// ValidateDirectiveValue must always reject control chars, delimiters, and heredoc markers.
		if err := ValidateDirectiveValue(input); err == nil {
			if strings.ContainsAny(input, "\n\r\x00{}#") || strings.Contains(input, "<<<") {
				t.Fatalf("ValidateDirectiveValue accepted dangerous input %q", input)
			}
		}
	})
}
