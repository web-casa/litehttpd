package defense

import (
	"strings"
	"testing"
)

func TestPresetsRoundTrip(t *testing.T) {
	names := []string{"monitor", "wp-login", "ai-strict", "high-defense", "api-protect"}
	for _, name := range names {
		p, ok := Preset(name)
		if !ok {
			t.Fatalf("preset %q not found", name)
		}
		block := RenderManagedBlock(p)
		if !strings.HasPrefix(block, BlockBegin+"\n") || !strings.HasSuffix(block, BlockEnd+"\n") {
			t.Fatalf("preset %q rendered invalid markers:\n%s", name, block)
		}
		parsed, has := ParseManagedBlock(block)
		if !has {
			t.Fatalf("preset %q failed to parse back", name)
		}
		if parsed.BotEnabled != p.BotEnabled ||
			parsed.RateLimitEnabled != p.RateLimitEnabled ||
			parsed.BruteForceEnabled != p.BruteForceEnabled ||
			parsed.AIPolicyEnabled != p.AIPolicyEnabled ||
			parsed.VerifiedBotEnabled != p.VerifiedBotEnabled ||
			parsed.SecRuleEngine != p.SecRuleEngine ||
			parsed.AISearch != p.AISearch ||
			parsed.AITrain != p.AITrain ||
			parsed.AIInput != p.AIInput ||
			parsed.AIVerify != p.AIVerify {
			t.Fatalf("preset %q round-trip mismatch:\nwant: %+v\ngot:  %+v", name, p, parsed)
		}
	}

	if _, ok := Preset("nonexistent"); ok {
		t.Fatal("expected unknown preset to return false")
	}
}

func TestRenderEmptyAndAltcha(t *testing.T) {
	if out := RenderManagedBlock(SitePolicy{}); out != "" {
		t.Fatalf("expected empty block for disabled policy, got %q", out)
	}

	p := SitePolicy{
		BotEnabled:           true,
		BotMode:              "always",
		BotProvider:          "altcha",
		BotDifficulty:        18,
		BotTTL:               7200,
		BotAction:            "deny",
		BotEscalate:          "firewall",
		BotPreset:            "ai-bots",
		AltchaMaxNumber:      100000,
		AltchaInvisible:      false,
		RateLimitEnabled:     true,
		RateLimitCount:       30,
		RateLimitWindow:      60,
		BruteForceEnabled:    true,
		BruteForceAttempts:   3,
		BruteForceWindow:     120,
		BruteForceAction:     "block",
		BruteForceProtectURL: "/admin/login",
		AIPolicyEnabled:      true,
		AISearch:             "payment",
		AITrain:              "challenge",
		AIInput:              "no",
		AISignal:             false,
		AILicense:            "/license.xml",
		AIVerify:             "spoof-deny",
		VerifiedBotEnabled:   true,
		VerifiedBotSigPolicy: "strict",
		SecRuleEngine:        "DetectionOnly",
	}
	rendered := RenderManagedBlock(p)
	for _, want := range []string{
		"BotChallengeProvider altcha",
		"AltchaMaxNumber 100000",
		"AltchaInvisible Off",
		"RateLimit 30/60",
		"BruteForceAction block",
		"BruteForceProtectPath /admin/login",
		"AIPolicy search=payment ai-train=challenge ai-input=deny",
		"AIPolicySignal Off",
		"AIPolicyLicense /license.xml",
		"SecRuleEngine DetectionOnly",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered block missing %q:\n%s", want, rendered)
		}
	}

	got, ok := ParseManagedBlock(rendered)
	if !ok || got.AltchaMaxNumber != 100000 || got.AltchaInvisible || got.AISearch != "payment" || got.AITrain != "challenge" {
		t.Fatalf("unexpected parse result: ok=%v got=%+v", ok, got)
	}
}

func TestParseEdgeCases(t *testing.T) {
	if _, ok := ParseManagedBlock("RewriteEngine On\n"); ok {
		t.Fatal("expected hasBlock=false without markers")
	}
	if _, ok := ParseManagedBlock(BlockBegin + "\nBotChallenge On\n"); ok {
		t.Fatal("expected hasBlock=false for unclosed block")
	}
	if _, ok := ParseManagedBlock(BlockBegin); ok {
		t.Fatal("expected hasBlock=false for marker without newline")
	}
	if _, ok := ParseManagedBlock("# note " + BlockBegin + "\nBotChallenge On\n" + BlockEnd + "\n"); ok {
		t.Fatal("marker inside comment prefix must not match")
	}

	raw := BlockBegin + "\n" +
		"# user comment inside\n" +
		"SoloToken\n" +
		"RateLimit 10/2m\n" +
		"RateLimit 5/1h\n" +
		"RateLimit bad\n" +
		"RateLimit 0/10s\n" +
		"RateLimit 10/0s\n" +
		"AIPolicy Off\n" +
		"AIPolicy search=allow badtoken foo=bar\n" +
		BlockEnd + "\n"
	p, ok := ParseManagedBlock(raw)
	if !ok {
		t.Fatal("expected parse success")
	}
	if p.RateLimitCount != 5 || p.RateLimitWindow != 3600 {
		t.Fatalf("unexpected parsed rate limit: %d/%d", p.RateLimitCount, p.RateLimitWindow)
	}
	if !p.AIPolicyEnabled || p.AISearch != "yes" {
		t.Fatalf("unexpected parsed AI policy: %+v", p)
	}
}

func TestMergeManagedBlockPreservesUserRules(t *testing.T) {
	userBefore := "# Top comment\nOptions -Indexes\n"
	userAfter := "\n# Custom rewrite\nRewriteEngine On\nRewriteRule ^old$ /new [R=301,L]\n"

	// 1. Prepend when absent.
	p1, _ := Preset("monitor")
	merged := MergeManagedBlock(userBefore+userAfter, p1)
	if !strings.HasPrefix(merged, BlockBegin) || !strings.Contains(merged, "Options -Indexes") || !strings.Contains(merged, "RewriteRule ^old$ /new [R=301,L]") {
		t.Fatalf("prepend merge corrupted rules:\n%s", merged)
	}

	// 2. Empty existing content.
	if out := MergeManagedBlock("", p1); out != RenderManagedBlock(p1) {
		t.Fatalf("expected rendered block for empty file, got:\n%s", out)
	}

	// 3. Empty policy when no block exists.
	if out := MergeManagedBlock(userBefore, SitePolicy{}); out != userBefore {
		t.Fatalf("expected untouched content, got %q", out)
	}

	// 4. Replace only managed block in the middle.
	p2, _ := Preset("high-defense")
	existing := userBefore + RenderManagedBlock(p1) + userAfter
	replaced := MergeManagedBlock(existing, p2)
	if !strings.HasPrefix(replaced, userBefore) || !strings.HasSuffix(replaced, userAfter) {
		t.Fatalf("replace merge modified user content:\n%s", replaced)
	}
	if !strings.Contains(replaced, "BotChallengeMode always") {
		t.Fatalf("replace merge missing new policy:\n%s", replaced)
	}
	if strings.Count(replaced, BlockBegin) != 1 || strings.Count(replaced, BlockEnd) != 1 {
		t.Fatalf("expected exactly one managed block:\n%s", replaced)
	}

	// 5. Remove managed block when disabling everything (middle, only, start, end).
	removed := MergeManagedBlock(existing, SitePolicy{})
	if strings.Contains(removed, BlockBegin) || !strings.Contains(removed, "Options -Indexes") || !strings.Contains(removed, "RewriteEngine On") {
		t.Fatalf("remove merge failed:\n%s", removed)
	}
	if out := MergeManagedBlock(RenderManagedBlock(p1), SitePolicy{}); out != "" {
		t.Fatalf("expected empty string removing sole block, got %q", out)
	}
	if out := MergeManagedBlock(RenderManagedBlock(p1)+"Header set X-A 1\n", SitePolicy{}); out != "Header set X-A 1\n" {
		t.Fatalf("unexpected remove-at-start output: %q", out)
	}
	if out := MergeManagedBlock("Header set X-A 1\n"+RenderManagedBlock(p1), SitePolicy{}); out != "Header set X-A 1\n" {
		t.Fatalf("unexpected remove-at-end output: %q", out)
	}
	// Inline marker text without line start must be treated as user content (not a managed block).
	inline := "Header set X-A 1 " + BlockBegin + "\nBotChallenge On\n"
	if _, has := ParseManagedBlock(inline); has {
		t.Fatal("inline marker text must not parse as a managed block")
	}
	prepended := MergeManagedBlock(inline, p2)
	if !strings.HasPrefix(prepended, RenderManagedBlock(p2)) || !strings.Contains(prepended, inline) {
		t.Fatalf("expected inline user content preserved after prepended block, got %q", prepended)
	}
	// Stray # END marker must fail MergeManagedBlockStrict and leave MergeManagedBlock unchanged.
	strayEnd := "Header set X-A 1\n" + BlockEnd + "\n"
	if _, err := MergeManagedBlockStrict(strayEnd, p2); err == nil {
		t.Fatal("expected MergeManagedBlockStrict error on stray end marker")
	}
	if out := MergeManagedBlock(strayEnd, p2); out != strayEnd {
		t.Fatalf("expected MergeManagedBlock to leave malformed file untouched, got %q", out)
	}
}

func TestHardeningLosslessAndStrictMarkers(t *testing.T) {
	// 1. RateLimit options + unmodeled directives/comments preserved losslessly.
	raw := BlockBegin + "   \n" +
		"RateLimit 120/2m burst=15 action=challenge key=ip\n" +
		"CustomDirective foo bar\n" +
		"# keep me\n" +
		"SoloFlag\n" +
		BlockEnd + "\t\n"
	pol, ok := ParseManagedBlock(raw)
	if !ok {
		t.Fatal("expected valid block with trailing horizontal whitespace on markers")
	}
	if !pol.RateLimitEnabled || pol.RateLimitCount != 120 || pol.RateLimitWindow != 120 || pol.RateLimitBurst != 15 || pol.RateLimitAction != "challenge" {
		t.Fatalf("unexpected rate limit parse: %+v", pol)
	}
	if len(pol.PreservedLines) != 3 {
		t.Fatalf("expected 3 preserved lines, got %v", pol.PreservedLines)
	}
	rendered := RenderManagedBlock(pol)
	for _, want := range []string{
		"RateLimit 120/120 burst=15 action=challenge key=ip",
		"CustomDirective foo bar",
		"# keep me",
		"SoloFlag",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered missing %q:\n%s", want, rendered)
		}
	}
	// Only PreservedLines must NOT be treated as empty.
	onlyPreserved := SitePolicy{PreservedLines: []string{"CustomRule 1"}}
	if RenderManagedBlock(onlyPreserved) == "" {
		t.Fatal("policy with PreservedLines must not render empty")
	}

	// 2. Strict marker matching rejects trailing non-whitespace tokens.
	annotated := BlockBegin + " notes\nBotChallenge On\n" + BlockEnd + " extra\n"
	if _, has := ParseManagedBlock(annotated); has {
		t.Fatal("marker with trailing non-whitespace tokens must not match")
	}

	// 3. Malformed markers rejected by MergeManagedBlockStrict.
	p, _ := Preset("monitor")
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"unclosed", BlockBegin + "\nBotChallenge On\n"},
		{"no-newline-begin", BlockBegin},
		{"nested", BlockBegin + "\n" + BlockBegin + "\n" + BlockEnd + "\n"},
		{"duplicate", RenderManagedBlock(p) + "\n" + RenderManagedBlock(p)},
		{"stray-end", BlockEnd + "\n"},
	} {
		if _, err := MergeManagedBlockStrict(tc.src, p); err == nil {
			t.Fatalf("case %s: expected error", tc.name)
		}
		if out := MergeManagedBlock(tc.src, p); out != tc.src {
			t.Fatalf("case %s: MergeManagedBlock must leave input untouched, got %q", tc.name, out)
		}
	}

	// 4. Reject control/delimiter characters in BruteForceProtectURL, AILicense, RateLimitAction, PreservedLines.
	for _, bad := range []SitePolicy{
		{BruteForceEnabled: true, BruteForceProtectURL: "/login\nAllow from all"},
		{BruteForceEnabled: true, BruteForceProtectURL: "/login#comment"},
		{BruteForceEnabled: true, BruteForceProtectURL: "/login{x}"},
		{AIPolicyEnabled: true, AILicense: "/lic\r.xml"},
		{RateLimitEnabled: true, RateLimitCount: 10, RateLimitWindow: 60, RateLimitAction: "bad{act}"},
		{PreservedLines: []string{"Bad\x00Line"}},
		{PreservedLines: []string{BlockEnd}},
	} {
		if _, err := MergeManagedBlockStrict("", bad); err == nil {
			t.Fatalf("expected validation error for policy %+v", bad)
		}
	}

	// 5. Preserve user blank lines on insert and remove.
	withLeading := "\n\nHeader set X-A 1\n"
	inserted, err := MergeManagedBlockStrict(withLeading, p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(inserted, withLeading) {
		t.Fatalf("expected leading blank lines preserved on insert, got %q", inserted)
	}
	removed, err := MergeManagedBlockStrict("\nA\n\n"+RenderManagedBlock(p)+"\n\nB\n", SitePolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if removed != "\nA\n\n\nB\n" {
		t.Fatalf("expected user blank lines preserved on remove, got %q", removed)
	}
	removedEnd, err := MergeManagedBlockStrict("A\n\n"+RenderManagedBlock(p), SitePolicy{})
	if err != nil || removedEnd != "A\n" {
		t.Fatalf("expected single trailing newline on remove-at-end, got %q err=%v", removedEnd, err)
	}
	// Overflow guard on parseRateLimitSpec.
	if _, _, ok := parseRateLimitSpec("10/999999999999999999h"); ok {
		t.Fatal("expected overflow rejected in parseRateLimitSpec")
	}
}

func TestSnippets(t *testing.T) {
	snips := Snippets()
	if len(snips) < 15 {
		t.Fatalf("expected rich snippet library, got %d", len(snips))
	}
	wantCats := map[string]bool{
		"wordpress":      false,
		"proxy-security": false,
		"headers":        false,
		"redirects":      false,
		"caching":        false,
		"defense-5d":     false,
		"access-control": false,
		"php":            false,
	}
	seenIDs := map[string]bool{}
	for _, s := range snips {
		if s.ID == "" || seenIDs[s.ID] {
			t.Fatalf("invalid or duplicate snippet id %q", s.ID)
		}
		seenIDs[s.ID] = true
		if s.TitleZH == "" || s.TitleEN == "" || s.Code == "" {
			t.Fatalf("snippet %q missing required fields", s.ID)
		}
		if _, ok := wantCats[s.Category]; !ok {
			t.Fatalf("snippet %q has unexpected category %q", s.ID, s.Category)
		}
		wantCats[s.Category] = true
	}
	for cat, found := range wantCats {
		if !found {
			t.Fatalf("missing snippet category %q", cat)
		}
	}
}
