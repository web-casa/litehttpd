package fieldmeta

import "testing"

func TestCatalogSizeAndCompleteness(t *testing.T) {
	all := All()
	if len(all) < 45 {
		t.Fatalf("expected at least 45 fields, got %d", len(all))
	}

	validSections := map[string]bool{
		SectionGeneral:     true,
		SectionCompression: true,
		SectionTuning:      true,
		SectionQUIC:        true,
		SectionSecurity:    true,
		SectionSSL:         true,
		SectionProxy:       true,
		SectionExtApp:      true,
		SectionDefense:     true,
	}
	validReload := map[string]bool{
		ReloadGraceful:      true,
		ReloadPolicyInstant: true,
	}
	seenKeys := make(map[string]bool, len(all))
	for _, f := range all {
		if f.Key == "" {
			t.Fatalf("field with empty key")
		}
		if seenKeys[f.Key] {
			t.Fatalf("duplicate key %q", f.Key)
		}
		seenKeys[f.Key] = true
		if !validSections[f.Section] {
			t.Fatalf("field %q has invalid section %q", f.Key, f.Section)
		}
		if f.LabelZH == "" || f.LabelEN == "" || f.DescZH == "" || f.DescEN == "" {
			t.Fatalf("field %q missing bilingual label/desc", f.Key)
		}
		if len(f.Scope) == 0 {
			t.Fatalf("field %q missing scope", f.Key)
		}
		if f.ConfigFile == "" {
			t.Fatalf("field %q missing config file", f.Key)
		}
		if !validReload[f.ReloadMode] {
			t.Fatalf("field %q invalid reload mode %q", f.Key, f.ReloadMode)
		}
		if f.Min != nil && f.Max != nil && *f.Min > *f.Max {
			t.Fatalf("field %q has min %d > max %d", f.Key, *f.Min, *f.Max)
		}
	}
}

func TestByKeyAndDefensiveCopies(t *testing.T) {
	required := []string{
		"persistConn",
		"enableBrCompress",
		"zstdAutoUpdateStatic",
		"compressibleTypes",
		"sslProtocol",
		"enableSpdy",
		"respBuffer",
		"maxConns",
		"backlog",
		"HTAccessStatCacheTTL",
		"BotChallengeDifficulty",
		"perClientConnLimit",
	}
	for _, key := range required {
		f, ok := ByKey(key)
		if !ok {
			t.Fatalf("required key %q not found", key)
		}
		if f.Key != key {
			t.Fatalf("got key %q, want %q", f.Key, key)
		}
	}

	f, ok := ByKey("  botchallengedifficulty ")
	if !ok {
		t.Fatal("expected case-insensitive lookup to succeed")
	}
	f.Scope[0] = "mutated"
	*f.Min = 999
	*f.Max = 1000

	f2, _ := ByKey("BotChallengeDifficulty")
	if f2.Scope[0] == "mutated" || *f2.Min == 999 || *f2.Max == 1000 {
		t.Fatal("ByKey must return defensive copies")
	}

	if _, ok := ByKey("nonExistentKey"); ok {
		t.Fatal("expected missing key to return false")
	}

	all := All()
	all[0].Scope[0] = "mutated"
	all2 := All()
	if all2[0].Scope[0] == "mutated" {
		t.Fatal("All must return defensive copies")
	}
}

func TestBySection(t *testing.T) {
	comp := BySection("compression")
	if len(comp) < 8 {
		t.Fatalf("expected >=8 compression fields, got %d", len(comp))
	}
	for _, f := range comp {
		if f.Section != SectionCompression {
			t.Fatalf("unexpected section %q", f.Section)
		}
	}
	if empty := BySection("unknown"); len(empty) != 0 {
		t.Fatalf("expected empty slice for unknown section, got %d", len(empty))
	}
}

func TestEffectiveValue(t *testing.T) {
	ef := EffectiveValue("respBuffer", "1", "0")
	if ef.Effective != "0" || ef.Source != "vhost" || ef.Default != "0" {
		t.Fatalf("unexpected vhost override: %+v", ef)
	}

	ef = EffectiveValue("respBuffer", "1", "  ")
	if ef.Effective != "1" || ef.Source != "server" {
		t.Fatalf("unexpected server override: %+v", ef)
	}

	ef = EffectiveValue("zstdAutoUpdateStatic", "", "")
	if ef.Effective != "0" || ef.Source != "default" {
		t.Fatalf("unexpected default fallback: %+v", ef)
	}

	ef = EffectiveValue("unknownKey", "", "")
	if ef.Effective != "" || ef.Source != "default" || ef.Default != "" {
		t.Fatalf("unexpected unknown key result: %+v", ef)
	}
}
