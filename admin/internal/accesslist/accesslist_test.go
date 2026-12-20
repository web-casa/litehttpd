package accesslist

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestSHA512CryptDrepperVectors(t *testing.T) {
	// Official test vectors from Ulrich Drepper's SHA-crypt specification.
	vectors := []struct {
		name     string
		password string
		setting  string
		want     string
	}{
		{
			name:     "default-5000",
			password: "Hello world!",
			setting:  "$6$saltstring",
			want:     "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
		},
		{
			name:     "rounds-10000-truncated-salt",
			password: "Hello world!",
			setting:  "$6$rounds=10000$saltstringsaltstring",
			want:     "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.",
		},
		{
			name:     "rounds-5000-truncated-salt",
			password: "This is just a test",
			setting:  "$6$rounds=5000$toolongsaltstring",
			want:     "$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0",
		},
		{
			name:     "rounds-1400-long-password",
			password: "a very much longer text to encrypt.  This one even stretches over morethan one line.",
			setting:  "$6$rounds=1400$anotherlongsaltstring",
			want:     "$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1",
		},
		{
			name:     "rounds-77777-short-salt",
			password: "we have a short salt string but not a short password",
			setting:  "$6$rounds=77777$short",
			want:     "$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0",
		},
		{
			name:     "rounds-clamped-min-1000",
			password: "the minimum number is still observed",
			setting:  "$6$rounds=10$roundstoolow",
			want:     "$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX.",
		},
		// Password lengths around the 64-byte SHA-512 block boundary, cross-checked
		// against `openssl passwd -6 -salt saltsixteenchars <pw>`.
		{
			name:     "key-len-63",
			password: "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijk",
			setting:  "$6$saltsixteenchars",
			want:     "$6$saltsixteenchars$yVKpNHoiGb8XVOdP5pP8vJxhODxk0TEm1B4ZzlSQnFWWBVUM4sOHu7i2AcADPjm7DVLAyGzjo3G4Nf7.pj353.",
		},
		{
			name:     "key-len-64",
			password: "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijkl",
			setting:  "$6$saltsixteenchars",
			want:     "$6$saltsixteenchars$PggjPcxqCwITMhFUU9iQElLNwpVWBIt63BXZ/YTNamuiXplPT7yYpSJ3D7ekdiZdyRwKaTWnYmj9KYbbm3xrU/",
		},
		{
			name:     "key-len-65",
			password: "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklm",
			setting:  "$6$saltsixteenchars",
			want:     "$6$saltsixteenchars$7gZlYYQV6/f8EXWXKziKpwIw1zCWlqcnPprg8ZgnePpxvUkW5hxw1Tsnp7qbbdSRjOIWHLBdiOk0nZXyjGA8i1",
		},
		{
			name:     "key-len-128",
			password: "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwx",
			setting:  "$6$saltsixteenchars",
			want:     "$6$saltsixteenchars$ZFw9y6yqrliMJ2hisR1GYAiEB.z0NRGSt11Dx0wBQbGHzFsEZB6ti7m/l.G9A/x5Eeh7i.EWj9cCOvUSPo7J7.",
		},
	}

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CryptSHA512(tc.password, tc.setting)
			if err != nil {
				t.Fatalf("CryptSHA512 failed: %v", err)
			}
			if got != tc.want {
				t.Fatalf("mismatch:\n got: %s\nwant: %s", got, tc.want)
			}
			if !VerifyPassword(tc.password, tc.want) {
				t.Fatalf("VerifyPassword returned false for valid vector")
			}
			if VerifyPassword(tc.password+"x", tc.want) {
				t.Fatalf("VerifyPassword returned true for wrong password")
			}
		})
	}

	// Preserve official Drepper rounds=123456 vector via internal helper while
	// verifying public CryptSHA512/VerifyPassword enforce the DoS ceiling.
	const drepper123456 = "$6$rounds=123456$asaltof16chars..$BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwcelCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1"
	if got := computeSHA512Crypt([]byte("a short string"), []byte("asaltof16chars.."), 123456, true); got != drepper123456 {
		t.Fatalf("Drepper 123456 vector mismatch:\n got: %s\nwant: %s", got, drepper123456)
	}
	for _, setting := range []string{
		"$6$rounds=123456$asaltof16chars..",
		"$6$rounds=999999999$salt",
		"$6$rounds=999999999999999999999999$salt",
	} {
		if _, err := CryptSHA512("a short string", setting); err == nil {
			t.Fatalf("expected CryptSHA512 to reject excessive rounds in %q", setting)
		}
		if VerifyPassword("a short string", setting+"$hash") {
			t.Fatalf("expected VerifyPassword to return false for excessive rounds in %q", setting)
		}
	}
}

func TestHashPasswordAndAPR1(t *testing.T) {
	h, err := HashPassword("s3cr3t-pass!")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$6$rounds=10000$") {
		t.Fatalf("unexpected $6$ hash format: %s", h)
	}
	parts := strings.Split(h, "$")
	if len(parts) != 5 || len(parts[3]) != 16 || len(parts[4]) != 86 {
		t.Fatalf("unexpected $6$ field lengths: %v", parts)
	}
	if !VerifyPassword("s3cr3t-pass!", h) {
		t.Fatal("VerifyPassword failed for generated $6$ hash")
	}
	if VerifyPassword("wrong", h) {
		t.Fatal("VerifyPassword accepted wrong password")
	}
	if _, rerr := HashPasswordWithRounds("abc", 4999); !errors.Is(rerr, ErrValidation) {
		t.Fatalf("expected ErrValidation for rounds < 5000, got %v", rerr)
	}
	if _, rerr := HashPasswordWithRounds("abc", 100001); !errors.Is(rerr, ErrValidation) {
		t.Fatalf("expected ErrValidation for rounds > 100000, got %v", rerr)
	}

	apr, err := HashAPR1("legacy-pass")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(apr, "$apr1$") {
		t.Fatalf("unexpected $apr1$ hash: %s", apr)
	}
	if !VerifyPassword("legacy-pass", apr) {
		t.Fatal("VerifyPassword failed for generated $apr1$ hash")
	}
	if VerifyPassword("nope", apr) {
		t.Fatal("VerifyPassword accepted wrong password for $apr1$")
	}
	// Cross-checked against `openssl passwd -apr1 -salt 12345678 "legacy-pass"`.
	aprVec, err := CryptAPR1("legacy-pass", "$apr1$12345678")
	if err != nil {
		t.Fatal(err)
	}
	if aprVec != "$apr1$12345678$CaW4jQj4xaZXZBSVhTelz1" {
		t.Fatalf("APR1 vector mismatch: got %s", aprVec)
	}
	// Cross-checked against `openssl passwd -6 -salt saltstringsaltst "Hello world!"`.
	osslVec, err := CryptSHA512("Hello world!", "$6$saltstringsaltst")
	if err != nil {
		t.Fatal(err)
	}
	if osslVec != "$6$saltstringsaltst$e.3mR68CqZEpesEX1HlFZT6sEanSOjM/b5UoDyDo00a8syek2cJldMjrbtKP86.FJvzluVR7nc3DNzelAwTxj." {
		t.Fatalf("OpenSSL SHA-512 vector mismatch: got %s", osslVec)
	}
}

func TestNormalizePathPrefixesAndPresets(t *testing.T) {
	got, err := NormalizePathPrefixes([]string{"/", "/admin", "/api/v1/", "/admin/"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/", "/admin/", "/api/v1/"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"", "admin", "/admin/../etc", "/a//b", "/a b", "/a\nb", "/a?x=1", "/a#f", "/a{b}", "/a\\b"} {
		if _, err := NormalizePathPrefixes([]string{bad}); !errors.Is(err, ErrValidation) {
			t.Fatalf("NormalizePathPrefixes(%q) expected ErrValidation, got %v", bad, err)
		}
	}

	presets := PresetNames()
	if len(presets) != 4 {
		t.Fatalf("expected 4 presets, got %v", presets)
	}
	for _, p := range presets {
		cidrs, ok := LookupPresetCIDRs(p)
		if !ok || len(cidrs) == 0 {
			t.Fatalf("preset %q missing or empty", p)
		}
		for _, c := range cidrs {
			if _, err := ValidateCIDROrIP(c); err != nil {
				t.Fatalf("preset %q contains invalid CIDR %q: %v", p, c, err)
			}
		}
	}
	// Mutating returned slice must not mutate built-in preset.
	c1, _ := LookupPresetCIDRs(PresetLoopback)
	c1[0] = "9.9.9.9/32"
	c2, _ := LookupPresetCIDRs(PresetLoopback)
	if c2[0] == "9.9.9.9/32" {
		t.Fatal("LookupPresetCIDRs returned mutable internal slice")
	}
}

func TestManagerCRUDAPIKeySanitizationAndRollback(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := &Manager{Store: st}
	ctx := context.Background()
	en := true

	al, keys, err := mgr.Create(ctx, CreateRequest{
		Name:        "Admin Gate",
		Description: "Internal admin protection",
		IPMode:      IPModeAllow,
		IPCIDRs:     []string{"203.0.113.10", "198.51.100.0/24"},
		Presets:     []string{PresetPrivateRFC1918, PresetLoopback},
		BasicUsers: []BasicUserInput{
			{Username: "alice", Password: "alice-password", Enabled: &en, Note: "owner"},
		},
		APIKeyLabels:   []string{"ci-bot"},
		PathPrefixes:   []string{"/admin"},
		AuthRealmTitle: "LiteHTTPD Admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(al.ID, "al_") || len(al.ID) != 15 {
		t.Fatalf("unexpected id: %q", al.ID)
	}
	if al.PathPrefixes[0] != "/admin/" {
		t.Fatalf("expected normalized /admin/, got %v", al.PathPrefixes)
	}
	if al.BasicUsers[0].PasswordHash != "" || al.APIKeys[0].KeyHash != "" {
		t.Fatal("Create must return sanitized AccessList without hashes")
	}
	if len(keys) != 1 || !strings.HasPrefix(keys[0].Entry.ID, "lhtk_") || keys[0].Secret == "" {
		t.Fatalf("unexpected CreatedAPIKey: %+v", keys)
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte(keys[0].Entry.ID+":"+keys[0].Secret))
	if keys[0].BasicAuth != wantBasic {
		t.Fatalf("unexpected BasicAuth header: got %q want %q", keys[0].BasicAuth, wantBasic)
	}

	// Verify file permissions (0600) and plaintext secret absent from disk.
	diskBytes, err := os.ReadFile(st.Path(StoreFile))
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(st.Path(StoreFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected access_lists.json mode 0600, got %o", info.Mode().Perm())
	}
	diskStr := string(diskBytes)
	if strings.Contains(diskStr, "alice-password") || strings.Contains(diskStr, keys[0].Secret) {
		t.Fatal("plaintext password or API key secret leaked to disk")
	}

	// List/Get must be sanitized; GetRaw must contain valid $6$ hashes.
	listed, err := mgr.List()
	if err != nil || len(listed) != 1 || listed[0].BasicUsers[0].PasswordHash != "" || listed[0].APIKeys[0].KeyHash != "" {
		t.Fatalf("List returned unsanitized data or error: %+v %v", listed, err)
	}
	raw, err := mgr.GetRaw(al.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("alice-password", raw.BasicUsers[0].PasswordHash) {
		t.Fatal("persisted basic user hash did not verify")
	}
	if !VerifyPassword(keys[0].Secret, raw.APIKeys[0].KeyHash) {
		t.Fatal("persisted API key hash did not verify")
	}

	htp := string(RenderHtpasswd(raw))
	if !strings.Contains(htp, "alice:$6$") || !strings.Contains(htp, keys[0].Entry.ID+":$6$") {
		t.Fatalf("unexpected htpasswd output:\n%s", htp)
	}
	realm, ac, err := BuildOLSConfig("mysite", raw)
	if err != nil {
		t.Fatal(err)
	}
	if realm == nil || realm.Name != RealmPrefix+al.ID || realm.UserDBLocation != "$SERVER_ROOT/conf/vhosts/mysite/"+HtpasswdFilename {
		t.Fatalf("unexpected realm: %+v", realm)
	}
	if ac == nil || ac.Deny != "ALL" || !strings.Contains(ac.Allow, "10.0.0.0/8") || !strings.Contains(ac.Allow, "203.0.113.10") {
		t.Fatalf("unexpected accessControl: %+v", ac)
	}

	// Delete referenced must refuse unless force == true.
	if derr := mgr.Delete(ctx, al.ID, []string{"mysite"}, false); !errors.Is(derr, ErrReferenced) {
		t.Fatalf("expected ErrReferenced, got %v", derr)
	}

	// Failing OnChange must roll back access_lists.json cleanly.
	syncErr := errors.New("sync boom")
	mgr.OnChange = func(_ context.Context, _ *AccessList) error { return syncErr }
	newName := "ShouldRollback"
	if _, uerr := mgr.Update(ctx, al.ID, UpdateRequest{Name: &newName}); !errors.Is(uerr, syncErr) {
		t.Fatalf("expected sync error, got %v", uerr)
	}
	after, _ := mgr.Get(al.ID)
	if after.Name != "Admin Gate" {
		t.Fatalf("expected rollback to preserve name, got %q", after.Name)
	}
	mgr.OnChange = nil

	// Force delete succeeds.
	if derr := mgr.Delete(ctx, al.ID, []string{"mysite"}, true); derr != nil {
		t.Fatalf("force delete failed: %v", derr)
	}
}

func TestPreventLastCredentialRemovalAndLockedHelpers(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := &Manager{Store: st}
	ctx := context.Background()
	en := true
	dis := false

	al, keys, err := mgr.Create(ctx, CreateRequest{
		Name:   "AuthOnly",
		IPMode: IPModeOff,
		BasicUsers: []BasicUserInput{
			{Username: "alice", Password: "alice-password", Enabled: &en},
		},
		APIKeyLabels: []string{"ci"},
	})
	if err != nil {
		t.Fatal(err)
	}
	keyID := keys[0].Entry.ID

	// Removing user while API key remains enabled is allowed.
	if _, rerr := mgr.RemoveBasicUser(ctx, al.ID, "alice"); rerr != nil {
		t.Fatalf("expected RemoveBasicUser with remaining API key to succeed, got %v", rerr)
	}
	// Revoking the last remaining credential when ip_mode=off must be rejected.
	if _, rerr := mgr.RevokeAPIKey(ctx, al.ID, keyID); !errors.Is(rerr, ErrConflict) {
		t.Fatalf("expected ErrConflict revoking last API key with ip_mode=off, got %v", rerr)
	}
	// Add a user, revoke the key, then refuse removing or disabling the last user.
	if _, aerr := mgr.AddBasicUser(ctx, al.ID, BasicUserInput{Username: "bob", Password: "bob-password", Enabled: &en}); aerr != nil {
		t.Fatal(aerr)
	}
	if _, rerr := mgr.RevokeAPIKey(ctx, al.ID, keyID); rerr != nil {
		t.Fatalf("expected RevokeAPIKey with remaining basic user to succeed, got %v", rerr)
	}
	if _, rerr := mgr.RemoveBasicUser(ctx, al.ID, "bob"); !errors.Is(rerr, ErrConflict) {
		t.Fatalf("expected ErrConflict removing last basic user with ip_mode=off, got %v", rerr)
	}
	if _, aerr := mgr.AddBasicUser(ctx, al.ID, BasicUserInput{Username: "bob", Enabled: &dis}); !errors.Is(aerr, ErrConflict) {
		t.Fatalf("expected ErrConflict disabling last basic user with ip_mode=off, got %v", aerr)
	}
	// Update clearing all basic users while ip_mode=off must be rejected.
	if _, uerr := mgr.Update(ctx, al.ID, UpdateRequest{BasicUsers: []BasicUserInput{}}); !errors.Is(uerr, ErrConflict) {
		t.Fatalf("expected ErrConflict clearing last credential via Update, got %v", uerr)
	}
	// Switching to IP allow rules allows removing the last credential cleanly.
	allowMode := IPModeAllow
	if _, uerr := mgr.Update(ctx, al.ID, UpdateRequest{
		IPMode:     &allowMode,
		IPCIDRs:    []string{"192.0.2.1/32"},
		BasicUsers: []BasicUserInput{},
	}); uerr != nil {
		t.Fatalf("expected Update with IP rules and no creds to succeed, got %v", uerr)
	}

	// Verify WithLock + GetRawLocked + DeleteLocked contract.
	if lerr := mgr.WithLock(ctx, func() error {
		got, gerr := mgr.GetRawLocked(al.ID)
		if gerr != nil {
			return gerr
		}
		if got.ID != al.ID {
			t.Fatalf("unexpected ID %s", got.ID)
		}
		if derr := mgr.DeleteLocked(al.ID, []string{"edge"}, false); !errors.Is(derr, ErrReferenced) {
			t.Fatalf("expected ErrReferenced from DeleteLocked, got %v", derr)
		}
		return mgr.DeleteLocked(al.ID, nil, false)
	}); lerr != nil {
		t.Fatalf("WithLock workflow failed: %v", lerr)
	}
	if _, gerr := mgr.Get(al.ID); !errors.Is(gerr, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteLocked, got %v", gerr)
	}
}

func TestEdgeAuthValidationCRUDRenderAndSanitization(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := &Manager{Store: st}
	ctx := context.Background()

	// Generate a valid Ed25519 public key (43-char canonical unpadded base64url).
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	al, _, err := mgr.Create(ctx, CreateRequest{
		Name:             "EdgeNative",
		IPMode:           IPModeOff,
		EdgeAuthMode:     EdgeAuthModeNative,
		EdgeAPIKeyHeader: "X-Custom-Edge-Key",
		EdgeJWT: &EdgeJWTConfig{
			Enabled:     true,
			Mode:        EdgeJWTModeEdDSA,
			EdDSAPubKey: pubB64,
			Issuer:      "https://auth.example.com",
			Audience:    "api.example.com",
			LeewaySec:   30,
			Header:      "X-JWT",
		},
	})
	if err != nil {
		t.Fatalf("Create with EdgeAuth failed: %v", err)
	}
	if al.EdgeAuthMode != EdgeAuthModeNative || al.EdgeJWT == nil || al.EdgeJWT.HasHS256Secret {
		t.Fatalf("unexpected EdgeAuth state: %+v", al)
	}

	// Add Edge API key: secret returned once, SHA256Hex stripped from API views, plaintext absent from disk.
	updated, createdKey, err := mgr.AddEdgeAPIKey(ctx, al.ID, "worker-1", "120/60s")
	if err != nil {
		t.Fatalf("AddEdgeAPIKey failed: %v", err)
	}
	if !strings.HasPrefix(createdKey.Entry.ID, "edgk_") || len(createdKey.Entry.ID) != 13 {
		t.Fatalf("unexpected edge key id: %q", createdKey.Entry.ID)
	}
	if !strings.HasPrefix(createdKey.Secret, "lhtek_") || len(createdKey.Secret) != 49 {
		t.Fatalf("unexpected edge key secret format (len=%d)", len(createdKey.Secret))
	}
	if createdKey.Entry.SHA256Hex != "" || updated.EdgeAPIKeys[0].SHA256Hex != "" {
		t.Fatal("SHA256Hex must be stripped from sanitized EdgeAPIKey responses")
	}
	wantSum := sha256.Sum256([]byte(createdKey.Secret))
	wantHex := hex.EncodeToString(wantSum[:])

	diskBytes, err := os.ReadFile(st.Path(StoreFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(diskBytes), createdKey.Secret) {
		t.Fatal("plaintext Edge API key secret leaked to access_lists.json")
	}
	if !strings.Contains(string(diskBytes), wantHex) {
		t.Fatal("expected SHA-256 hex verifier persisted in access_lists.json")
	}

	gotSan, err := mgr.Get(al.ID)
	if err != nil || gotSan.EdgeAPIKeys[0].SHA256Hex != "" {
		t.Fatalf("Get must strip SHA256Hex: %+v %v", gotSan, err)
	}
	raw, err := mgr.GetRaw(al.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !HasEdgeAuth(raw) {
		t.Fatal("expected HasEdgeAuth(raw) == true")
	}

	block, err := RenderEdgeAuthHtaccessBlock(raw)
	if err != nil {
		t.Fatalf("RenderEdgeAuthHtaccessBlock failed: %v", err)
	}
	for _, want := range []string{
		EdgeAuthBlockBegin,
		"EdgeApiKeyHeader X-Custom-Edge-Key",
		"EdgeApiKey sha256:" + wantHex + " label=worker-1 rate=120/60s",
		"EdgeJwtVerify eddsa:pub:" + pubB64 + " iss=https://auth.example.com aud=api.example.com leeway=30 header=X-JWT",
		EdgeAuthBlockEnd,
	} {
		if !strings.Contains(block, want) {
			t.Fatalf("rendered block missing %q:\n%s", want, block)
		}
	}

	// Deleting the Edge API key is allowed while EdgeJWT remains enabled.
	if _, derr := mgr.DeleteEdgeAPIKey(ctx, al.ID, createdKey.Entry.ID); derr != nil {
		t.Fatalf("DeleteEdgeAPIKey failed: %v", derr)
	}
	// Adding a second key and disabling JWT, then refusing removal of the last key when ip_mode=off.
	_, lastKey, err := mgr.AddEdgeAPIKey(ctx, al.ID, "solo", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, uerr := mgr.Update(ctx, al.ID, UpdateRequest{EdgeJWT: &EdgeJWTConfig{Enabled: false}}); uerr != nil {
		t.Fatalf("clearing EdgeJWT while key exists failed: %v", uerr)
	}
	if _, derr := mgr.DeleteEdgeAPIKey(ctx, al.ID, lastKey.Entry.ID); !errors.Is(derr, ErrConflict) {
		t.Fatalf("expected ErrConflict deleting last Edge API key with ip_mode=off, got %v", derr)
	}

	// hs256_file mode keeps HasHS256Secret true in Sanitized() and renders hs256:file:<path>.
	hsList, _, err := mgr.Create(ctx, CreateRequest{
		Name:         "EdgeHS256File",
		IPMode:       IPModeOff,
		EdgeAuthMode: EdgeAuthModeNative,
		EdgeJWT: &EdgeJWTConfig{
			Enabled:         true,
			Mode:            EdgeJWTModeHS256File,
			HS256SecretFile: "/usr/local/lsws/conf/vhosts/api/lht_jwt.secret",
		},
	})
	if err != nil {
		t.Fatalf("Create with hs256_file failed: %v", err)
	}
	if hsList.EdgeJWT == nil || !hsList.EdgeJWT.HasHS256Secret {
		t.Fatalf("expected HasHS256Secret=true for hs256_file mode, got %+v", hsList.EdgeJWT)
	}
	hsRaw, _ := mgr.GetRaw(hsList.ID)
	hsBlock, err := RenderEdgeAuthHtaccessBlock(hsRaw)
	if err != nil || !strings.Contains(hsBlock, "EdgeJwtVerify hs256:file:/usr/local/lsws/conf/vhosts/api/lht_jwt.secret") {
		t.Fatalf("unexpected hs256_file block: %q err=%v", hsBlock, err)
	}

	// Off mode renders empty string.
	offCopy := hsRaw
	offCopy.EdgeAuthMode = EdgeAuthModeOff
	if offBlock, rerr := RenderEdgeAuthHtaccessBlock(offCopy); rerr != nil || offBlock != "" {
		t.Fatalf("expected empty block for off mode, got %q err=%v", offBlock, rerr)
	}

	// Invalid Ed25519 keys, inline HS256 secrets, bad paths, bad headers, bad labels, bad rate limits must fail.
	allZeroB64 := base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	// Non-canonical trailing bits in 43rd base64url char ('B' sets low bit).
	nonCanon := pubB64[:42] + "B"
	badJWTs := []*EdgeJWTConfig{
		{Enabled: true, Mode: "hs256", EdDSAPubKey: "supersecret"},
		{Enabled: true, Mode: "hs256:inline-secret"},
		{Enabled: true, Mode: EdgeJWTModeEdDSA, EdDSAPubKey: "short"},
		{Enabled: true, Mode: EdgeJWTModeEdDSA, EdDSAPubKey: allZeroB64},
		{Enabled: true, Mode: EdgeJWTModeEdDSA, EdDSAPubKey: nonCanon},
		{Enabled: true, Mode: EdgeJWTModeHS256File, HS256SecretFile: "relative/conf/jwt.secret"},
		{Enabled: true, Mode: EdgeJWTModeHS256File, HS256SecretFile: "/etc/passwd"},
		{Enabled: true, Mode: EdgeJWTModeHS256File, HS256SecretFile: "/usr/local/lsws/conf/../etc/passwd"},
		{Enabled: true, Mode: EdgeJWTModeHS256File, HS256SecretFile: "/usr/local/lsws/conf/bad space/jwt.secret"},
		{Enabled: true, Mode: EdgeJWTModeEdDSA, EdDSAPubKey: pubB64, LeewaySec: 301},
		{Enabled: true, Mode: EdgeJWTModeEdDSA, EdDSAPubKey: pubB64, Header: "Bad Header"},
	}
	for i, bad := range badJWTs {
		if verr := ValidateEdgeJWTConfig(bad); !errors.Is(verr, ErrValidation) {
			t.Fatalf("case %d: expected ErrValidation for %+v, got %v", i, bad, verr)
		}
	}
	for _, badRate := range []string{"0/60s", "10/0s", "1000001/60s", "10/86401s", "10/60m", "abc"} {
		if _, rerr := ValidateEdgeAPIKeyRateLimit(badRate); !errors.Is(rerr, ErrValidation) {
			t.Fatalf("expected ErrValidation for rate %q, got %v", badRate, rerr)
		}
	}
	if _, herr := ValidateEdgeAPIKeyHeader("Bad Header!"); !errors.Is(herr, ErrValidation) {
		t.Fatalf("expected ErrValidation for bad header, got %v", herr)
	}
	if lerr := ValidateEdgeAPIKeyLabel("bad label!"); !errors.Is(lerr, ErrValidation) {
		t.Fatalf("expected ErrValidation for bad label, got %v", lerr)
	}
	if _, _, aerr := mgr.AddEdgeAPIKey(ctx, al.ID, "bad label!", ""); !errors.Is(aerr, ErrValidation) {
		t.Fatalf("expected ErrValidation from AddEdgeAPIKey for bad label, got %v", aerr)
	}
}
