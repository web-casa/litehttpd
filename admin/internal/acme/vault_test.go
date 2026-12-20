package acme

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestVaultCRUDMaskingAndKeyLifecycle(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVault(st)

	// Empty list before any provider is created.
	list, err := v.List()
	if err != nil || len(list) != 0 {
		t.Fatalf("expected empty list, got %v err=%v", list, err)
	}

	// Create Cloudflare, Aliyun, and Webhook providers.
	cfView, err := v.Create(DNSProviderInput{
		Name: "cf-prod",
		Type: ProviderTypeCloudflare,
		Cloudflare: &CloudflareCredentials{
			APIToken: "cf_secret_token_value_12345",
			ZoneID:   "023e105f4ecef8ad9ca31a8372d0c353",
		},
	})
	if err != nil {
		t.Fatalf("create cloudflare: %v", err)
	}
	if !providerIDRE.MatchString(cfView.ID) {
		t.Fatalf("unexpected provider ID %q", cfView.ID)
	}
	if !strings.Contains(cfView.MaskedSummary, "configured") || strings.Contains(cfView.MaskedSummary, "cf_secret_token") {
		t.Fatalf("cloudflare view leaked credential or bad mask: %+v", cfView)
	}

	aliView, err := v.Create(DNSProviderInput{
		Name: "aliyun-prod",
		Type: ProviderTypeAliyun,
		Aliyun: &AliyunCredentials{
			AccessKeyID:     "LTAI5tABCDEFGH12345",
			AccessKeySecret: "ali_super_secret_key_999",
			DomainName:      "example.com",
		},
	})
	if err != nil {
		t.Fatalf("create aliyun: %v", err)
	}
	if aliView.MaskedSummary != "LTAI****" || aliView.ZoneHint != "example.com" {
		t.Fatalf("unexpected aliyun masked view: %+v", aliView)
	}

	whView, err := v.Create(DNSProviderInput{
		Name: "webhook-local",
		Type: ProviderTypeWebhook,
		Webhook: &WebhookCredentials{
			EndpointURL:   "http://127.0.0.1:9999/dns-hook/secret-path?token=querysecret123",
			AllowLoopback: boolPtr(true),
			BearerToken:   "bearer_secret_xyz",
			HMACSecret:    "hmac_secret_xyz",
		},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}
	if whView.MaskedSummary != "http://127.0.0.1:9999/•••" || !whView.AllowLoopback {
		t.Fatalf("webhook view must redact path+query and preserve allow_loopback: %+v", whView)
	}

	// Ensure on-disk JSON does NOT contain plaintext secrets.
	encRaw, err := os.ReadFile(st.Path(dnsProvidersFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"cf_secret_token_value_12345", "ali_super_secret_key_999", "querysecret123", "bearer_secret_xyz", "hmac_secret_xyz"} {
		if strings.Contains(string(encRaw), needle) {
			t.Fatalf("vault file contains plaintext %q", needle)
		}
	}

	// Check strict 0600 permissions on both key and encrypted JSON.
	if info, serr := os.Stat(st.Path(secretsKeyFile)); serr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets.key mode must be 0600, got %v err=%v", info, serr)
	}
	if info, serr := os.Stat(st.Path(dnsProvidersFile)); serr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("dns_providers.enc.json mode must be 0600, got %v err=%v", info, serr)
	}

	// Update same type with empty credential fields preserves existing credentials.
	updatedCF, err := v.Update(cfView.ID, DNSProviderInput{
		Name:       "cf-prod-renamed",
		Type:       ProviderTypeCloudflare,
		Cloudflare: &CloudflareCredentials{ZoneID: "023e105f4ecef8ad9ca31a8372d0c353"},
	})
	if err != nil {
		t.Fatalf("update cf preserving creds: %v", err)
	}
	if updatedCF.Name != "cf-prod-renamed" {
		t.Fatalf("expected renamed provider, got %+v", updatedCF)
	}
	prov, _, err := v.ResolveProvider(cfView.ID)
	if err != nil {
		t.Fatalf("resolve cf: %v", err)
	}
	cfProv, ok := prov.(*CloudflareProvider)
	if !ok || cfProv.apiToken != "cf_secret_token_value_12345" {
		t.Fatalf("expected preserved API token after update")
	}

	// Switching type without credentials for the new type MUST fail.
	if _, uerr := v.Update(cfView.ID, DNSProviderInput{Type: ProviderTypeAliyun}); !errors.Is(uerr, ErrInvalidProvider) {
		t.Fatalf("expected ErrInvalidProvider when switching type without creds, got %v", uerr)
	}

	// List & Get return redacted views.
	listed, err := v.List()
	if err != nil || len(listed) != 3 {
		t.Fatalf("expected 3 providers, got %d err=%v", len(listed), err)
	}
	gotAli, err := v.Get(aliView.ID)
	if err != nil || gotAli.Name != "aliyun-prod" {
		t.Fatalf("Get aliyun failed: %+v %v", gotAli, err)
	}
	rawJSON, _ := json.Marshal(listed)
	for _, needle := range []string{"cf_secret_token", "ali_super_secret", "querysecret123", "secret-path", "bearer_secret", "hmac_secret"} {
		if strings.Contains(string(rawJSON), needle) {
			t.Fatalf("List JSON leaked secret %q: %s", needle, rawJSON)
		}
	}

	// RotateKey increments key_version and keeps all records decryptable.
	if rerr := v.RotateKey(); rerr != nil {
		t.Fatalf("RotateKey failed: %v", rerr)
	}
	var vf vaultFile
	if rerr := st.ReadJSON(dnsProvidersFile, &vf); rerr != nil {
		t.Fatal(rerr)
	}
	if vf.KeyVersion != 2 {
		t.Fatalf("expected key_version=2 after rotation, got %d", vf.KeyVersion)
	}
	if _, _, rerr := v.ResolveProvider(whView.ID); rerr != nil {
		t.Fatalf("ResolveProvider after rotation failed: %v", rerr)
	}

	// Delete refusal when referenced by cert_meta.json, and allowed with force=true.
	if werr := st.WriteJSON(certMetaFilePath, certMetaFile{
		Certs: []CertMeta{{
			CertID:        "_wildcard.example.com",
			Domains:       []string{"*.example.com"},
			Challenge:     ChallengeDNS01,
			DNSProviderID: cfView.ID,
			CertPath:      filepath.Join(dir, "acme", "certs", "_wildcard.example.com", "fullchain.pem"),
		}},
	}); werr != nil {
		t.Fatal(werr)
	}
	if derr := v.Delete(cfView.ID, false); !errors.Is(derr, ErrProviderInUse) {
		t.Fatalf("expected ErrProviderInUse, got %v", derr)
	}
	if derr := v.Delete(cfView.ID, true); derr != nil {
		t.Fatalf("expected force delete to succeed, got %v", derr)
	}
	if _, gerr := v.Get(cfView.ID); !errors.Is(gerr, ErrProviderNotFound) {
		t.Fatalf("expected ErrProviderNotFound after delete, got %v", gerr)
	}
}

func TestVaultFailClosedMissingAndCorruptKey(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVault(st)

	created, err := v.Create(DNSProviderInput{
		Name:       "cf",
		Type:       ProviderTypeCloudflare,
		Cloudflare: &CloudflareCredentials{APIToken: "tok_test_value"},
	})
	if err != nil {
		t.Fatal(err)
	}
	origEnc, err := os.ReadFile(st.Path(dnsProvidersFile))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Delete secrets.key -> List, Create, Get, Resolve must fail closed and NOT recreate key!
	keyPath := st.Path(secretsKeyFile)
	origKey, _ := os.ReadFile(keyPath)
	if rerr := os.Remove(keyPath); rerr != nil {
		t.Fatal(rerr)
	}
	if _, err := v.List(); !errors.Is(err, ErrVaultKeyMissing) {
		t.Fatalf("expected ErrVaultKeyMissing from List, got %v", err)
	}
	if _, err := v.Create(DNSProviderInput{
		Name:       "cf2",
		Type:       ProviderTypeCloudflare,
		Cloudflare: &CloudflareCredentials{APIToken: "tok_new"},
	}); !errors.Is(err, ErrVaultKeyMissing) {
		t.Fatalf("expected ErrVaultKeyMissing from Create, got %v", err)
	}
	if _, serr := os.Stat(keyPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("vault must NEVER regenerate missing secrets.key when enc file exists")
	}

	// 2. Wrong key length -> ErrVaultKeyCorrupt.
	if werr := store.AtomicWrite(keyPath, []byte("short"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if _, _, err := v.ResolveProvider(created.ID); !errors.Is(err, ErrVaultKeyCorrupt) {
		t.Fatalf("expected ErrVaultKeyCorrupt for short key, got %v", err)
	}

	// 3. Unsafe permissions (0644) -> ErrVaultKeyCorrupt.
	if werr := store.AtomicWrite(keyPath, origKey, 0o644); werr != nil {
		t.Fatal(werr)
	}
	if _, err := v.Get(created.ID); !errors.Is(err, ErrVaultKeyCorrupt) {
		t.Fatalf("expected ErrVaultKeyCorrupt for 0644 key, got %v", err)
	}

	// 4. Wrong 32-byte key -> GCM authentication failure.
	otherKey := make([]byte, vaultKeyBytes)
	if _, rerr := rand.Read(otherKey); rerr != nil {
		t.Fatal(rerr)
	}
	if werr := store.AtomicWrite(keyPath, otherKey, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if _, _, err := v.ResolveProvider(created.ID); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}

	// Ensure original enc file stayed intact.
	afterEnc, _ := os.ReadFile(st.Path(dnsProvidersFile))
	if !bytes.Equal(afterEnc, origEnc) {
		t.Fatal("dns_providers.enc.json was unexpectedly modified")
	}
}

func TestVaultRejectsSSRFWebhookURLs(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v := NewVault(st)
	bad := []WebhookCredentials{
		{EndpointURL: "http://127.0.0.1:8080/hook", AllowLoopback: boolPtr(false)},
		{EndpointURL: "https://127.0.0.1:8080/hook", AllowLoopback: boolPtr(false)},
		{EndpointURL: "https://10.0.0.1/hook", AllowLoopback: boolPtr(true)},
		{EndpointURL: "https://169.254.169.254/latest/meta-data", AllowLoopback: boolPtr(true)},
		{EndpointURL: "https://user:pass@dns.example.com/hook", AllowLoopback: boolPtr(false)},
		{EndpointURL: "http://dns.example.com/hook", AllowLoopback: boolPtr(true)},
		{EndpointURL: "https://dns.example.com/hook#frag", AllowLoopback: boolPtr(false)},
	}
	for _, tc := range bad {
		if _, cerr := v.Create(DNSProviderInput{
			Name:    "bad-wh",
			Type:    ProviderTypeWebhook,
			Webhook: &tc,
		}); !errors.Is(cerr, ErrInvalidProvider) {
			t.Fatalf("expected rejection for %+v, got %v", tc, cerr)
		}
	}
}

func TestVaultCrashSafeKeyRotationRedactionAndFieldPreservation(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVault(st)

	// 1. Short Aliyun AccessKeyID (<8 chars) is fully masked.
	shortAli, err := v.Create(DNSProviderInput{
		Name: "ali-short",
		Type: ProviderTypeAliyun,
		Aliyun: &AliyunCredentials{
			AccessKeyID:     "LTAI123",
			AccessKeySecret: "secret-val",
			DomainName:      "example.com",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if shortAli.MaskedSummary != "••••" {
		t.Fatalf("expected full mask for short AccessKeyID, got %q", shortAli.MaskedSummary)
	}
	if got := redactWebhookURL("://bad-url-secret"); got != "configured (••••)" {
		t.Fatalf("expected generic mask on invalid webhook URL, got %q", got)
	}
	if got := redactWebhookURL("https://hook.example.com/secret/token?a=b#c"); got != "https://hook.example.com/•••" {
		t.Fatalf("expected host-only redacted webhook URL, got %q", got)
	}

	// 2. Same-type updates preserve ZoneID, DomainName, EndpointURL, and AllowLoopback=true when omitted.
	cfView, err := v.Create(DNSProviderInput{
		Name: "cf-keep",
		Type: ProviderTypeCloudflare,
		Cloudflare: &CloudflareCredentials{
			APIToken: "cf_tok_123456",
			ZoneID:   "023e105f4ecef8ad9ca31a8372d0c353",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfUpd, err := v.Update(cfView.ID, DNSProviderInput{
		Name:       "cf-keep-2",
		Type:       ProviderTypeCloudflare,
		Cloudflare: &CloudflareCredentials{},
	})
	if err != nil || cfUpd.ZoneHint != "023e105f4ecef8ad9ca31a8372d0c353" {
		t.Fatalf("expected Cloudflare ZoneID preserved, got %+v err=%v", cfUpd, err)
	}

	aliUpd, err := v.Update(shortAli.ID, DNSProviderInput{
		Name:   "ali-short-2",
		Type:   ProviderTypeAliyun,
		Aliyun: &AliyunCredentials{},
	})
	if err != nil || aliUpd.ZoneHint != "example.com" {
		t.Fatalf("expected Aliyun DomainName preserved, got %+v err=%v", aliUpd, err)
	}

	whView, err := v.Create(DNSProviderInput{
		Name: "wh-keep",
		Type: ProviderTypeWebhook,
		Webhook: &WebhookCredentials{
			EndpointURL:   "http://127.0.0.1:9123/hook/path-secret",
			AllowLoopback: boolPtr(true),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	whUpd, err := v.Update(whView.ID, DNSProviderInput{
		Name:    "wh-keep-2",
		Type:    ProviderTypeWebhook,
		Webhook: &WebhookCredentials{},
	})
	if err != nil || !whUpd.AllowLoopback || whUpd.MaskedSummary != "http://127.0.0.1:9123/•••" {
		t.Fatalf("expected webhook AllowLoopback=true and EndpointURL preserved, got %+v err=%v", whUpd, err)
	}
	// Explicit AllowLoopback=false must take effect (and reject loopback URL).
	if _, uerr := v.Update(whView.ID, DNSProviderInput{
		Name:    "wh-keep-3",
		Type:    ProviderTypeWebhook,
		Webhook: &WebhookCredentials{AllowLoopback: boolPtr(false)},
	}); !errors.Is(uerr, ErrInvalidProvider) {
		t.Fatalf("expected explicit allow_loopback=false to reject loopback URL, got %v", uerr)
	}

	// 3. Simulated crash BEFORE dns_providers.enc.json commit:
	//    secrets.key.next exists, enc still decrypts with secrets.key -> orphan removed, old key kept.
	nextKeyPath := st.Path(secretsNextKeyFile)
	keyPath := st.Path(secretsKeyFile)
	oldKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	orphanKey := make([]byte, vaultKeyBytes)
	if _, rerr := rand.Read(orphanKey); rerr != nil {
		t.Fatal(rerr)
	}
	if werr := store.AtomicWrite(nextKeyPath, orphanKey, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if listed, lerr := v.List(); lerr != nil || len(listed) != 3 {
		t.Fatalf("expected recovery with old key, got len=%d err=%v", len(listed), lerr)
	}
	if _, serr := os.Stat(nextKeyPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("expected orphaned secrets.key.next removed")
	}
	curKeyAfter, _ := os.ReadFile(keyPath)
	if !bytes.Equal(curKeyAfter, oldKey) {
		t.Fatal("expected secrets.key unchanged when enc file still matches old key")
	}

	// 4. Simulated crash AFTER dns_providers.enc.json commit:
	//    secrets.key.next exists, enc encrypted with nextKey, secrets.key still holds oldKey -> promoted cleanly!
	var vf vaultFile
	if rerr := st.ReadJSON(dnsProvidersFile, &vf); rerr != nil {
		t.Fatal(rerr)
	}
	newKey := make([]byte, vaultKeyBytes)
	if _, rerr := rand.Read(newKey); rerr != nil {
		t.Fatal(rerr)
	}
	newProviders := make([]vaultProvider, len(vf.Providers))
	for i, rec := range vf.Providers {
		p, derr := decryptPayload(oldKey, rec)
		if derr != nil {
			t.Fatal(derr)
		}
		nb, cb, eerr := encryptPayload(newKey, rec.ID, rec.Type, p)
		if eerr != nil {
			t.Fatal(eerr)
		}
		rec.KeyVersion = vf.KeyVersion + 1
		rec.Nonce = nb
		rec.Ciphertext = cb
		newProviders[i] = rec
	}
	if werr := store.AtomicWrite(nextKeyPath, newKey, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if werr := st.WriteJSON(dnsProvidersFile, vaultFile{KeyVersion: vf.KeyVersion + 1, Providers: newProviders}); werr != nil {
		t.Fatal(werr)
	}
	if _, _, rerr := v.ResolveProvider(cfView.ID); rerr != nil {
		t.Fatalf("expected recovery promoting secrets.key.next, got %v", rerr)
	}
	promotedKey, _ := os.ReadFile(keyPath)
	if !bytes.Equal(promotedKey, newKey) {
		t.Fatal("expected secrets.key promoted to newKey")
	}
	if _, serr := os.Stat(nextKeyPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("expected secrets.key.next removed after promotion")
	}
}

func TestVaultV34ProvidersCRUDPreserveAndRedaction(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v := NewVault(st)

	// 1. Hetzner Cloud DNS create, redact, update preserving omitted secret/endpoint, resolve.
	hcView, err := v.Create(DNSProviderInput{
		Name: "hetzner-prod",
		Type: ProviderTypeHetzner,
		Hetzner: &HetznerCredentials{
			APIToken: "hc_vault_token_secret_123",
			Zone:     "example.com.",
			Endpoint: "https://dns-proxy.example.com/v1/",
		},
	})
	if err != nil {
		t.Fatalf("create hetzner: %v", err)
	}
	if hcView.ZoneHint != "example.com" || !strings.Contains(hcView.MaskedSummary, "configured") || strings.Contains(hcView.MaskedSummary, "hc_vault_token") {
		t.Fatalf("unexpected hetzner view: %+v", hcView)
	}
	hcUpd, err := v.Update(hcView.ID, DNSProviderInput{
		Name:    "hetzner-prod-2",
		Type:    ProviderTypeHetzner,
		Hetzner: &HetznerCredentials{},
	})
	if err != nil || hcUpd.ZoneHint != "example.com" || hcUpd.Name != "hetzner-prod-2" {
		t.Fatalf("update hetzner failed: %+v err=%v", hcUpd, err)
	}
	hcProv, _, err := v.ResolveProvider(hcView.ID)
	if err != nil {
		t.Fatalf("resolve hetzner: %v", err)
	}
	hc, ok := hcProv.(*HetznerProvider)
	if !ok || hc.apiToken != "hc_vault_token_secret_123" || hc.zone != "example.com" || hc.BaseURL != "https://dns-proxy.example.com/v1" {
		t.Fatalf("hetzner round-trip mismatch: %+v ok=%v", hc, ok)
	}

	// 2. Porkbun v3 create, redact, update preserving both keys, resolve.
	pbView, err := v.Create(DNSProviderInput{
		Name: "porkbun-prod",
		Type: ProviderTypePorkbun,
		Porkbun: &PorkbunCredentials{
			APIKey:       "pk1_vault_secret_aaa",
			SecretAPIKey: "sk1_vault_secret_bbb",
			Domain:       "example.org",
		},
	})
	if err != nil {
		t.Fatalf("create porkbun: %v", err)
	}
	if pbView.ZoneHint != "example.org" || strings.Contains(pbView.MaskedSummary, "pk1_") || strings.Contains(pbView.MaskedSummary, "sk1_") {
		t.Fatalf("unexpected porkbun view: %+v", pbView)
	}
	if _, uerr := v.Update(pbView.ID, DNSProviderInput{
		Name:    "porkbun-prod-2",
		Type:    ProviderTypePorkbun,
		Porkbun: &PorkbunCredentials{Domain: "example.net"},
	}); uerr != nil {
		t.Fatalf("update porkbun failed: %v", uerr)
	}
	pbProv, _, err := v.ResolveProvider(pbView.ID)
	if err != nil {
		t.Fatalf("resolve porkbun: %v", err)
	}
	pb, ok := pbProv.(*PorkbunProvider)
	if !ok || pb.apiKey != "pk1_vault_secret_aaa" || pb.secretAPIKey != "sk1_vault_secret_bbb" || pb.domain != "example.net" {
		t.Fatalf("porkbun round-trip mismatch: %+v ok=%v", pb, ok)
	}

	// 3. DigitalOcean v2 create, redact, update preserving token, resolve.
	doView, err := v.Create(DNSProviderInput{
		Name: "do-prod",
		Type: ProviderTypeDigitalOcean,
		DigitalOcean: &DigitalOceanCredentials{
			APIToken: "dop_v1_vault_secret_ccc",
			Domain:   "example.io",
		},
	})
	if err != nil {
		t.Fatalf("create digitalocean: %v", err)
	}
	if doView.ZoneHint != "example.io" || strings.Contains(doView.MaskedSummary, "dop_v1_") {
		t.Fatalf("unexpected digitalocean view: %+v", doView)
	}
	if _, uerr := v.Update(doView.ID, DNSProviderInput{
		Name:         "do-prod-2",
		Type:         ProviderTypeDigitalOcean,
		DigitalOcean: &DigitalOceanCredentials{},
	}); uerr != nil {
		t.Fatalf("update digitalocean failed: %v", uerr)
	}
	doProv, _, err := v.ResolveProvider(doView.ID)
	if err != nil {
		t.Fatalf("resolve digitalocean: %v", err)
	}
	do, ok := doProv.(*DigitalOceanProvider)
	if !ok || do.apiToken != "dop_v1_vault_secret_ccc" || do.domain != "example.io" {
		t.Fatalf("digitalocean round-trip mismatch: %+v ok=%v", do, ok)
	}

	// Ensure on-disk encrypted file and List JSON contain zero plaintext secrets.
	encRaw, err := os.ReadFile(st.Path(dnsProvidersFile))
	if err != nil {
		t.Fatal(err)
	}
	listed, err := v.List()
	if err != nil || len(listed) != 3 {
		t.Fatalf("expected 3 providers, got len=%d err=%v", len(listed), err)
	}
	listRaw, _ := json.Marshal(listed)
	for _, secret := range []string{"hc_vault_token_secret_123", "pk1_vault_secret_aaa", "sk1_vault_secret_bbb", "dop_v1_vault_secret_ccc"} {
		if strings.Contains(string(encRaw), secret) {
			t.Fatalf("vault file leaked plaintext %q", secret)
		}
		if strings.Contains(string(listRaw), secret) {
			t.Fatalf("List JSON leaked plaintext %q", secret)
		}
	}

	// Reject non-HTTPS or private endpoint overrides and missing creds on type switch.
	badInputs := []DNSProviderInput{
		{Name: "hc-http", Type: ProviderTypeHetzner, Hetzner: &HetznerCredentials{APIToken: "t", Endpoint: "http://api.hetzner.cloud/v1"}},
		{Name: "pb-loop", Type: ProviderTypePorkbun, Porkbun: &PorkbunCredentials{APIKey: "k", SecretAPIKey: "s", Endpoint: "https://127.0.0.1:8443"}},
		{Name: "do-priv", Type: ProviderTypeDigitalOcean, DigitalOcean: &DigitalOceanCredentials{APIToken: "t", Endpoint: "https://10.0.0.1/v2"}},
		{Name: "hc-badzone", Type: ProviderTypeHetzner, Hetzner: &HetznerCredentials{APIToken: "t", Zone: "bad zone!"}},
	}
	for _, in := range badInputs {
		if _, cerr := v.Create(in); !errors.Is(cerr, ErrInvalidProvider) {
			t.Fatalf("expected ErrInvalidProvider for %s, got %v", in.Name, cerr)
		}
	}
	if _, uerr := v.Update(hcView.ID, DNSProviderInput{Type: ProviderTypePorkbun}); !errors.Is(uerr, ErrInvalidProvider) {
		t.Fatalf("expected ErrInvalidProvider on type switch without creds, got %v", uerr)
	}
}

func TestVaultEndpointChangeRequiresReenteringCredentials(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v := NewVault(st)

	hc, err := v.Create(DNSProviderInput{
		Name: "hz-ep",
		Type: ProviderTypeHetzner,
		Hetzner: &HetznerCredentials{
			APIToken: "hc_old_secret_tok",
			Zone:     "example.com",
			Endpoint: "https://dns-proxy.example.com/v1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pb, err := v.Create(DNSProviderInput{
		Name: "pb-ep",
		Type: ProviderTypePorkbun,
		Porkbun: &PorkbunCredentials{
			APIKey:       "pk_old_secret",
			SecretAPIKey: "sk_old_secret",
			Domain:       "example.org",
			Endpoint:     "https://pb-proxy.example.org/api/json/v3",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	do, err := v.Create(DNSProviderInput{
		Name: "do-ep",
		Type: ProviderTypeDigitalOcean,
		DigitalOcean: &DigitalOceanCredentials{
			APIToken: "do_old_secret_tok",
			Domain:   "example.io",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wh, err := v.Create(DNSProviderInput{
		Name: "wh-ep",
		Type: ProviderTypeWebhook,
		Webhook: &WebhookCredentials{
			EndpointURL:   "https://hook-a.example.com/dns",
			AllowLoopback: boolPtr(false),
			BearerToken:   "wh_old_bearer",
			HMACSecret:    "wh_old_hmac",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	dp, err := v.Create(DNSProviderInput{
		Name: "dp-ep",
		Type: ProviderTypeDNSPod,
		DNSPod: &DNSPodCredentials{
			SecretID:  "dp_old_id",
			SecretKey: "dp_old_key",
			Region:    DNSPodRegionCN,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// (a) Changing endpoint (or webhook allow_loopback / dnspod region) without re-entering secrets MUST fail.
	rejectCases := []struct {
		name string
		id   string
		in   DNSProviderInput
	}{
		{"hetzner-no-token", hc.ID, DNSProviderInput{Type: ProviderTypeHetzner, Hetzner: &HetznerCredentials{Endpoint: "https://attacker.example/v1"}}},
		{"hetzner-whitespace-token", hc.ID, DNSProviderInput{Type: ProviderTypeHetzner, Hetzner: &HetznerCredentials{Endpoint: "https://attacker.example/v1", APIToken: "   "}}},
		{"porkbun-no-keys", pb.ID, DNSProviderInput{Type: ProviderTypePorkbun, Porkbun: &PorkbunCredentials{Endpoint: "https://attacker.example/v3"}}},
		{"porkbun-missing-secret-key", pb.ID, DNSProviderInput{Type: ProviderTypePorkbun, Porkbun: &PorkbunCredentials{Endpoint: "https://attacker.example/v3", APIKey: "pk_new"}}},
		{"porkbun-missing-api-key", pb.ID, DNSProviderInput{Type: ProviderTypePorkbun, Porkbun: &PorkbunCredentials{Endpoint: "https://attacker.example/v3", SecretAPIKey: "sk_new"}}},
		{"digitalocean-default-to-custom", do.ID, DNSProviderInput{Type: ProviderTypeDigitalOcean, DigitalOcean: &DigitalOceanCredentials{Endpoint: "https://attacker.example/v2"}}},
		{"webhook-endpoint-no-creds", wh.ID, DNSProviderInput{Type: ProviderTypeWebhook, Webhook: &WebhookCredentials{EndpointURL: "https://attacker.example/hook"}}},
		{"webhook-endpoint-missing-hmac", wh.ID, DNSProviderInput{Type: ProviderTypeWebhook, Webhook: &WebhookCredentials{EndpointURL: "https://attacker.example/hook", BearerToken: "wh_new_bearer"}}},
		{"webhook-allow-loopback-change", wh.ID, DNSProviderInput{Type: ProviderTypeWebhook, Webhook: &WebhookCredentials{AllowLoopback: boolPtr(true)}}},
		{"dnspod-region-change-no-creds", dp.ID, DNSProviderInput{Type: ProviderTypeDNSPod, DNSPod: &DNSPodCredentials{Region: DNSPodRegionIntl}}},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if _, uerr := v.Update(tc.id, tc.in); !errors.Is(uerr, ErrInvalidProvider) {
				t.Fatalf("expected ErrInvalidProvider for %s, got %v", tc.name, uerr)
			}
		})
	}

	// Ensure stored endpoints/secrets were NOT mutated by rejected attempts.
	if prov, _, rerr := v.ResolveProvider(hc.ID); rerr != nil || prov.(*HetznerProvider).BaseURL != "https://dns-proxy.example.com/v1" || prov.(*HetznerProvider).apiToken != "hc_old_secret_tok" {
		t.Fatalf("hetzner mutated after rejected update: %+v err=%v", prov, rerr)
	}
	if prov, _, rerr := v.ResolveProvider(wh.ID); rerr != nil || prov.(*WebhookProvider).endpointURL != "https://hook-a.example.com/dns" || prov.(*WebhookProvider).bearerToken != "wh_old_bearer" || prov.(*WebhookProvider).hmacKey != "wh_old_hmac" {
		t.Fatalf("webhook mutated after rejected update: %+v err=%v", prov, rerr)
	}

	// (c) Non-endpoint metadata updates (and canonicalized same endpoint with default port / trailing slash / empty) backfill secrets.
	if _, err := v.Update(hc.ID, DNSProviderInput{
		Name: "hz-ep-renamed",
		Type: ProviderTypeHetzner,
		Hetzner: &HetznerCredentials{
			Zone:     "updated.example.com",
			Endpoint: "https://DNS-PROXY.EXAMPLE.COM:443/v1/",
		},
	}); err != nil {
		t.Fatalf("expected canonical same-endpoint update to backfill secrets, got %v", err)
	}
	if prov, _, rerr := v.ResolveProvider(hc.ID); rerr != nil || prov.(*HetznerProvider).apiToken != "hc_old_secret_tok" || prov.(*HetznerProvider).zone != "updated.example.com" {
		t.Fatalf("hetzner secret/zone mismatch after same-endpoint update: %+v err=%v", prov, rerr)
	}
	if _, err := v.Update(pb.ID, DNSProviderInput{
		Name:    "pb-ep-renamed",
		Type:    ProviderTypePorkbun,
		Porkbun: &PorkbunCredentials{Domain: "updated.example.org"},
	}); err != nil {
		t.Fatalf("expected empty-endpoint porkbun update to backfill secrets, got %v", err)
	}
	if _, err := v.Update(wh.ID, DNSProviderInput{
		Name:    "wh-ep-renamed",
		Type:    ProviderTypeWebhook,
		Webhook: &WebhookCredentials{EndpointURL: "https://HOOK-A.EXAMPLE.COM:443/dns/"},
	}); err != nil {
		t.Fatalf("expected canonical same-endpoint webhook update to backfill secrets, got %v", err)
	}

	// (b) Changing endpoint WITH fresh credentials succeeds and replaces both endpoint and secrets.
	if _, err := v.Update(hc.ID, DNSProviderInput{
		Type: ProviderTypeHetzner,
		Hetzner: &HetznerCredentials{
			APIToken: "hc_new_secret_tok",
			Endpoint: "https://dns-proxy-2.example.com/v1",
		},
	}); err != nil {
		t.Fatalf("hetzner endpoint change with new creds failed: %v", err)
	}
	if prov, _, rerr := v.ResolveProvider(hc.ID); rerr != nil || prov.(*HetznerProvider).BaseURL != "https://dns-proxy-2.example.com/v1" || prov.(*HetznerProvider).apiToken != "hc_new_secret_tok" {
		t.Fatalf("hetzner update mismatch: %+v err=%v", prov, rerr)
	}
	if _, err := v.Update(pb.ID, DNSProviderInput{
		Type: ProviderTypePorkbun,
		Porkbun: &PorkbunCredentials{
			APIKey:       "pk_new_secret",
			SecretAPIKey: "sk_new_secret",
			Endpoint:     "https://pb-proxy-2.example.org/api/json/v3",
		},
	}); err != nil {
		t.Fatalf("porkbun endpoint change with new creds failed: %v", err)
	}
	if prov, _, rerr := v.ResolveProvider(pb.ID); rerr != nil || prov.(*PorkbunProvider).BaseURL != "https://pb-proxy-2.example.org/api/json/v3" || prov.(*PorkbunProvider).apiKey != "pk_new_secret" || prov.(*PorkbunProvider).secretAPIKey != "sk_new_secret" {
		t.Fatalf("porkbun update mismatch: %+v err=%v", prov, rerr)
	}
	if _, err := v.Update(do.ID, DNSProviderInput{
		Type: ProviderTypeDigitalOcean,
		DigitalOcean: &DigitalOceanCredentials{
			APIToken: "do_new_secret_tok",
			Endpoint: "https://do-proxy.example.io/v2",
		},
	}); err != nil {
		t.Fatalf("digitalocean endpoint change with new creds failed: %v", err)
	}
	if prov, _, rerr := v.ResolveProvider(do.ID); rerr != nil || prov.(*DigitalOceanProvider).BaseURL != "https://do-proxy.example.io/v2" || prov.(*DigitalOceanProvider).apiToken != "do_new_secret_tok" {
		t.Fatalf("digitalocean update mismatch: %+v err=%v", prov, rerr)
	}
	if _, err := v.Update(wh.ID, DNSProviderInput{
		Type: ProviderTypeWebhook,
		Webhook: &WebhookCredentials{
			EndpointURL:   "https://hook-b.example.com/dns",
			AllowLoopback: boolPtr(false),
			BearerToken:   "wh_new_bearer",
			HMACSecret:    "wh_new_hmac",
		},
	}); err != nil {
		t.Fatalf("webhook endpoint change with new creds failed: %v", err)
	}
	if prov, _, rerr := v.ResolveProvider(wh.ID); rerr != nil || prov.(*WebhookProvider).endpointURL != "https://hook-b.example.com/dns" || prov.(*WebhookProvider).bearerToken != "wh_new_bearer" || prov.(*WebhookProvider).hmacKey != "wh_new_hmac" {
		t.Fatalf("webhook update mismatch: %+v err=%v", prov, rerr)
	}
	if _, err := v.Update(dp.ID, DNSProviderInput{
		Type: ProviderTypeDNSPod,
		DNSPod: &DNSPodCredentials{
			SecretID:  "dp_new_id",
			SecretKey: "dp_new_key",
			Region:    DNSPodRegionIntl,
		},
	}); err != nil {
		t.Fatalf("dnspod region change with new creds failed: %v", err)
	}
}
