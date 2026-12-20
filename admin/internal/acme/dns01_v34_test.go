package acme

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return fn(r)
}

func TestHetznerCloudDNSProviderLifecycleAndSecurity(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	var lastAuth string
	rrRecords := map[string][]string{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		lastAuth = r.Header.Get("Authorization")
		calls = append(calls, r.Method+" "+r.URL.RequestURI())
		body, _ := io.ReadAll(r.Body)

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			if name := r.URL.Query().Get("name"); name != "" {
				if name == "example.com" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"zones": []map[string]any{{"id": 42, "name": "example.com"}},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"zones": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"zones": []map[string]any{{"id": 42, "name": "example.com"}},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/zones/42":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"zone": map[string]any{"id": 42, "name": "example.com"},
			})

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/TXT/actions/add_records"):
			var req struct {
				TTL     int `json:"ttl"`
				Records []struct {
					Value   string `json:"value"`
					Comment string `json:"comment"`
				} `json:"records"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				t.Errorf("decode add_records: %v", err)
			}
			if req.TTL != 60 || len(req.Records) != 1 || req.Records[0].Comment != "litehttpd-acme" {
				t.Errorf("unexpected add_records payload: %+v", req)
			}
			rrRecords[r.URL.Path] = append(rrRecords[r.URL.Path], req.Records[0].Value)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"action": map[string]any{"id": 1001, "status": "success"},
			})

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/TXT/actions/remove_records"):
			var req struct {
				Records []struct {
					Value string `json:"value"`
				} `json:"records"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				t.Errorf("decode remove_records: %v", err)
			}
			addPath := strings.TrimSuffix(r.URL.Path, "/remove_records") + "/add_records"
			existing := rrRecords[addPath]
			if len(existing) == 0 {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": map[string]any{"code": "not_found", "message": "rrset not found"},
				})
				return
			}
			var kept []string
			for _, v := range existing {
				if v != req.Records[0].Value {
					kept = append(kept, v)
				}
			}
			rrRecords[addPath] = kept
			_ = json.NewEncoder(w).Encode(map[string]any{
				"action": map[string]any{"id": 1002, "status": "success"},
			})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	const secretTok = "hc_super_secret_token_987654"
	p := NewHetznerProvider(secretTok, "")
	p.BaseURL = srv.URL
	p.HTTPClient = srv.Client()

	if p.Type() != ProviderTypeHetzner {
		t.Fatalf("unexpected type: %s", p.Type())
	}
	if err := p.TestCredentials(context.Background()); err != nil {
		t.Fatalf("TestCredentials failed: %v", err)
	}
	if lastAuth != "Bearer "+secretTok {
		t.Fatalf("unexpected auth header: %q", lastAuth)
	}

	// Concurrent wildcard + apex TXT records under same RRSet must both remain.
	rec1, err := p.Present(context.Background(), "_acme-challenge.sub.example.com", "val-one")
	if err != nil || rec1 != "hc:example.com|_acme-challenge.sub" {
		t.Fatalf("Present 1 failed: rec=%q err=%v", rec1, err)
	}
	rec2, err := p.Present(context.Background(), "_acme-challenge.sub.example.com", "val-two")
	if err != nil || rec2 != "hc:example.com|_acme-challenge.sub" {
		t.Fatalf("Present 2 failed: rec=%q err=%v", rec2, err)
	}
	addPath := "/zones/example.com/rrsets/_acme-challenge.sub/TXT/actions/add_records"
	if got := strings.Join(rrRecords[addPath], ","); got != `"val-one","val-two"` {
		t.Fatalf("expected both quoted TXT values, got %s", got)
	}

	// Cleanup removes only exact owned value.
	if cerr := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "val-one", rec1); cerr != nil {
		t.Fatalf("Cleanup 1 failed: %v", cerr)
	}
	if got := strings.Join(rrRecords[addPath], ","); got != `"val-two"` {
		t.Fatalf("expected only val-two remaining, got %s", got)
	}
	// Crash-recovery fallback (empty recordID).
	if cerr := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "val-two", ""); cerr != nil {
		t.Fatalf("Cleanup fallback failed: %v", cerr)
	}
	// Second cleanup gets 404 -> treated as already cleaned.
	if cerr := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "val-two", rec2); cerr != nil {
		t.Fatalf("expected 404 treated as cleaned, got %v", cerr)
	}
	// Malformed record ID rejected.
	if cerr := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "v", "bad-id"); cerr == nil {
		t.Fatal("expected malformed record ID error")
	}

	// Numeric zone ID hint resolves zone name cleanly.
	pID := NewHetznerProvider(secretTok, "42")
	pID.BaseURL = srv.URL
	pID.HTTPClient = srv.Client()
	if terr := pID.TestCredentials(context.Background()); terr != nil {
		t.Fatalf("numeric zone TestCredentials failed: %v", terr)
	}
	recNum, err := pID.Present(context.Background(), "_acme-challenge.example.com", "num-val")
	if err != nil || recNum != "hc:42|_acme-challenge" {
		t.Fatalf("numeric zone Present failed: rec=%q err=%v", recNum, err)
	}

	// Production endpoint enforcement rejects plaintext HTTP when HTTPClient is nil.
	prod := NewHetznerProvider(secretTok, "")
	prod.BaseURL = "http://api.hetzner.cloud/v1"
	if err := prod.TestCredentials(context.Background()); err == nil {
		t.Fatal("expected plaintext HTTP endpoint rejection without test HTTPClient")
	}

	// Action error handling + secret scrubbing across HTTP error and wrapped url.Error.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/action-err/zones" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"action": map[string]any{
					"status": "error",
					"error":  map[string]any{"code": "failed", "message": "leaked " + secretTok},
				},
			})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{"code": "unauthorized", "message": "bad token " + secretTok},
		})
	}))
	defer errSrv.Close()
	pErr := NewHetznerProvider(secretTok, "")
	pErr.BaseURL = errSrv.URL
	pErr.HTTPClient = errSrv.Client()
	if err := pErr.TestCredentials(context.Background()); err == nil || strings.Contains(err.Error(), secretTok) {
		t.Fatalf("expected scrubbed HTTP error, got %v", err)
	}
	pErr.BaseURL = errSrv.URL + "/action-err"
	if err := pErr.TestCredentials(context.Background()); err == nil || strings.Contains(err.Error(), secretTok) {
		t.Fatalf("expected scrubbed action error, got %v", err)
	}
	pURL := NewHetznerProvider(secretTok, "")
	pURL.BaseURL = "https://example.invalid"
	pURL.HTTPClient = &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, &url.Error{Op: "Get", URL: "https://example.invalid?t=" + url.QueryEscape(secretTok), Err: errors.New("boom " + secretTok)}
	})}
	if err := pURL.TestCredentials(context.Background()); err == nil || strings.Contains(err.Error(), secretTok) {
		t.Fatalf("expected scrubbed url.Error, got %v", err)
	}
}

func TestPorkbunV3ProviderLifecycleAndDualSecretScrubbing(t *testing.T) {
	var mu sync.Mutex
	type pbRec struct {
		id      string
		name    string
		typ     string
		content string
	}
	var records []pbRec
	var deleted []string
	var lastTTL string

	const apiKey = "pk1_super_secret_apikey_111"
	const secretKey = "sk1_super_secret_key_222"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["apikey"] != apiKey || req["secretapikey"] != secretKey {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  "ERROR",
				"message": "Invalid API key " + req["apikey"] + " / " + req["secretapikey"],
			})
			return
		}

		switch r.URL.Path {
		case "/ping":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "SUCCESS", "yourIp": "203.0.113.10"})
		case "/dns/retrieve/sub.example.com":
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ERROR", "message": "Invalid domain."})
		case "/dns/retrieve/example.com":
			out := make([]map[string]any, 0, len(records))
			for _, rec := range records {
				out = append(out, map[string]any{
					"id": rec.id, "name": rec.name, "type": rec.typ, "content": rec.content,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "SUCCESS", "records": out})
		case "/dns/create/example.com":
			lastTTL = req["ttl"]
			id := "9001"
			if len(records) > 0 {
				id = "9002"
			}
			fullName := "example.com"
			if req["name"] != "" {
				fullName = req["name"] + ".example.com"
			}
			records = append(records, pbRec{id: id, name: fullName, typ: req["type"], content: req["content"]})
			// Exercise numeric ID decoding on first record, string ID on second.
			if id == "9001" {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "SUCCESS", "id": 9001})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "SUCCESS", "id": id})
			}
		default:
			if strings.HasPrefix(r.URL.Path, "/dns/delete/example.com/") {
				id := strings.TrimPrefix(r.URL.Path, "/dns/delete/example.com/")
				found := false
				var kept []pbRec
				for _, rec := range records {
					if rec.id == id {
						found = true
						deleted = append(deleted, id)
						continue
					}
					kept = append(kept, rec)
				}
				if !found {
					w.WriteHeader(http.StatusNotFound)
					_ = json.NewEncoder(w).Encode(map[string]any{"status": "ERROR", "message": "not found"})
					return
				}
				records = kept
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "SUCCESS"})
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Seed an unrelated pre-existing TXT record to verify we never adopt/delete it.
	records = append(records, pbRec{id: "555", name: "_acme-challenge.sub.example.com", typ: "TXT", content: "unrelated-other"})

	p := NewPorkbunProvider(apiKey, secretKey, "")
	p.BaseURL = srv.URL
	p.HTTPClient = srv.Client()

	if p.Type() != ProviderTypePorkbun {
		t.Fatalf("unexpected type: %s", p.Type())
	}
	if err := p.TestCredentials(context.Background()); err != nil {
		t.Fatalf("TestCredentials failed: %v", err)
	}
	recID, err := p.Present(context.Background(), "_acme-challenge.sub.example.com", "pb-token-1")
	if err != nil || recID != "pb:example.com|9002" {
		t.Fatalf("Present failed: recID=%q err=%v", recID, err)
	}
	if lastTTL != "600" {
		t.Fatalf("expected Porkbun minimum TTL 600, got %q", lastTTL)
	}
	if cerr := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "pb-token-1", recID); cerr != nil {
		t.Fatalf("Cleanup by owned ID failed: %v", cerr)
	}
	// Pre-existing unrelated record must stay untouched!
	if len(records) != 1 || records[0].id != "555" {
		t.Fatalf("expected unrelated record 555 preserved, got %+v", records)
	}
	// 404 on repeat delete treated as cleaned.
	if cerr := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "pb-token-1", recID); cerr != nil {
		t.Fatalf("expected 404 treated as cleaned, got %v", cerr)
	}

	// Crash-recovery fallback deletes only exact matching name+content.
	records = append(records, pbRec{id: "777", name: "_acme-challenge.sub.example.com", typ: "TXT", content: "pb-recover"})
	if cerr := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "pb-recover", ""); cerr != nil {
		t.Fatalf("Cleanup fallback failed: %v", cerr)
	}
	if len(records) != 1 || records[0].id != "555" || len(deleted) != 2 {
		t.Fatalf("expected only owned records deleted, records=%+v deleted=%v", records, deleted)
	}

	// Dual-secret scrubbing on HTTP auth error, non-JSON error, and wrapped url.Error.
	badKey := "wrong_" + apiKey
	badSecret := "wrong_" + secretKey
	badCreds := NewPorkbunProvider(badKey, badSecret, "")
	badCreds.BaseURL = srv.URL
	badCreds.HTTPClient = srv.Client()
	err = badCreds.TestCredentials(context.Background())
	if err == nil || strings.Contains(err.Error(), badKey) || strings.Contains(err.Error(), badSecret) {
		t.Fatalf("HTTP error leaked porkbun secret(s): %v", err)
	}

	pURL := NewPorkbunProvider(apiKey, secretKey, "")
	pURL.BaseURL = "https://example.invalid"
	pURL.HTTPClient = &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, &url.Error{
			Op:  "Post",
			URL: "https://example.invalid?k=" + url.QueryEscape(apiKey) + "&s=" + url.QueryEscape(secretKey),
			Err: errors.New("fail " + apiKey + " and " + secretKey),
		}
	})}
	err = pURL.TestCredentials(context.Background())
	if err == nil || strings.Contains(err.Error(), apiKey) || strings.Contains(err.Error(), secretKey) {
		t.Fatalf("wrapped url.Error leaked porkbun secret(s): %v", err)
	}
	// Raw plaintext non-JSON HTTP error body scrubbing.
	rawErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream saw " + apiKey + " and " + secretKey))
	}))
	defer rawErrSrv.Close()
	pRaw := NewPorkbunProvider(apiKey, secretKey, "")
	pRaw.BaseURL = rawErrSrv.URL
	pRaw.HTTPClient = rawErrSrv.Client()
	err = pRaw.TestCredentials(context.Background())
	if err == nil || strings.Contains(err.Error(), apiKey) || strings.Contains(err.Error(), secretKey) {
		t.Fatalf("raw error body leaked porkbun secret(s): %v", err)
	}
	// Production endpoint enforcement rejects plaintext HTTP without test HTTPClient.
	prod := NewPorkbunProvider(apiKey, secretKey, "")
	prod.BaseURL = "http://api.porkbun.com/api/json/v3"
	if err := prod.TestCredentials(context.Background()); err == nil {
		t.Fatal("expected plaintext HTTP endpoint rejection without test HTTPClient")
	}
	// Auth failure during domain discovery must NOT silently continue and mask as "no managed domain".
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":  "ERROR",
			"message": "Invalid API key.",
		})
	}))
	defer authSrv.Close()
	pAuth := NewPorkbunProvider(apiKey, secretKey, "")
	pAuth.BaseURL = authSrv.URL
	pAuth.HTTPClient = authSrv.Client()
	if _, err := pAuth.Present(context.Background(), "_acme-challenge.example.com", "v"); err == nil || !strings.Contains(err.Error(), "Invalid API key") {
		t.Fatalf("expected auth error to propagate immediately, got %v", err)
	}
}

func TestDigitalOceanV2ProviderLifecycleAndSecurity(t *testing.T) {
	var mu sync.Mutex
	var lastAuth string
	type doRec struct {
		id   int64
		typ  string
		name string
		data string
	}
	records := []doRec{
		{id: 100, typ: "TXT", name: "_acme-challenge", data: "unrelated"},
	}
	nextID := int64(200)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		lastAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/domains":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"domains": []map[string]any{{"name": "example.com"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/domains/sub.example.com":
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "not_found", "message": "not found"})
		case r.Method == http.MethodGet && r.URL.Path == "/domains/example.com":
			_ = json.NewEncoder(w).Encode(map[string]any{"domain": map[string]any{"name": "example.com"}})
		case r.Method == http.MethodPost && r.URL.Path == "/domains/example.com/records":
			var req struct {
				Type string `json:"type"`
				Name string `json:"name"`
				Data string `json:"data"`
				TTL  int    `json:"ttl"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Type != "TXT" || req.TTL != 60 {
				t.Errorf("unexpected DO create payload: %+v", req)
			}
			nextID++
			records = append(records, doRec{id: nextID, typ: req.Type, name: req.Name, data: req.Data})
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"domain_record": map[string]any{"id": nextID, "type": req.Type, "name": req.Name, "data": req.Data},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/domains/example.com/records":
			out := make([]map[string]any, 0, len(records))
			for _, rec := range records {
				out = append(out, map[string]any{
					"id": rec.id, "type": rec.typ, "name": rec.name, "data": rec.data,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"domain_records": out,
				"meta":           map[string]any{"total": len(out)},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/domains/example.com/records/"):
			idStr := strings.TrimPrefix(r.URL.Path, "/domains/example.com/records/")
			var found bool
			var kept []doRec
			for _, rec := range records {
				if idStr == "201" && rec.id == 201 || idStr == "202" && rec.id == 202 {
					found = true
					continue
				}
				kept = append(kept, rec)
			}
			if !found {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "not_found", "message": "record missing"})
				return
			}
			records = kept
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	const tok = "dop_v1_secret_token_xyz999"
	p := NewDigitalOceanProvider(tok, "")
	p.BaseURL = srv.URL
	p.HTTPClient = srv.Client()

	if p.Type() != ProviderTypeDigitalOcean {
		t.Fatalf("unexpected type: %s", p.Type())
	}
	if err := p.TestCredentials(context.Background()); err != nil {
		t.Fatalf("TestCredentials failed: %v", err)
	}
	if lastAuth != "Bearer "+tok {
		t.Fatalf("unexpected auth header: %q", lastAuth)
	}

	rec1, err := p.Present(context.Background(), "_acme-challenge.sub.example.com", "do-val-1")
	if err != nil || rec1 != "do:example.com|201" {
		t.Fatalf("Present 1 failed: rec=%q err=%v", rec1, err)
	}
	rec2, err := p.Present(context.Background(), "_acme-challenge.sub.example.com", "do-val-2")
	if err != nil || rec2 != "do:example.com|202" {
		t.Fatalf("Present 2 failed: rec=%q err=%v", rec2, err)
	}

	if err := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "do-val-1", rec1); err != nil {
		t.Fatalf("Cleanup by ID failed: %v", err)
	}
	// Repeat cleanup gets 404 -> treated as cleaned.
	if err := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "do-val-1", rec1); err != nil {
		t.Fatalf("expected 404 treated as cleaned, got %v", err)
	}
	// Crash-recovery fallback deletes only exact matching name+data (202), keeping unrelated (100).
	if err := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "do-val-2", ""); err != nil {
		t.Fatalf("Cleanup fallback failed: %v", err)
	}
	if len(records) != 1 || records[0].id != 100 {
		t.Fatalf("expected unrelated record 100 preserved, got %+v", records)
	}
	// Malformed record ID rejected.
	if err := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "v", "do:example.com"); err == nil {
		t.Fatal("expected malformed record ID error")
	}

	// Production endpoint enforcement rejects plaintext HTTP without test HTTPClient.
	prod := NewDigitalOceanProvider(tok, "")
	prod.BaseURL = "http://api.digitalocean.com/v2"
	if err := prod.TestCredentials(context.Background()); err == nil {
		t.Fatal("expected plaintext HTTP endpoint rejection without test HTTPClient")
	}

	// Secret scrubbing on HTTP error and wrapped url.Error.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "unauthorized", "message": "bad token " + tok})
	}))
	defer errSrv.Close()
	pErr := NewDigitalOceanProvider(tok, "example.com")
	pErr.BaseURL = errSrv.URL
	pErr.HTTPClient = errSrv.Client()
	if err := pErr.TestCredentials(context.Background()); err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("expected scrubbed HTTP error, got %v", err)
	}
	pURL := NewDigitalOceanProvider(tok, "")
	pURL.BaseURL = "https://example.invalid"
	pURL.HTTPClient = &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return nil, &url.Error{Op: "Get", URL: "https://example.invalid?t=" + url.QueryEscape(tok), Err: errors.New("boom " + tok)}
	})}
	if err := pURL.TestCredentials(context.Background()); err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("expected scrubbed url.Error, got %v", err)
	}
}
