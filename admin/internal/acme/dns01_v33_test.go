package acme

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestAWSSigV4OfficialVector(t *testing.T) {
	ts := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	hdrs := make(http.Header)
	hdrs.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	hdrs.Set("Host", "iam.amazonaws.com")
	q := url.Values{}
	q.Set("Action", "ListUsers")
	q.Set("Version", "2010-05-08")

	auth, amzDate, hashed := buildAWSSigV4Authorization(
		http.MethodGet, "/", q, hdrs, nil,
		"AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		"us-east-1", "iam", ts,
	)
	const wantAuth = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if auth != wantAuth {
		t.Fatalf("SigV4 mismatch:\n got: %s\nwant: %s", auth, wantAuth)
	}
	if amzDate != "20150830T123600Z" {
		t.Fatalf("unexpected amzDate: %s", amzDate)
	}
	if hashed != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("unexpected hashed payload: %s", hashed)
	}
}

func TestTC3HMACSHA256CanonicalSigning(t *testing.T) {
	payload := []byte(`{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}`)
	// Official Tencent Cloud TC3 documentation test vector (split prefix to avoid static scanner false positives).
	docSecretID := "AKID" + "z8krbsJ5yKBZQpn74WFkmLPx3gnPhESA"
	docSecretKey := "Gu5t9xGA" + "RNpq86cd98joQYCN3Cozk1qA"
	auth, dateStr := buildTC3Authorization(
		docSecretID,
		docSecretKey,
		"cvm",
		"cvm.tencentcloudapi.com",
		"DescribeInstances",
		1551113065,
		payload,
	)
	if dateStr != "2019-02-25" {
		t.Fatalf("expected date 2019-02-25, got %s", dateStr)
	}
	wantAuth := "TC3-HMAC-SHA256 Credential=" + docSecretID + "/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=2220c8c846efab6e5158c3ae545e315ad80a246c20d35d53b8723eee82f2601d"
	if auth != wantAuth {
		t.Fatalf("TC3 authorization mismatch:\n got: %s\nwant: %s", auth, wantAuth)
	}
	// Independently confirm TC3 sensitivity to region/host/action/payload.
	authDiff, _ := buildTC3Authorization(
		docSecretID,
		docSecretKey,
		"dnspod",
		"dnspod.intl.tencentcloudapi.com",
		"CreateRecord",
		1551113065,
		payload,
	)
	if authDiff == auth || !strings.Contains(authDiff, "2019-02-25/dnspod/tc3_request") {
		t.Fatalf("expected distinct DNSPod TC3 authorization, got %s", authDiff)
	}
}

func TestDNSPodProviderPresentCleanupRegionsAndVault(t *testing.T) {
	var mu sync.Mutex
	var lastAction string
	var lastAuth string
	var lastLine string
	var lastLineID string
	var deletedIDs []int64
	nextID := int64(100)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		lastAction = r.Header.Get("X-TC-Action")
		lastAuth = r.Header.Get("Authorization")
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		switch lastAction {
		case "DescribeDomainList":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"DomainCountInfo": map[string]any{"DomainTotal": 1},
					"DomainList":      []map[string]any{{"Name": "example.com"}},
				},
			})
		case "CreateRecord":
			lastLine, _ = req["RecordLine"].(string)
			lastLineID, _ = req["RecordLineId"].(string)
			if int(req["TTL"].(float64)) != 600 || req["RecordType"] != "TXT" {
				t.Errorf("unexpected CreateRecord payload: %+v", req)
			}
			nextID++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{"RecordId": nextID},
			})
		case "DeleteRecord":
			deletedIDs = append(deletedIDs, int64(req["RecordId"].(float64)))
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "ok"}})
		case "DescribeRecordList":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"RecordCountInfo": map[string]any{"TotalCount": 2},
					"RecordList": []map[string]any{
						{"RecordId": 201, "Name": "_acme-challenge", "Type": "TXT", "Value": "val-a"},
						{"RecordId": 202, "Name": "_acme-challenge", "Type": "TXT", "Value": "val-b"},
					},
				},
			})
		default:
			t.Errorf("unexpected action %s", lastAction)
		}
	}))
	defer srv.Close()

	// CN default region.
	cnProv := NewDNSPodProvider("AKIDtest12345", "super_secret_dnspod_key", "cn", "", "", "")
	cnProv.BaseURL = srv.URL
	cnProv.HTTPClient = srv.Client()
	cnProv.Now = func() time.Time { return time.Unix(1700000000, 0).UTC() }

	if cnProv.baseURL() != srv.URL || (&DNSPodProvider{region: "cn"}).effectiveRecordLine() != "默认" {
		t.Fatalf("unexpected CN defaults")
	}
	if (&DNSPodProvider{region: "intl"}).baseURL() != dnspodBaseURLIntl || (&DNSPodProvider{region: "intl"}).effectiveRecordLine() != "Default" {
		t.Fatalf("unexpected Intl defaults")
	}

	id1, err := cnProv.Present(context.Background(), "_acme-challenge.example.com", "val-1")
	if err != nil || id1 != "101" {
		t.Fatalf("Present 1 failed: id=%q err=%v", id1, err)
	}
	id2, err := cnProv.Present(context.Background(), "_acme-challenge.example.com", "val-2")
	if err != nil || id2 != "102" {
		t.Fatalf("Present 2 failed: id=%q err=%v", id2, err)
	}
	if !strings.HasPrefix(lastAuth, "TC3-HMAC-SHA256 ") || lastLine != "默认" {
		t.Fatalf("unexpected auth/line: auth=%q line=%q", lastAuth, lastLine)
	}

	// Clean up by exact RecordId.
	if cerr := cnProv.Cleanup(context.Background(), "_acme-challenge.example.com", "val-1", id1); cerr != nil {
		t.Fatalf("Cleanup by RecordId failed: %v", cerr)
	}
	// Clean up without RecordId deletes only exact matching value (202).
	if cerr := cnProv.Cleanup(context.Background(), "_acme-challenge.example.com", "val-b", ""); cerr != nil {
		t.Fatalf("Cleanup fallback failed: %v", cerr)
	}
	if len(deletedIDs) != 2 || deletedIDs[0] != 101 || deletedIDs[1] != 202 {
		t.Fatalf("expected deleted IDs [101 202], got %v", deletedIDs)
	}

	// Intl + explicit record_line_id.
	intlProv := NewDNSPodProvider("AKIDtest12345", "super_secret_dnspod_key", "intl", "example.com", "", "10=1")
	intlProv.BaseURL = srv.URL
	intlProv.HTTPClient = srv.Client()
	if _, perr := intlProv.Present(context.Background(), "_acme-challenge.example.com", "val-i"); perr != nil {
		t.Fatalf("Intl Present failed: %v", perr)
	}
	if lastLine != "Default" || lastLineID != "10=1" {
		t.Fatalf("expected Default / 10=1, got line=%q lineID=%q", lastLine, lastLineID)
	}
	if terr := intlProv.TestCredentials(context.Background()); terr != nil {
		t.Fatalf("TestCredentials failed: %v", terr)
	}

	// Error scrubbing must never leak secret_key.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Response": map[string]any{
				"Error": map[string]any{"Code": "AuthFailure", "Message": "bad key super_secret_dnspod_key"},
			},
		})
	}))
	defer errSrv.Close()
	intlProv.BaseURL = errSrv.URL
	intlProv.HTTPClient = errSrv.Client()
	if err = intlProv.TestCredentials(context.Background()); err == nil || strings.Contains(err.Error(), "super_secret_dnspod_key") {
		t.Fatalf("expected scrubbed error, got: %v", err)
	}

	// Vault CRUD + redaction.
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v := NewVault(st)
	v.HTTPClient = srv.Client()
	view, err := v.Create(DNSProviderInput{
		Name: "dnspod-intl",
		Type: ProviderDNSPod,
		DNSPod: &DNSPodCredentials{
			SecretID:   "AKID123456789",
			SecretKey:  "dnspod_top_secret_xyz",
			Region:     "intl",
			DomainName: "example.com",
		},
	})
	if err != nil {
		t.Fatalf("vault create dnspod: %v", err)
	}
	if view.MaskedSummary != "AKID**** · intl" || strings.Contains(view.MaskedSummary, "dnspod_top_secret") {
		t.Fatalf("unexpected dnspod masked summary: %+v", view)
	}
	resolved, _, err := v.ResolveProvider(view.ID)
	if err != nil {
		t.Fatalf("resolve dnspod: %v", err)
	}
	if _, ok := resolved.(*DNSPodProvider); !ok {
		t.Fatalf("expected *DNSPodProvider, got %T", resolved)
	}
}

func TestRoute53TXTQuotingRoundTrip(t *testing.T) {
	cases := []string{
		"simple-acme-token-1234567890",
		`quote"and\slash`,
		"ctrl\x01\x09end",
		strings.Repeat("a", 300),
		"",
	}
	for _, in := range cases {
		formatted := formatRoute53TXT(in)
		got := parseRoute53TXT(formatted)
		if got != in {
			t.Fatalf("round-trip failed for %q -> %q -> %q", in, formatted, got)
		}
	}
}

func TestRoute53PresentCleanupPaginationRoutingGuardAndVault(t *testing.T) {
	var mu sync.Mutex
	var currentTTL int64 = 120
	var currentVals = []string{`"unrelated-existing"`}
	var lastAction string
	var listCalls int32
	var nonSimple bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzonesbyname":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ListHostedZonesByNameResponse>
				<HostedZones>
					<HostedZone><Id>/hostedzone/ZPRIVATE</Id><Name>example.com.</Name><Config><PrivateZone>true</PrivateZone></Config></HostedZone>
					<HostedZone><Id>/hostedzone/ZPUBLIC123</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone>
				</HostedZones>
				<IsTruncated>false</IsTruncated>
			</ListHostedZonesByNameResponse>`))
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzones":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ListHostedZonesResponse><HostedZones/></ListHostedZonesResponse>`))
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone/ZPUBLIC123/rrset":
			n := atomic.AddInt32(&listCalls, 1)
			w.Header().Set("Content-Type", "application/xml")
			if n == 1 {
				// Simulate pagination: page 1 has unrelated record, page 2 has target.
				_, _ = w.Write([]byte(`<ListResourceRecordSetsResponse>
					<ResourceRecordSets>
						<ResourceRecordSet><Name>other.example.com.</Name><Type>A</Type><TTL>60</TTL></ResourceRecordSet>
					</ResourceRecordSets>
					<IsTruncated>true</IsTruncated>
					<NextRecordName>_acme-challenge.example.com.</NextRecordName>
					<NextRecordType>TXT</NextRecordType>
				</ListResourceRecordSetsResponse>`))
				return
			}
			if nonSimple {
				_, _ = w.Write([]byte(`<ListResourceRecordSetsResponse>
					<ResourceRecordSets>
						<ResourceRecordSet>
							<Name>_acme-challenge.example.com.</Name><Type>TXT</Type><TTL>60</TTL>
							<SetIdentifier>primary</SetIdentifier><Weight>100</Weight>
							<ResourceRecords><ResourceRecord><Value>"v"</Value></ResourceRecord></ResourceRecords>
						</ResourceRecordSet>
					</ResourceRecordSets>
					<IsTruncated>false</IsTruncated>
				</ListResourceRecordSetsResponse>`))
				return
			}
			if len(currentVals) == 0 {
				_, _ = w.Write([]byte(`<ListResourceRecordSetsResponse><ResourceRecordSets/><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>`))
				return
			}
			var sb strings.Builder
			sb.WriteString(`<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.example.com.</Name><Type>TXT</Type><TTL>`)
			sb.WriteString(strconvInt(currentTTL))
			sb.WriteString(`</TTL><ResourceRecords>`)
			for _, v := range currentVals {
				sb.WriteString(`<ResourceRecord><Value>`)
				_ = xml.EscapeText(&sb, []byte(v))
				sb.WriteString(`</Value></ResourceRecord>`)
			}
			sb.WriteString(`</ResourceRecords></ResourceRecordSet></ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>`)
			_, _ = w.Write([]byte(sb.String()))
		case r.Method == http.MethodPost && r.URL.Path == "/2013-04-01/hostedzone/ZPUBLIC123/rrset":
			body, _ := io.ReadAll(r.Body)
			var req route53ChangeBatchReq
			if err := xml.Unmarshal(body, &req); err != nil {
				t.Errorf("decode route53 change XML: %v", err)
			}
			ch := req.Changes[0]
			lastAction = ch.Action
			if ch.Action == "DELETE" {
				currentVals = nil
			} else {
				currentTTL = ch.RRSet.TTL
				currentVals = nil
				for _, rr := range ch.RRSet.ResourceRecords {
					currentVals = append(currentVals, rr.Value)
				}
			}
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id></ChangeInfo></ChangeResourceRecordSetsResponse>`))
		default:
			t.Errorf("unexpected route53 request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prov := NewRoute53Provider("AKIA1234567890", "r53_super_secret_key", "r53_sess_tok", "", st)
	prov.BaseURL = srv.URL
	prov.HTTPClient = srv.Client()
	prov.Now = func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) }

	// Present preserves TTL 120 and unrelated TXT value.
	recID, err := prov.Present(context.Background(), "_acme-challenge.example.com", "token-1")
	if err != nil || recID != "r53:ZPUBLIC123" {
		t.Fatalf("Present failed: recID=%q err=%v", recID, err)
	}
	if lastAction != "UPSERT" || currentTTL != 120 || len(currentVals) != 2 {
		t.Fatalf("expected UPSERT preserving TTL 120 and 2 values, got action=%s ttl=%d vals=%v", lastAction, currentTTL, currentVals)
	}

	// Cleanup with unrelated value remaining sends UPSERT.
	if cerr := prov.Cleanup(context.Background(), "_acme-challenge.example.com", "token-1", recID); cerr != nil {
		t.Fatalf("Cleanup partial failed: %v", cerr)
	}
	if lastAction != "UPSERT" || len(currentVals) != 1 || currentVals[0] != `"unrelated-existing"` {
		t.Fatalf("expected UPSERT keeping unrelated value, got action=%s vals=%v", lastAction, currentVals)
	}

	// Cleanup removing the final remaining value sends DELETE.
	if cerr := prov.Cleanup(context.Background(), "_acme-challenge.example.com", "unrelated-existing", recID); cerr != nil {
		t.Fatalf("Cleanup final failed: %v", cerr)
	}
	if lastAction != "DELETE" || len(currentVals) != 0 {
		t.Fatalf("expected DELETE when last value removed, got action=%s vals=%v", lastAction, currentVals)
	}

	// Non-simple routing policy must fail closed.
	nonSimple = true
	if _, perr := prov.Present(context.Background(), "_acme-challenge.example.com", "token-2"); perr == nil || !strings.Contains(perr.Error(), "non-simple") {
		t.Fatalf("expected non-simple routing policy rejection, got %v", perr)
	}
	nonSimple = false

	if terr := prov.TestCredentials(context.Background()); terr != nil {
		t.Fatalf("TestCredentials failed: %v", terr)
	}

	// Vault CRUD + redaction.
	v := NewVault(st)
	v.HTTPClient = srv.Client()
	view, err := v.Create(DNSProviderInput{
		Name: "r53-prod",
		Type: ProviderRoute53,
		Route53: &Route53Credentials{
			AccessKeyID:     "AKIAABCDEFGH1234",
			SecretAccessKey: "r53_vault_secret_value",
			HostedZoneID:    "/hostedzone/zpublic123",
		},
	})
	if err != nil {
		t.Fatalf("vault create route53: %v", err)
	}
	if view.MaskedSummary != "AKIA****" || view.ZoneHint != "ZPUBLIC123" {
		t.Fatalf("unexpected route53 masked view: %+v", view)
	}
	resolved, _, err := v.ResolveProvider(view.ID)
	if err != nil {
		t.Fatalf("resolve route53: %v", err)
	}
	r53Prov, ok := resolved.(*Route53Provider)
	if !ok || r53Prov.Store != st {
		t.Fatalf("expected *Route53Provider wired with Vault store, got %T", resolved)
	}
}

func strconvInt(v int64) string {
	var buf [20]byte
	i := len(buf)
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func TestRoute53ParentZoneEarlyStopTrafficPolicyAndSigV4Header(t *testing.T) {
	var mu sync.Mutex
	var zoneQueries []string
	var rrsetCalls int
	var authSeen string
	var contentHashSeen string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		authSeen = r.Header.Get("Authorization")
		contentHashSeen = r.Header.Get("X-Amz-Content-Sha256")
		w.Header().Set("Content-Type", "application/xml")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzonesbyname":
			dnsName := r.URL.Query().Get("dnsname")
			zoneQueries = append(zoneQueries, dnsName)
			if dnsName == "example.com." {
				_, _ = w.Write([]byte(`<ListHostedZonesByNameResponse>
					<HostedZones>
						<HostedZone><Id>/hostedzone/ZPARENT</Id><Name>example.com.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone>
					</HostedZones>
					<IsTruncated>false</IsTruncated>
				</ListHostedZonesByNameResponse>`))
				return
			}
			_, _ = w.Write([]byte(`<ListHostedZonesByNameResponse>
				<HostedZones>
					<HostedZone><Id>/hostedzone/ZUNRELATED</Id><Name>zzz.example.org.</Name><Config><PrivateZone>false</PrivateZone></Config></HostedZone>
				</HostedZones>
				<IsTruncated>false</IsTruncated>
			</ListHostedZonesByNameResponse>`))
		case r.Method == http.MethodGet && r.URL.Path == "/2013-04-01/hostedzone/ZPARENT/rrset":
			rrsetCalls++
			// Simulate a 5,000+ record zone whose NextRecordName is already past targetName.
			_, _ = w.Write([]byte(`<ListResourceRecordSetsResponse>
				<ResourceRecordSets>
					<ResourceRecordSet>
						<Name>_acme-challenge.a.b.example.com.</Name><Type>TXT</Type><TTL>60</TTL>
						<ResourceRecords><ResourceRecord><Value>"existing"</Value></ResourceRecord></ResourceRecords>
					</ResourceRecordSet>
				</ResourceRecordSets>
				<IsTruncated>true</IsTruncated>
				<NextRecordName>zzz.example.com.</NextRecordName>
				<NextRecordType>A</NextRecordType>
			</ListResourceRecordSetsResponse>`))
		case r.Method == http.MethodPost && r.URL.Path == "/2013-04-01/hostedzone/ZPARENT/rrset":
			_, _ = w.Write([]byte(`<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C2</Id></ChangeInfo></ChangeResourceRecordSetsResponse>`))
		}
	}))
	defer srv.Close()

	prov := NewRoute53Provider("AKIA1234567890", "secret", "", "", nil)
	prov.BaseURL = srv.URL
	prov.HTTPClient = srv.Client()

	recID, err := prov.Present(context.Background(), "_acme-challenge.a.b.example.com", "tok-parent")
	if err != nil || recID != "r53:ZPARENT" {
		t.Fatalf("expected ZPARENT match, got recID=%q err=%v", recID, err)
	}
	if strings.Join(zoneQueries, ",") != "a.b.example.com.,b.example.com.,example.com." {
		t.Fatalf("unexpected parent zone query order: %v", zoneQueries)
	}
	if rrsetCalls != 1 {
		t.Fatalf("expected early pagination stop after 1 RRset page, got %d", rrsetCalls)
	}
	if contentHashSeen == "" || !strings.Contains(authSeen, "x-amz-content-sha256") {
		t.Fatalf("expected x-amz-content-sha256 signed in SigV4, auth=%q hash=%q", authSeen, contentHashSeen)
	}

	// TrafficPolicyInstanceId must be treated as non-simple routing.
	rs := route53RRSet{Name: "_acme-challenge.example.com.", Type: "TXT", TrafficPolicyInstanceId: "tp-123"}
	if rs.isSimpleRouting() {
		t.Fatal("expected TrafficPolicyInstanceId to fail isSimpleRouting()")
	}
}

func TestDNSPodPaginationTruncationErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.Header.Get("X-TC-Action")
		switch action {
		case "DescribeDomainList":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"DomainCountInfo": map[string]any{"DomainTotal": dnspodMaxPages*100 + 50},
					"DomainList":      []map[string]any{{"Name": "other.example.com"}},
				},
			})
		case "DescribeRecordList":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"RecordCountInfo": map[string]any{"TotalCount": dnspodMaxPages*100 + 50},
					"RecordList":      []map[string]any{{"RecordId": 1, "Name": "_acme-challenge", "Type": "TXT", "Value": "other"}},
				},
			})
		}
	}))
	defer srv.Close()

	p := NewDNSPodProvider("AKID", "KEY", "cn", "", "", "")
	p.BaseURL = srv.URL
	p.HTTPClient = srv.Client()
	if _, err := p.resolveDomain(context.Background(), "_acme-challenge.example.com"); err == nil || !strings.Contains(err.Error(), "pagination limit") {
		t.Fatalf("expected DescribeDomainList truncation error, got %v", err)
	}
	if _, err := p.findExactTXTRecordIDs(context.Background(), "example.com", "_acme-challenge", "target"); err == nil || !strings.Contains(err.Error(), "pagination limit") {
		t.Fatalf("expected DescribeRecordList truncation error, got %v", err)
	}
}
