package reputation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vyto4ka/vycheck/internal/netx"
)

func TestDNSBLValidationAndReverse(t *testing.T) {
	if !IsValidDNSBLHit(netip.MustParseAddr("127.0.0.2")) {
		t.Fatal("127.0.0.2 must be recognized as a real DNSBL listing")
	}
	if IsValidDNSBLHit(netip.MustParseAddr("127.255.255.254")) {
		t.Fatal("127.255.255.254 open-resolver code must NOT be treated as a listing")
	}
	if rev := ReverseForDNSBL(netip.MustParseAddr("198.51.100.42")); rev != "42.100.51.198" {
		t.Fatalf("unexpected v4 reverse: %s", rev)
	}
	rev6 := ReverseForDNSBL(netip.MustParseAddr("2001:db8::1"))
	if !strings.HasPrefix(rev6, "1.0.0.0.") || !strings.HasSuffix(rev6, ".8.b.d.0.1.0.0.2") {
		t.Fatalf("unexpected v6 reverse: %s", rev6)
	}
}

func TestReputationCheckDoubleISPAndRisk(t *testing.T) {
	testIP := netip.MustParseAddr("198.51.100.7")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/pc/"):
			_, _ = w.Write([]byte(`{"status":"ok","198.51.100.7":{"network":{"type":"Residential"},"detections":{"risk":8,"vpn":false,"proxy":false,"hosting":false}}}`))
		case strings.HasPrefix(r.URL.Path, "/ipapi"):
			_, _ = w.Write([]byte(`{"is_vpn":false,"is_datacenter":false,"asn":{"type":"isp"},"company":{"type":"isp","abuser_score":"0.0020 (Very Low)"}}`))
		case strings.HasPrefix(r.URL.Path, "/scam/"):
			_, _ = w.Write([]byte(`<html><body><div>Fraud Score: 12</div></body></html>`))
		case strings.HasPrefix(r.URL.Path, "/ipq/"):
			_, _ = w.Write([]byte(`{"risk":{"risk_score":10,"is_vpn":false}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	stack, err := netx.New(netx.Options{Timeout: 3 * time.Second, DoHURL: "off"})
	if err != nil {
		t.Fatalf("netx.New: %v", err)
	}

	rep := Check(context.Background(), stack, netx.V4, testIP, Options{
		Deep:            false,
		ProxyCheckURL:   srv.URL + "/pc/",
		IPAPIURL:        srv.URL + "/ipapi?q=",
		ScamalyticsBase: srv.URL + "/scam/",
		IPQueryBase:     srv.URL + "/ipq/",
	})
	if rep == nil {
		t.Fatal("nil reputation report")
	}
	if !rep.DoubleISP || rep.SpaceType != "ISP (Double-ISP)" {
		t.Fatalf("expected Double-ISP classification, got %+v", rep)
	}
	if rep.RiskLevel != "low" || len(rep.Flags) != 0 {
		t.Fatalf("expected low clean risk, got score=%d level=%s flags=%v", rep.RiskScore, rep.RiskLevel, rep.Flags)
	}
}
