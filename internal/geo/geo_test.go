package geo

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

func TestParseGGCMapping(t *testing.T) {
	p1, iata1 := ParseGGCMapping("88.198.0.0/16 => fra16s52\n")
	if p1 != "88.198.0.0/16" || iata1 != "FRA" {
		t.Fatalf("unexpected fra parse: prefix=%q iata=%q", p1, iata1)
	}

	p2, iata2 := ParseGGCMapping("188.186.0.0/15 => ertelecom-led02s11")
	if p2 != "188.186.0.0/15" || iata2 != "LED" {
		t.Fatalf("unexpected led parse: prefix=%q iata=%q", p2, iata2)
	}
}

func TestCheckGoogleGeoAndDrift(t *testing.T) {
	var sawConsentCookie atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "SOCS=") {
			sawConsentCookie.Store(true)
		}
		switch r.URL.Path {
		case "/gemini":
			_, _ = w.Write([]byte(`window.WIZ=[1,12,99,200,"RUS"];`))
		case "/rpc":
			_, _ = w.Write([]byte(`)]}'` + "\n" + `[["wrb.fr","K4WWud","[[\"Moscow, Russia\",\"SW_1\"]]",null]]`))
		case "/search":
			_, _ = w.Write([]byte(`<html><script>var lc="ru_RU";</script></html>`))
		case "/play":
			_, _ = w.Write([]byte(`<footer><div class="yVZQTb">Russia (Русский)</div></footer>`))
		case "/yt":
			_, _ = w.Write([]byte(`{"INNERTUBE_CONTEXT_GL":"RU"}`))
		case "/ggc":
			_, _ = w.Write([]byte("203.0.113.0/24 => fra24s07\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	stack, err := netx.New(netx.Options{Timeout: 3 * time.Second, DoHURL: "off"})
	if err != nil {
		t.Fatalf("netx.New: %v", err)
	}

	rep := CheckGoogleGeo(context.Background(), stack, netx.V4, GoogleEndpoints{
		GeminiAppURL:  srv.URL + "/gemini",
		GeminiRPCURL:  srv.URL + "/rpc",
		SearchURL:     srv.URL + "/search",
		PlayURL:       srv.URL + "/play",
		YouTubeURL:    srv.URL + "/yt",
		RedirectorURL: srv.URL + "/ggc",
	})

	if !sawConsentCookie.Load() {
		t.Fatal("expected SOCS consent cookie to be sent to Google endpoints")
	}
	if rep.PrimaryCountry != "RU" {
		t.Fatalf("want PrimaryCountry=RU, got %q", rep.PrimaryCountry)
	}
	if rep.SubRegion != "Moscow, Russia" {
		t.Fatalf("want SubRegion='Moscow, Russia', got %q", rep.SubRegion)
	}
	if rep.GGCIATA != "FRA" || rep.GGCCountry != "DE" {
		t.Fatalf("want GGC FRA/DE, got %q/%q", rep.GGCIATA, rep.GGCCountry)
	}

	EvaluateGoogleDrift(&rep, "DE", "DE", i18n.RU)
	if !rep.DriftDetected || rep.DriftFrom != "DE" || rep.DriftTo != "RU" {
		t.Fatalf("expected DE->RU drift to be flagged, got %+v", rep)
	}
	if !strings.Contains(rep.DriftNote, "отнесён к РФ") {
		t.Fatalf("expected Russian drift explanation, got %q", rep.DriftNote)
	}
}

func TestCheckGeoConsensus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/p1":
			_, _ = w.Write([]byte(`{"cc":"DE"}`))
		case "/p2":
			_, _ = w.Write([]byte(`{"cc":"de"}`))
		case "/p3":
			_, _ = w.Write([]byte(`{"cc":"NL"}`))
		}
	}))
	defer srv.Close()

	stack, err := netx.New(netx.Options{Timeout: 3 * time.Second, DoHURL: "off"})
	if err != nil {
		t.Fatalf("netx.New: %v", err)
	}

	specs := []ProviderSpec{
		{ID: "p1", Name: "P1", Group: "geoip", URL: srv.URL + "/p1", JSONPath: "cc"},
		{ID: "p2", Name: "P2", Group: "geoip", URL: srv.URL + "/p2", JSONPath: "cc"},
		{ID: "p3", Name: "P3", Group: "geoip", URL: srv.URL + "/p3", JSONPath: "cc"},
	}

	rep := CheckGeoConsensus(context.Background(), stack, netx.V4, netip.MustParseAddr("198.51.100.10"), "FI", specs)
	if rep.Country != "DE" || rep.AgreeCount != 2 || rep.TotalAnswered != 3 {
		t.Fatalf("unexpected consensus: %+v", rep)
	}
	if len(rep.Outliers) != 1 || rep.Outliers[0].Country != "NL" {
		t.Fatalf("expected NL outlier, got %+v", rep.Outliers)
	}
	if rep.MatchesExpected == nil || *rep.MatchesExpected {
		t.Fatalf("expected mismatch against FI, got %+v", rep.MatchesExpected)
	}

	matchRep := SummarizeConsensus([]model.GeoEntry{{ID: "a", Country: "DE"}}, "DE")
	if matchRep.MatchesExpected == nil || !*matchRep.MatchesExpected {
		t.Fatalf("expected match against DE")
	}
}
