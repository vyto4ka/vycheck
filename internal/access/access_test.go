package access

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

func TestCheckNetflixModes(t *testing.T) {
	stack, err := netx.New(netx.Options{Timeout: 3 * time.Second, DoHURL: "off"})
	if err != nil {
		t.Fatalf("netx.New: %v", err)
	}

	// 1. Full catalogue in Germany
	srvFull := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/title/"+netflixLicensedID {
			http.Redirect(w, r, "/de-en/title/"+netflixLicensedID, http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srvFull.Close()

	r1 := CheckNetflixAt(context.Background(), stack, netx.V4, srvFull.URL)
	if r1.State != model.ServiceAvailable || r1.Region != "DE" {
		t.Fatalf("want Available DE, got %+v", r1)
	}

	// 2. Originals Only (hosting IP flagged)
	srvOrig := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/title/" + netflixLicensedID:
			http.NotFound(w, r)
		case "/title/" + netflixOriginalID:
			http.Redirect(w, r, "/nl-en/title/"+netflixOriginalID, http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srvOrig.Close()

	r2 := CheckNetflixAt(context.Background(), stack, netx.V4, srvOrig.URL)
	if r2.State != model.ServiceRestricted || r2.Region != "NL" {
		t.Fatalf("want Restricted NL, got %+v", r2)
	}

	// 3. Completely blocked
	srvBlocked := httptest.NewServer(http.NotFoundHandler())
	defer srvBlocked.Close()

	r3 := CheckNetflixAt(context.Background(), stack, netx.V4, srvBlocked.URL)
	if r3.State != model.ServiceBlocked {
		t.Fatalf("want Blocked, got %+v", r3)
	}
}
