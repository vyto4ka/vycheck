package geo

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

// GoogleConsentCookie bypasses the EU consent.google.com wall without authentication
// so Google's internal IP geo database country is exposed directly.
const GoogleConsentCookie = "SOCS=CAISNQgDEitib3FfaWRlbnRpdHlmcm9udGVuZHVpc2VydmVyXzIwMjUwNzMwLjA1X3AwGgJlbiACGgYIgPC_xAY"

var (
	reGeminiAlpha3     = regexp.MustCompile(`,\d+,\d+,200,"([A-Z]{3})"`)
	reBardSubRegion    = regexp.MustCompile(`\[\[\\"([^"\\]+)\\",\\"S`)
	reGoogleLocaleU    = regexp.MustCompile(`"[a-z]{2}_([A-Z]{2})"`)
	reGoogleLocaleDash = regexp.MustCompile(`"[a-z]{2}-([A-Z]{2})"`)
	rePlayFooter       = regexp.MustCompile(`<div class="yVZQTb">([^<(]+)`)
	reYTInnerTubeGL    = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"`)
	reYTCountryCode    = regexp.MustCompile(`"countryCode"\s*:\s*"([A-Z]{2})"`)
)

// Endpoints allows overriding Google probe URLs in unit tests.
type GoogleEndpoints struct {
	GeminiAppURL  string
	GeminiRPCURL  string
	SearchURL     string
	PlayURL       string
	YouTubeURL    string
	RedirectorURL string
}

// DefaultGoogleEndpoints returns production Google endpoints.
func DefaultGoogleEndpoints() GoogleEndpoints {
	return GoogleEndpoints{
		GeminiAppURL:  "https://gemini.google.com/app",
		GeminiRPCURL:  "https://gemini.google.com/_/BardChatUi/data/batchexecute",
		SearchURL:     "https://www.google.com/?hl=en",
		PlayURL:       "https://play.google.com/",
		YouTubeURL:    "https://www.youtube.com/",
		RedirectorURL: "https://redirector.googlevideo.com/report_mapping?di=no",
	}
}

// CheckGoogleGeo queries 5 distinct Google surfaces concurrently to determine how Google's
// proprietary internal GeoIP database classifies the IP and whether crowd-sourced drift occurred.
func CheckGoogleGeo(ctx context.Context, stack *netx.Stack, f netx.Family, eps GoogleEndpoints) model.GoogleGeoReport {
	if eps.GeminiAppURL == "" {
		eps = DefaultGoogleEndpoints()
	}

	signals := make([]model.GoogleSignal, 5)
	var subRegion string
	var ggcIATA, ggcCountry, ggcCity, ggcPrefix string
	var mu sync.Mutex

	var wg sync.WaitGroup
	wg.Add(5)

	// 1. Google Core / Gemini Geo Gate + batchexecute K4WWud
	go func() {
		defer wg.Done()
		sig := model.GoogleSignal{ID: "google_core", Name: "Google Core / Gemini DB"}
		resp, err := stack.Do(ctx, f, netx.Request{
			URL: eps.GeminiAppURL,
			Headers: map[string]string{
				"Cookie":          GoogleConsentCookie,
				"Accept-Language": "en-US,en;q=0.9",
			},
		})
		if err != nil {
			sig.Error = err.Error()
		} else {
			if m := reGeminiAlpha3.FindStringSubmatch(resp.Text()); len(m) == 2 {
				sig.Country = i18n.NormalizeCountry(m[1])
				sig.Detail = m[1]
			}
		}

		// Secondary RPC probe for fine-grained sub-region string
		form := url.Values{
			"f.req": {`[[["K4WWud","[[0],[\"en-US\"]]",null,"generic"]]]`},
		}
		if rpcResp, rerr := stack.Do(ctx, f, netx.Request{
			Method: "POST",
			URL:    eps.GeminiRPCURL,
			Form:   form,
			Headers: map[string]string{
				"Cookie":          GoogleConsentCookie,
				"Accept-Language": "en-US,en;q=0.9",
			},
		}); rerr == nil {
			if sub := ParseBardSubRegion(rpcResp.Text()); sub != "" {
				mu.Lock()
				subRegion = sub
				mu.Unlock()
				if sig.Detail != "" {
					sig.Detail += " (" + sub + ")"
				} else {
					sig.Detail = sub
				}
				if sig.Country == "" {
					if parts := strings.Split(sub, ","); len(parts) > 0 {
						sig.Country = i18n.NormalizeCountry(parts[len(parts)-1])
					}
				}
			}
		}
		signals[0] = sig
	}()

	// 2. Google Search Locale
	go func() {
		defer wg.Done()
		sig := model.GoogleSignal{ID: "google_search", Name: "Google Search Locale"}
		resp, err := stack.Do(ctx, f, netx.Request{
			URL: eps.SearchURL,
			Headers: map[string]string{
				"Cookie":          GoogleConsentCookie,
				"Accept-Language": "en-US,en;q=0.9",
			},
		})
		if err != nil {
			sig.Error = err.Error()
		} else {
			sig.Country = ParseGoogleSearchCountry(resp.Text())
		}
		signals[1] = sig
	}()

	// 3. Google Play Store Country
	go func() {
		defer wg.Done()
		sig := model.GoogleSignal{ID: "google_play", Name: "Google Play Store"}
		resp, err := stack.Do(ctx, f, netx.Request{
			URL: eps.PlayURL,
			Headers: map[string]string{
				"Cookie":          GoogleConsentCookie,
				"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
				"Accept-Language": "en-US;q=0.9",
			},
		})
		if err != nil {
			sig.Error = err.Error()
		} else if m := rePlayFooter.FindStringSubmatch(resp.Text()); len(m) == 2 {
			rawName := strings.TrimSpace(m[1])
			sig.Detail = rawName
			sig.Country = i18n.NormalizeCountry(rawName)
		}
		signals[2] = sig
	}()

	// 4. YouTube InnerTube GL
	go func() {
		defer wg.Done()
		sig := model.GoogleSignal{ID: "youtube_gl", Name: "YouTube InnerTube GL"}
		resp, err := stack.Do(ctx, f, netx.Request{
			URL: eps.YouTubeURL,
			Headers: map[string]string{
				"Cookie":          GoogleConsentCookie,
				"Accept-Language": "en-US,en;q=0.9",
			},
		})
		if err != nil {
			sig.Error = err.Error()
		} else {
			sig.Country = ParseYouTubeCountry(resp.Text())
		}
		signals[3] = sig
	}()

	// 5. Google Edge / GGC Redirector Mapping (physical routing edge)
	go func() {
		defer wg.Done()
		sig := model.GoogleSignal{ID: "google_ggc", Name: "Google Edge (GGC)"}
		resp, err := stack.Do(ctx, f, netx.Request{
			URL: eps.RedirectorURL,
		})
		if err != nil {
			sig.Error = err.Error()
		} else {
			prefix, iata := ParseGGCMapping(resp.Text())
			if iata != "" {
				mu.Lock()
				ggcIATA = iata
				ggcPrefix = prefix
				if ap, ok := i18n.LookupIATA(iata); ok {
					ggcCountry = ap.Country
					ggcCity = ap.City
					sig.Country = ap.Country
					sig.Detail = fmt.Sprintf("%s (%s)", iata, ap.City)
				} else {
					sig.Detail = iata
				}
				mu.Unlock()
			}
		}
		signals[4] = sig
	}()

	wg.Wait()

	// Vote across logical Google DB signals (0..3: Core, Search, Play, YouTube).
	counts := map[string]int{}
	var order []string
	for i := 0; i < 4; i++ {
		cc := signals[i].Country
		if cc == "" {
			continue
		}
		if counts[cc] == 0 {
			order = append(order, cc)
		}
		counts[cc]++
	}
	var primary string
	bestCount := 0
	for _, cc := range order {
		if counts[cc] > bestCount {
			bestCount = counts[cc]
			primary = cc
		}
	}

	return model.GoogleGeoReport{
		PrimaryCountry: primary,
		SubRegion:      subRegion,
		GGCIATA:        ggcIATA,
		GGCCountry:     ggcCountry,
		GGCCity:        ggcCity,
		GGCPrefix:      ggcPrefix,
		Signals:        signals,
	}
}

// EvaluateGoogleDrift compares Google's logical Geo DB verdict against GeoIP consensus / GGC edge.
func EvaluateGoogleDrift(g *model.GoogleGeoReport, consensusCC, expectedCC string, lang i18n.Lang) {
	if g == nil || g.PrimaryCountry == "" {
		return
	}
	ref := consensusCC
	if ref == "" {
		ref = expectedCC
	}
	if ref == "" {
		ref = g.GGCCountry
	}
	if ref == "" || strings.EqualFold(g.PrimaryCountry, ref) {
		return
	}

	g.DriftDetected = true
	g.DriftFrom = strings.ToUpper(ref)
	g.DriftTo = strings.ToUpper(g.PrimaryCountry)

	if lang == i18n.EN {
		if g.DriftTo == "RU" {
			g.DriftNote = fmt.Sprintf("Google DB Drift (%s -> RU): IP migrated to Russia in Google's internal DB (ad-free YouTube, but Gemini/NotebookLM & foreign Play Store are blocked as RU).", g.DriftFrom)
		} else {
			g.DriftNote = fmt.Sprintf("Google DB Drift (%s -> %s): Google's internal IP database disagrees with standard GeoIP (%s).", g.DriftFrom, g.DriftTo, g.DriftFrom)
		}
		return
	}
	if g.DriftTo == "RU" {
		g.DriftNote = fmt.Sprintf("Google DB Drift (%s -> RU): IP «прогрет» и перенесён в РФ внутри базы Google (YouTube без рекламы, но Gemini, NotebookLM и зарубежный Google Play заблокированы как для РФ).", g.DriftFrom)
	} else {
		g.DriftNote = fmt.Sprintf("Google DB Drift (%s -> %s): внутренняя БД Google расходится с остальными GeoIP базами (%s).", g.DriftFrom, g.DriftTo, g.DriftFrom)
	}
}

// ParseGoogleSearchCountry extracts the two-letter country code from Google homepage HTML.
func ParseGoogleSearchCountry(body string) string {
	if m := reGoogleLocaleU.FindStringSubmatch(body); len(m) == 2 {
		return i18n.NormalizeCountry(m[1])
	}
	if all := reGoogleLocaleDash.FindAllStringSubmatch(body, -1); len(all) > 0 {
		return i18n.NormalizeCountry(all[len(all)-1][1])
	}
	return ""
}

// ParseYouTubeCountry extracts INNERTUBE_CONTEXT_GL or countryCode from YouTube HTML.
func ParseYouTubeCountry(body string) string {
	if m := reYTInnerTubeGL.FindStringSubmatch(body); len(m) == 2 {
		return i18n.NormalizeCountry(m[1])
	}
	if m := reYTCountryCode.FindStringSubmatch(body); len(m) == 2 {
		return i18n.NormalizeCountry(m[1])
	}
	return ""
}

// ParseBardSubRegion extracts location string out of batchexecute K4WWud response.
func ParseBardSubRegion(body string) string {
	if m := reBardSubRegion.FindStringSubmatch(body); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// ParseGGCMapping parses "prefix => fra16s52" or "prefix => isp-led02s01" into prefix and uppercase 3-letter IATA.
func ParseGGCMapping(body string) (prefix, iata string) {
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[1] == "=>" {
			prefix = fields[0]
			cluster := fields[2]
			if idx := strings.LastIndex(cluster, "-"); idx >= 0 && idx+1 < len(cluster) {
				cluster = cluster[idx+1:]
			}
			if len(cluster) >= 3 {
				cand := strings.ToUpper(cluster[:3])
				if cand[0] >= 'A' && cand[0] <= 'Z' && cand[1] >= 'A' && cand[1] <= 'Z' && cand[2] >= 'A' && cand[2] <= 'Z' {
					return prefix, cand
				}
			}
		}
	}
	return "", ""
}
