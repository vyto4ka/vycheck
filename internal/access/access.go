package access

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/vyto4ka/vycheck/internal/geo"
	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/jsonx"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

var (
	reGoogleBlocked = regexp.MustCompile(`(?i)unusual traffic from|is blocked|unaddressed abuse|g-recaptcha`)
	reSpotifyGeo    = regexp.MustCompile(`"geoLocationCountryCode"\s*:\s*"([^"]+)"`)
	reSteamCookie   = regexp.MustCompile(`steamCountry=([A-Za-z]{2})`)
	rePSCountry     = regexp.MustCompile(`(?i)country=([A-Za-z]{2})`)
	reTikTokRegion  = regexp.MustCompile(`"region"\s*:\s*"([A-Za-z]{2})"`)
	reGeminiAlpha3  = regexp.MustCompile(`,\d+,\d+,200,"([A-Z]{3})"`)
)

const (
	netflixLicensedID = "70143836"
	netflixOriginalID = "80197526"
)

var geminiBlockedAlpha3 = map[string]bool{
	"RUS": true, "BLR": true, "CHN": true, "PRK": true, "IRN": true, "CUB": true, "SYR": true,
}

// Probe defines a single unauthenticated service availability check.
type Probe struct {
	ID       string
	Name     string
	Category string
	Run      func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult
}

// DefaultProbes returns the full set of unauthenticated service probes run in min, med, and full modes.
func DefaultProbes() []Probe {
	return []Probe{
		probeGoogleCaptcha(),
		probeCloudflareChallenge(),
		probeYouTubePremium(),
		probeYouTubeMusic(),
		probeNetflix("https://www.netflix.com"),
		probeTikTok(),
		probeSpotify(),
		probeTwitch(),
		probeReddit(),
		probeInstagram(),
		probeChatGPTWeb(),
		probeChatGPTApp(),
		probeOpenAIAPI(),
		probeClaude(),
		probeGemini(),
		probeNotebookLM(),
		probeDeepSeekAPI(),
		probeSteam(),
		probePlayStation(),
		probeJetBrains(),
		probeApple(),
		probeGitHub(),
	}
}

// RunAll executes all probes concurrently and returns results in display order.
func RunAll(ctx context.Context, stack *netx.Stack, f netx.Family, probes []Probe) []model.ServiceResult {
	if len(probes) == 0 {
		probes = DefaultProbes()
	}
	out := make([]model.ServiceResult, len(probes))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	for i, p := range probes {
		wg.Add(1)
		go func(idx int, pr Probe) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				out[idx] = model.ServiceResult{ID: pr.ID, Name: pr.Name, Category: pr.Category, State: model.ServiceError, Detail: "canceled"}
				return
			}
			res := pr.Run(ctx, stack, f)
			res.ID = pr.ID
			res.Name = pr.Name
			res.Category = pr.Category
			out[idx] = res
		}(i, p)
	}
	wg.Wait()
	return out
}

func isCFChallenge(status int, bodyLower string) bool {
	if status != 403 && status != 429 && status != 503 {
		return false
	}
	for _, marker := range []string{"cf_chl_opt", "_cf_chl", "just a moment", "cf-browser-verification", "turnstile"} {
		if strings.Contains(bodyLower, marker) {
			return true
		}
	}
	return false
}

func probeGoogleCaptcha() Probe {
	return Probe{
		ID: "google_captcha", Name: "Google Search (No Captcha)", Category: "antibot",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{
				URL: "https://www.google.com/search?q=cats",
				Headers: map[string]string{
					"Cookie":          geo.GoogleConsentCookie,
					"Accept-Language": "en-US,en;q=0.9",
				},
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError, Detail: "timeout / unreachable"}
			}
			if resp.Status == http.StatusTooManyRequests || reGoogleBlocked.MatchString(resp.Text()) {
				return model.ServiceResult{State: model.ServiceChallenged, Detail: "CAPTCHA / HTTP 429"}
			}
			return model.ServiceResult{State: model.ServiceAvailable, Detail: "clean"}
		},
	}
}

func probeCloudflareChallenge() Probe {
	return Probe{
		ID: "cloudflare_edge", Name: "Cloudflare Edge", Category: "antibot",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{URL: "https://cp.cloudflare.com/generate_204"})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError, Detail: "unreachable"}
			}
			if resp.Status == http.StatusNoContent || resp.Status == http.StatusOK {
				return model.ServiceResult{State: model.ServiceAvailable, Detail: "204 OK"}
			}
			if isCFChallenge(resp.Status, strings.ToLower(resp.Text())) {
				return model.ServiceResult{State: model.ServiceChallenged, Detail: "JS/Turnstile challenge"}
			}
			return model.ServiceResult{State: model.ServiceRestricted, Detail: http.StatusText(resp.Status)}
		},
	}
}

func probeYouTubePremium() Probe {
	return Probe{
		ID: "youtube_premium", Name: "YouTube Premium", Category: "media",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{
				URL: "https://www.youtube.com/premium",
				Headers: map[string]string{
					"Cookie":          geo.GoogleConsentCookie,
					"Accept-Language": "en-US,en;q=0.9",
				},
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError, Detail: "request failed"}
			}
			text := resp.Text()
			cc := geo.ParseYouTubeCountry(text)
			lower := strings.ToLower(text)
			switch {
			case strings.Contains(lower, "youtube premium is not available in your country"):
				return model.ServiceResult{State: model.ServiceBlocked, Region: cc, Detail: "not offered in country"}
			case strings.Contains(lower, "ad-free") || strings.Contains(lower, "youtube premium"):
				return model.ServiceResult{State: model.ServiceAvailable, Region: cc}
			default:
				return model.ServiceResult{State: model.ServiceError, Region: cc, Detail: "unrecognized page"}
			}
		},
	}
}

func probeYouTubeMusic() Probe {
	return Probe{
		ID: "youtube_music", Name: "YouTube Music", Category: "media",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{
				URL: "https://music.youtube.com/",
				Headers: map[string]string{
					"Cookie":          geo.GoogleConsentCookie,
					"Accept-Language": "en-US,en;q=0.9",
				},
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			if strings.Contains(strings.ToLower(resp.Text()), "not available in your area") {
				return model.ServiceResult{State: model.ServiceBlocked, Detail: "region blocked"}
			}
			return model.ServiceResult{State: model.ServiceAvailable}
		},
	}
}

// CheckNetflixAt tests both licensed and original titles against base (exported for httptest).
func CheckNetflixAt(ctx context.Context, stack *netx.Stack, f netx.Family, base string) model.ServiceResult {
	cc, ok, err := checkNetflixTitle(ctx, stack, f, base, netflixLicensedID)
	if err != nil {
		return model.ServiceResult{State: model.ServiceError, Detail: "request failed"}
	}
	if ok {
		return model.ServiceResult{State: model.ServiceAvailable, Region: cc, Detail: "Full catalogue"}
	}
	cc, ok, err = checkNetflixTitle(ctx, stack, f, base, netflixOriginalID)
	if err != nil {
		return model.ServiceResult{State: model.ServiceError, Detail: "request failed"}
	}
	if ok {
		return model.ServiceResult{State: model.ServiceRestricted, Region: cc, Detail: "Originals Only (hosting IP flagged)"}
	}
	return model.ServiceResult{State: model.ServiceBlocked, Detail: "blocked"}
}

func probeNetflix(base string) Probe {
	return Probe{
		ID: "netflix", Name: "Netflix", Category: "media",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			return CheckNetflixAt(ctx, stack, f, base)
		},
	}
}

func checkNetflixTitle(ctx context.Context, stack *netx.Stack, f netx.Family, base, id string) (string, bool, error) {
	resp, err := stack.Do(ctx, f, netx.Request{URL: strings.TrimRight(base, "/") + "/title/" + id})
	if err != nil {
		return "", false, err
	}
	if resp.Status == http.StatusNotFound || resp.Status < 200 || resp.Status >= 400 {
		return "", false, nil
	}
	u, err := url.Parse(resp.FinalURL)
	if err != nil {
		return "US", true, nil
	}
	seg := strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 2)
	if len(seg) == 0 || seg[0] == "" || seg[0] == "title" {
		return "US", true, nil
	}
	cc, _, _ := strings.Cut(seg[0], "-")
	if norm := i18n.NormalizeCountry(cc); norm != "" {
		return norm, true, nil
	}
	return "US", true, nil
}

func probeTikTok() Probe {
	return Probe{
		ID: "tiktok", Name: "TikTok", Category: "social",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{
				URL:     "https://www.tiktok.com/explore",
				Headers: map[string]string{"Accept-Language": "en-US,en;q=0.9"},
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			if resp.Status == http.StatusForbidden || resp.Status == 451 {
				return model.ServiceResult{State: model.ServiceBlocked}
			}
			var cc string
			if m := reTikTokRegion.FindStringSubmatch(resp.Text()); len(m) == 2 {
				cc = i18n.NormalizeCountry(m[1])
			}
			return model.ServiceResult{State: model.ServiceAvailable, Region: cc}
		},
	}
}

func probeSpotify() Probe {
	return Probe{
		ID: "spotify", Name: "Spotify", Category: "media",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{URL: "https://accounts.spotify.com/status"})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			var cc string
			if m := reSpotifyGeo.FindStringSubmatch(resp.Text()); len(m) == 2 {
				cc = i18n.NormalizeCountry(m[1])
			}
			if cc == "RU" {
				return model.ServiceResult{State: model.ServiceBlocked, Region: cc, Detail: "region unsupported"}
			}
			if resp.Status >= 200 && resp.Status < 400 {
				return model.ServiceResult{State: model.ServiceAvailable, Region: cc}
			}
			return model.ServiceResult{State: model.ServiceRestricted, Region: cc}
		},
	}
}

func probeTwitch() Probe {
	return Probe{
		ID: "twitch", Name: "Twitch", Category: "media",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			payload := `[{"operationName":"VerifyEmail_CurrentUser","variables":{},"extensions":{"persistedQuery":{"version":1,"sha256Hash":"f9e7dcdf7e99c314c82d8f7f725fab5f99d1df3d7359b53c9ae122deec590198"}}}]`
			resp, err := stack.Do(ctx, f, netx.Request{
				Method:  http.MethodPost,
				URL:     "https://gql.twitch.tv/gql",
				RawBody: []byte(payload),
				Headers: map[string]string{
					"Client-Id":    "kimne78kx3ncx6brgo4mv6wki5h1ko",
					"Content-Type": "application/json",
				},
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			cc := i18n.NormalizeCountry(jsonx.String(resp.Body, "0.data.requestInfo.countryCode"))
			if resp.Status >= 200 && resp.Status < 400 {
				return model.ServiceResult{State: model.ServiceAvailable, Region: cc}
			}
			return model.ServiceResult{State: model.ServiceBlocked}
		},
	}
}

func probeReddit() Probe {
	return Probe{
		ID: "reddit", Name: "Reddit (Guest)", Category: "social",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{
				URL:     "https://www.reddit.com/",
				Headers: map[string]string{"Accept-Language": "en-US,en;q=0.9"},
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			lower := strings.ToLower(resp.Text())
			if resp.Status == http.StatusForbidden || strings.Contains(lower, "whoa there, pardner") || strings.Contains(lower, "blocked by network security") {
				return model.ServiceResult{State: model.ServiceBlocked, Detail: "datacenter IP blocked (403)"}
			}
			if resp.Status >= 200 && resp.Status < 400 {
				return model.ServiceResult{State: model.ServiceAvailable}
			}
			return model.ServiceResult{State: model.ServiceRestricted, Detail: http.StatusText(resp.Status)}
		},
	}
}

func probeInstagram() Probe {
	return Probe{
		ID: "instagram", Name: "Instagram", Category: "social",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{
				URL:     "https://www.instagram.com/",
				Headers: map[string]string{"Accept": "text/html,application/xhtml+xml"},
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			if resp.Status >= 200 && resp.Status < 400 {
				return model.ServiceResult{State: model.ServiceAvailable}
			}
			return model.ServiceResult{State: model.ServiceBlocked}
		},
	}
}

func probeChatGPTWeb() Probe {
	return Probe{
		ID: "chatgpt_web", Name: "ChatGPT (Web)", Category: "ai",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{URL: "https://api.openai.com/compliance/cookie_requirements"})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			lower := strings.ToLower(resp.Text())
			if isCFChallenge(resp.Status, lower) {
				return model.ServiceResult{State: model.ServiceChallenged, Detail: "Cloudflare challenge"}
			}
			if strings.Contains(lower, "unsupported_country") {
				return model.ServiceResult{State: model.ServiceBlocked, Detail: "unsupported country"}
			}
			var cc string
			if trace, terr := stack.Do(ctx, f, netx.Request{URL: "https://chatgpt.com/cdn-cgi/trace"}); terr == nil {
				for _, line := range strings.Split(trace.Text(), "\n") {
					if k, v, ok := strings.Cut(line, "="); ok && k == "loc" {
						cc = i18n.NormalizeCountry(v)
					}
				}
			}
			return model.ServiceResult{State: model.ServiceAvailable, Region: cc}
		},
	}
}

func probeChatGPTApp() Probe {
	return Probe{
		ID: "chatgpt_app", Name: "ChatGPT (Mobile/iOS)", Category: "ai",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{URL: "https://ios.chat.openai.com/"})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			lower := strings.ToLower(resp.Text())
			if strings.Contains(lower, "disallowed isp") || strings.Contains(lower, "vpn") || strings.Contains(lower, "something went wrong") {
				return model.ServiceResult{State: model.ServiceBlocked, Detail: "disallowed ISP / VPN flagged"}
			}
			if strings.Contains(lower, "unsupported_country") {
				return model.ServiceResult{State: model.ServiceBlocked, Detail: "unsupported country"}
			}
			if isCFChallenge(resp.Status, lower) {
				return model.ServiceResult{State: model.ServiceChallenged, Detail: "Cloudflare challenge"}
			}
			return model.ServiceResult{State: model.ServiceAvailable}
		},
	}
}

func probeOpenAIAPI() Probe {
	return Probe{
		ID: "openai_api", Name: "OpenAI API", Category: "ai",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{URL: "https://api.openai.com/v1/models"})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			lower := strings.ToLower(resp.Text())
			if isCFChallenge(resp.Status, lower) {
				return model.ServiceResult{State: model.ServiceChallenged, Detail: "challenged"}
			}
			if strings.Contains(lower, "unsupported_country") {
				return model.ServiceResult{State: model.ServiceBlocked, Detail: "region blocked"}
			}
			if resp.Status == http.StatusUnauthorized || (resp.Status >= 200 && resp.Status < 300) {
				return model.ServiceResult{State: model.ServiceAvailable}
			}
			return model.ServiceResult{State: model.ServiceRestricted}
		},
	}
}

func probeClaude() Probe {
	return Probe{
		ID: "claude", Name: "Claude / Anthropic", Category: "ai",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{
				URL:     "https://api.anthropic.com/v1/models",
				Headers: map[string]string{"anthropic-version": "2023-06-01"},
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			lower := strings.ToLower(resp.Text())
			if isCFChallenge(resp.Status, lower) {
				return model.ServiceResult{State: model.ServiceChallenged, Detail: "Cloudflare challenge"}
			}
			if strings.Contains(lower, "unsupported_country") || strings.Contains(lower, "request not allowed") {
				return model.ServiceResult{State: model.ServiceBlocked, Detail: "region blocked"}
			}
			if resp.Status == http.StatusUnauthorized || (resp.Status >= 200 && resp.Status < 300) {
				return model.ServiceResult{State: model.ServiceAvailable}
			}
			return model.ServiceResult{State: model.ServiceRestricted}
		},
	}
}

func probeGemini() Probe {
	return Probe{
		ID: "gemini", Name: "Google Gemini", Category: "ai",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{
				URL: "https://gemini.google.com/app",
				Headers: map[string]string{
					"Cookie":          geo.GoogleConsentCookie,
					"Accept-Language": "en-US,en;q=0.9",
				},
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			m := reGeminiAlpha3.FindStringSubmatch(resp.Text())
			if len(m) < 2 {
				return model.ServiceResult{State: model.ServiceError, Detail: "unknown region"}
			}
			a3 := m[1]
			cc := i18n.NormalizeCountry(a3)
			if geminiBlockedAlpha3[a3] {
				return model.ServiceResult{State: model.ServiceBlocked, Region: cc, Detail: "blocked in Google DB (" + a3 + ")"}
			}
			return model.ServiceResult{State: model.ServiceAvailable, Region: cc}
		},
	}
}

func probeNotebookLM() Probe {
	return Probe{
		ID: "notebooklm", Name: "Google NotebookLM", Category: "ai",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{
				URL: "https://notebooklm.google.com/",
				Headers: map[string]string{
					"Cookie":          geo.GoogleConsentCookie,
					"Accept-Language": "en-US,en;q=0.9",
				},
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			if strings.Contains(resp.FinalURL, "location=unsupported") {
				return model.ServiceResult{State: model.ServiceBlocked, Detail: "unsupported country"}
			}
			if strings.Contains(resp.FinalURL, "accounts.google.com") || (resp.Status >= 200 && resp.Status < 400) {
				return model.ServiceResult{State: model.ServiceAvailable}
			}
			return model.ServiceResult{State: model.ServiceRestricted}
		},
	}
}

func probeDeepSeekAPI() Probe {
	return Probe{
		ID: "deepseek_api", Name: "DeepSeek API", Category: "ai",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{URL: "https://api.deepseek.com/models"})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			if resp.Status == http.StatusUnauthorized || (resp.Status >= 200 && resp.Status < 300) {
				return model.ServiceResult{State: model.ServiceAvailable}
			}
			return model.ServiceResult{State: model.ServiceRestricted}
		},
	}
}

func probeSteam() Probe {
	return Probe{
		ID: "steam", Name: "Steam Store", Category: "gaming",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{
				URL:        "https://store.steampowered.com/",
				NoRedirect: true,
			})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			var cc string
			for _, c := range resp.Headers.Values("Set-Cookie") {
				if m := reSteamCookie.FindStringSubmatch(c); len(m) == 2 {
					cc = i18n.NormalizeCountry(m[1])
					break
				}
			}
			if resp.Status >= 200 && resp.Status < 400 {
				return model.ServiceResult{State: model.ServiceAvailable, Region: cc}
			}
			return model.ServiceResult{State: model.ServiceBlocked}
		},
	}
}

func probePlayStation() Probe {
	return Probe{
		ID: "playstation", Name: "PlayStation", Category: "gaming",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{URL: "https://www.playstation.com/"})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			var cc string
			if m := rePSCountry.FindStringSubmatch(resp.FinalURL); len(m) == 2 {
				cc = i18n.NormalizeCountry(m[1])
			} else if seg := strings.Split(strings.TrimPrefix(resp.FinalURL, "https://www.playstation.com/"), "/"); len(seg) > 0 {
				if parts := strings.Split(seg[0], "-"); len(parts) == 2 {
					cc = i18n.NormalizeCountry(parts[1])
				}
			}
			if resp.Status == http.StatusForbidden {
				return model.ServiceResult{State: model.ServiceBlocked, Detail: "Akamai 403"}
			}
			return model.ServiceResult{State: model.ServiceAvailable, Region: cc}
		},
	}
}

func probeJetBrains() Probe {
	return Probe{
		ID: "jetbrains", Name: "JetBrains", Category: "gaming",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{URL: "https://data.services.jetbrains.com/geo"})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			cc := i18n.NormalizeCountry(jsonx.String(resp.Body, "code"))
			if cc == "RU" || cc == "BY" {
				return model.ServiceResult{State: model.ServiceRestricted, Region: cc, Detail: "commercial sales restricted"}
			}
			if resp.Status == http.StatusOK {
				return model.ServiceResult{State: model.ServiceAvailable, Region: cc}
			}
			return model.ServiceResult{State: model.ServiceBlocked}
		},
	}
}

func probeApple() Probe {
	return Probe{
		ID: "apple", Name: "Apple Services", Category: "gaming",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{URL: "https://gspe1-ssl.ls.apple.com/pep/gcc"})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			cc := i18n.NormalizeCountry(strings.TrimSpace(resp.Text()))
			if resp.Status == http.StatusOK {
				return model.ServiceResult{State: model.ServiceAvailable, Region: cc}
			}
			return model.ServiceResult{State: model.ServiceRestricted}
		},
	}
}

func probeGitHub() Probe {
	return Probe{
		ID: "github", Name: "GitHub", Category: "gaming",
		Run: func(ctx context.Context, stack *netx.Stack, f netx.Family) model.ServiceResult {
			resp, err := stack.Do(ctx, f, netx.Request{URL: "https://api.github.com/meta"})
			if err != nil {
				return model.ServiceResult{State: model.ServiceError}
			}
			if resp.Status == http.StatusOK {
				return model.ServiceResult{State: model.ServiceAvailable}
			}
			return model.ServiceResult{State: model.ServiceRestricted}
		},
	}
}
