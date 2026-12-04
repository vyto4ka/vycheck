package geo

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/jsonx"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

// ProviderSpec defines a declarative GeoIP or CDN country lookup.
type ProviderSpec struct {
	ID       string
	Name     string
	Group    string
	URL      string
	JSONPath string
	Headers  map[string]string
	V6OverV4 bool
	Custom   func(ctx context.Context, stack *netx.Stack, f netx.Family, ip netip.Addr) string
}

const fastComAPIURL = "https://api.fast.com/netflix/speedtest/v2?https=true&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=1"

// DefaultProviders returns the 15 independent GeoIP databases and CDN endpoints.
func DefaultProviders() []ProviderSpec {
	return []ProviderSpec{
		{
			ID: "ripe_rdap", Name: "RIPE / RDAP", Group: "geoip",
			URL: "https://rdap.db.ripe.net/ip/{ip}", JSONPath: "country",
		},
		{
			ID: "maxmind", Name: "MaxMind GeoIP2", Group: "geoip",
			URL:      "https://geoip.maxmind.com/geoip/v2.1/city/me",
			JSONPath: "country.iso_code",
			Headers:  map[string]string{"Referer": "https://www.maxmind.com"},
		},
		{
			ID: "ipinfo", Name: "IPinfo.io", Group: "geoip",
			URL: "https://ipinfo.io/{ip}/json", JSONPath: "country", V6OverV4: true,
		},
		{
			ID: "cloudflare", Name: "Cloudflare Trace", Group: "cdn",
			Custom: func(ctx context.Context, stack *netx.Stack, f netx.Family, _ netip.Addr) string {
				resp, err := stack.Do(ctx, f, netx.Request{URL: "https://www.cloudflare.com/cdn-cgi/trace"})
				if err != nil || resp.Status != http.StatusOK {
					return ""
				}
				return parseTraceField(resp.Text(), "loc")
			},
		},
		{
			ID: "ipregistry", Name: "ipregistry.co", Group: "geoip",
			URL:      "https://api.ipregistry.co/{ip}?hostname=true&key=sb69ksjcajfs4c",
			JSONPath: "location.country.code",
			Headers:  map[string]string{"Origin": "https://ipregistry.co"},
		},
		{
			ID: "ipapi_is", Name: "ipapi.is", Group: "geoip",
			URL: "https://api.ipapi.is/?q={ip}", JSONPath: "location.country_code", V6OverV4: true,
		},
		{
			ID: "ipapi_co", Name: "ipapi.co", Group: "geoip",
			URL:      "https://ipapi.co/{ip}/json",
			JSONPath: "country",
			Headers:  map[string]string{"Referer": "https://ipapi.co/"},
			V6OverV4: true,
		},
		{
			ID: "ipwhois", Name: "ipwho.is", Group: "geoip",
			URL: "https://ipwho.is/{ip}", JSONPath: "country_code",
		},
		{
			ID: "ipquery", Name: "ipquery.io", Group: "geoip",
			URL: "https://api.ipquery.io/{ip}", JSONPath: "location.country_code",
		},
		{
			ID: "country_is", Name: "country.is", Group: "geoip",
			URL: "https://api.country.is/{ip}", JSONPath: "country",
		},
		{
			ID: "geojs", Name: "geojs.io", Group: "geoip",
			URL: "https://get.geojs.io/v1/ip/country.json?ip={ip}", JSONPath: "0.country",
		},
		{
			ID: "ip_api_com", Name: "ip-api.com", Group: "geoip",
			URL:      "https://demo.ip-api.com/json/{ip}?fields=countryCode",
			JSONPath: "countryCode",
			Headers:  map[string]string{"Origin": "https://ip-api.com"},
		},
		{
			ID: "iplocation", Name: "iplocation.com", Group: "geoip",
			Custom: func(ctx context.Context, stack *netx.Stack, f netx.Family, ip netip.Addr) string {
				resp, err := stack.Do(ctx, f, netx.Request{
					Method: http.MethodPost,
					URL:    "https://iplocation.com",
					Form:   url.Values{"ip": {ip.String()}},
				})
				if err != nil || resp.Status != http.StatusOK {
					return ""
				}
				return jsonx.String(resp.Body, "country_code")
			},
		},
		{
			ID: "2ip", Name: "2ip.io", Group: "geoip",
			URL: "https://api.2ip.io", JSONPath: "code",
		},
		{
			ID: "netflix_oca", Name: "Netflix Open Connect", Group: "cdn",
			URL: fastComAPIURL, JSONPath: "targets.0.location.country",
		},
	}
}

// CheckGeoConsensus runs all providers concurrently and computes the consensus country and outliers.
func CheckGeoConsensus(ctx context.Context, stack *netx.Stack, f netx.Family, ip netip.Addr, expectedCC string, specs []ProviderSpec) model.GeoConsensusReport {
	if len(specs) == 0 {
		specs = DefaultProviders()
	}

	entries := make([]model.GeoEntry, len(specs))
	var wg sync.WaitGroup
	for i, sp := range specs {
		wg.Add(1)
		go func(idx int, p ProviderSpec) {
			defer wg.Done()
			var rawCC string
			if p.Custom != nil {
				rawCC = p.Custom(ctx, stack, f, ip)
			} else {
				tf := f
				if f == netx.V6 && p.V6OverV4 {
					tf = netx.V4
				}
				endpoint := strings.ReplaceAll(p.URL, "{ip}", ip.String())
				resp, err := stack.Do(ctx, tf, netx.Request{
					URL:     endpoint,
					Headers: p.Headers,
				})
				if err == nil && resp.Status >= 200 && resp.Status < 300 {
					rawCC = jsonx.String(resp.Body, p.JSONPath)
				}
			}
			entries[idx] = model.GeoEntry{
				ID:      p.ID,
				Name:    p.Name,
				Group:   p.Group,
				Country: i18n.NormalizeCountry(rawCC),
			}
		}(i, sp)
	}
	wg.Wait()

	return SummarizeConsensus(entries, expectedCC)
}

// SummarizeConsensus computes consensus country, agreement percentage, and outliers from entries.
func SummarizeConsensus(entries []model.GeoEntry, expectedCC string) model.GeoConsensusReport {
	counts := map[string]int{}
	var order []string
	answered := 0

	for _, e := range entries {
		if e.Country == "" {
			continue
		}
		answered++
		if counts[e.Country] == 0 {
			order = append(order, e.Country)
		}
		counts[e.Country]++
	}

	var bestCC string
	bestCount := 0
	for _, cc := range order {
		if counts[cc] > bestCount {
			bestCount = counts[cc]
			bestCC = cc
		}
	}

	pct := 0
	if answered > 0 {
		pct = (bestCount * 100) / answered
	}

	var outliers []model.GeoEntry
	for _, e := range entries {
		if e.Country != "" && e.Country != bestCC {
			outliers = append(outliers, e)
		}
	}

	rep := model.GeoConsensusReport{
		Country:       bestCC,
		TotalAnswered: answered,
		AgreeCount:    bestCount,
		AgreementPct:  pct,
		Outliers:      outliers,
		Entries:       entries,
	}
	if exp := i18n.NormalizeCountry(expectedCC); exp != "" && bestCC != "" {
		match := bestCC == exp
		rep.MatchesExpected = &match
	}
	return rep
}
