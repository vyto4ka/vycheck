package reputation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/vyto4ka/vycheck/internal/jsonx"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

var reScamalyticsScore = regexp.MustCompile(`(?i)"score"\s*:\s*"?(\d{1,3})"?|Fraud Score:\s*(\d{1,3})`)

// Options controls whether deep risk sources and DNSBL are queried (med/full vs min).
type Options struct {
	Deep            bool
	ProxyCheckURL   string // overridable in tests
	IPAPIURL        string // overridable in tests
	ScamalyticsBase string // overridable in tests
	IPQueryBase     string // overridable in tests
}

// Check evaluates IP space type, Double-ISP status, risk scores, flags, and optional DNSBL.
func Check(ctx context.Context, stack *netx.Stack, f netx.Family, ip netip.Addr, opts Options) *model.ReputationReport {
	if !ip.IsValid() {
		return nil
	}
	tf := f
	if f == netx.V6 {
		// Most reputation APIs serve over IPv4 while accepting IPv6 in path/query.
		tf = netx.V4
	}

	pcBase := opts.ProxyCheckURL
	if pcBase == "" {
		pcBase = "https://proxycheck.io/v3/"
	}
	ipapiBase := opts.IPAPIURL
	if ipapiBase == "" {
		ipapiBase = "https://api.ipapi.is/?q="
	}
	scamBase := opts.ScamalyticsBase
	if scamBase == "" {
		scamBase = "https://scamalytics.com/ip/"
	}
	ipqBase := opts.IPQueryBase
	if ipqBase == "" {
		ipqBase = "https://api.ipquery.io/"
	}

	rep := &model.ReputationReport{
		SpaceType: "Unknown",
	}

	var mu sync.Mutex
	flagSet := map[string]bool{}
	addFlag := func(name string) {
		flagSet[name] = true
	}

	var wg sync.WaitGroup

	// 1. proxycheck.io v3 (runs in min, med, full)
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, err := stack.Do(ctx, tf, netx.Request{
			URL:     pcBase + ip.String(),
			Headers: map[string]string{"Accept": "application/json"},
		})
		if err != nil || resp.Status != 200 {
			return
		}
		var env map[string]json.RawMessage
		if json.Unmarshal(resp.Body, &env) != nil {
			return
		}
		entry, ok := env[ip.String()]
		if !ok {
			return
		}
		netType := jsonx.String(entry, "network.type")
		risk := jsonx.Int(entry, "detections.risk", -1)
		operator := jsonx.String(entry, "operator.name")

		mu.Lock()
		defer mu.Unlock()
		if netType != "" && rep.SpaceType == "Unknown" {
			rep.SpaceType = netType
		}
		if operator != "" {
			rep.Operator = operator
		}
		for _, pair := range []struct {
			path string
			name string
		}{
			{"detections.tor", "Tor"},
			{"detections.vpn", "VPN"},
			{"detections.proxy", "Proxy"},
			{"detections.compromised", "Compromised"},
			{"detections.scraper", "Scraper"},
			{"detections.hosting", "Hosting"},
		} {
			if jsonx.Bool(entry, pair.path) {
				addFlag(pair.name)
			}
		}
		rep.Sources = append(rep.Sources, model.RiskSource{
			Name:  "proxycheck.io",
			Score: risk,
			Type:  netType,
		})
	}()

	// 2. ipapi.is (runs in min, med, full — detects Double-ISP: asn.type + company.type)
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, err := stack.Do(ctx, tf, netx.Request{
			URL:     ipapiBase + ip.String(),
			Headers: map[string]string{"Accept": "application/json"},
		})
		if err != nil || resp.Status != 200 {
			return
		}
		asnType := strings.ToLower(jsonx.String(resp.Body, "asn.type"))
		compType := strings.ToLower(jsonx.String(resp.Body, "company.type"))
		abuserScoreStr := jsonx.String(resp.Body, "company.abuser_score")

		score := parseIPAPIAbuserScore(abuserScoreStr)

		mu.Lock()
		defer mu.Unlock()
		rep.ASNType = asnType
		rep.CompanyType = compType
		if asnType == "isp" && compType == "isp" {
			rep.DoubleISP = true
			rep.SpaceType = "ISP (Double-ISP)"
		} else if rep.SpaceType == "Unknown" && compType != "" {
			rep.SpaceType = strings.ToUpper(compType[:1]) + compType[1:]
		}
		for _, pair := range []struct {
			path string
			name string
		}{
			{"is_tor", "Tor"},
			{"is_vpn", "VPN"},
			{"is_proxy", "Proxy"},
			{"is_abuser", "Abuser"},
			{"is_crawler", "Crawler"},
			{"is_datacenter", "Hosting"},
		} {
			if jsonx.Bool(resp.Body, pair.path) {
				addFlag(pair.name)
			}
		}
		rep.Sources = append(rep.Sources, model.RiskSource{
			Name:   "ipapi.is",
			Score:  score,
			Type:   fmt.Sprintf("asn:%s / org:%s", emptyDash(asnType), emptyDash(compType)),
			Detail: abuserScoreStr,
		})
	}()

	if opts.Deep {
		// 3. Scamalytics direct HTML fraud score
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := stack.Do(ctx, tf, netx.Request{URL: scamBase + ip.String()})
			if err != nil || resp.Status != 200 {
				return
			}
			sc := ParseScamalyticsScore(resp.Text())
			if sc < 0 {
				return
			}
			mu.Lock()
			rep.Sources = append(rep.Sources, model.RiskSource{
				Name:  "Scamalytics",
				Score: sc,
			})
			mu.Unlock()
		}()

		// 4. ipquery.io risk score
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := stack.Do(ctx, tf, netx.Request{URL: ipqBase + ip.String()})
			if err != nil || resp.Status != 200 {
				return
			}
			sc := jsonx.Int(resp.Body, "risk.risk_score", -1)
			if sc < 0 {
				return
			}
			mu.Lock()
			if jsonx.Bool(resp.Body, "risk.is_vpn") {
				addFlag("VPN")
			}
			if jsonx.Bool(resp.Body, "risk.is_proxy") {
				addFlag("Proxy")
			}
			if jsonx.Bool(resp.Body, "risk.is_datacenter") {
				addFlag("Hosting")
			}
			rep.Sources = append(rep.Sources, model.RiskSource{
				Name:  "ipquery.io",
				Score: sc,
			})
			mu.Unlock()
		}()

		// 5. Native DNSBL parallel queries
		wg.Add(1)
		go func() {
			defer wg.Done()
			dnsbl := CheckDNSBL(ctx, stack.DNS(), ip, nil)
			mu.Lock()
			rep.DNSBL = dnsbl
			if dnsbl != nil && dnsbl.Listed > 0 {
				addFlag("DNSBL")
			}
			mu.Unlock()
		}()
	}

	wg.Wait()

	// Canonical deterministic flag order
	for _, ordered := range []string{"Tor", "Compromised", "Abuser", "DNSBL", "Proxy", "VPN", "Scraper", "Crawler", "Hosting"} {
		if flagSet[ordered] {
			rep.Flags = append(rep.Flags, ordered)
		}
	}

	// Aggregate risk score across sources that returned >= 0
	total, count := 0, 0
	maxScore := 0
	for _, s := range rep.Sources {
		if s.Score >= 0 {
			total += s.Score
			count++
			if s.Score > maxScore {
				maxScore = s.Score
			}
		}
	}
	if count > 0 {
		avg := total / count
		// Weight toward worst score so a severe fraud score is not hidden
		rep.RiskScore = (avg + maxScore) / 2
	}
	if rep.DNSBL != nil && rep.DNSBL.Listed > 0 {
		rep.RiskScore += rep.DNSBL.Listed * 8
		if rep.RiskScore > 100 {
			rep.RiskScore = 100
		}
	}
	rep.RiskLevel = ClassifyRisk(rep.RiskScore)
	return rep
}

// ClassifyRisk buckets 0..100 into low/medium/high/critical.
func ClassifyRisk(score int) string {
	switch {
	case score < 20:
		return "low"
	case score < 50:
		return "medium"
	case score < 75:
		return "high"
	default:
		return "critical"
	}
}

// ParseScamalyticsScore extracts 0..100 fraud score from Scamalytics page HTML.
func ParseScamalyticsScore(html string) int {
	m := reScamalyticsScore.FindStringSubmatch(html)
	if len(m) < 3 {
		return -1
	}
	raw := m[1]
	if raw == "" {
		raw = m[2]
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 100 {
		return -1
	}
	return n
}

func parseIPAPIAbuserScore(s string) int {
	// Format example: "0.0039 (Low)" or "0.0821 (Elevated)"
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return -1
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return -1
	}
	sc := int(f * 500) // 0.00 -> 0, 0.05 -> 25, 0.20 -> 100
	if sc > 100 {
		sc = 100
	}
	if sc < 0 {
		sc = 0
	}
	return sc
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
