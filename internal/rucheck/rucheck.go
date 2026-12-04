package rucheck

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

// Endpoints allows overriding external service URLs in hermetic tests.
type Endpoints struct {
	CheburcheckBaseURL string
	GlobalpingBaseURL  string
	CheckHostBaseURL   string
	RedAtlasBaseURL    string
}

// DefaultEndpoints returns production endpoints for RF blocklist and inbound SSH checks.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		CheburcheckBaseURL: "https://cheburcheck.ru/api/v1",
		GlobalpingBaseURL:  "https://api.globalping.io/v1",
		CheckHostBaseURL:   "https://check-host.net",
		RedAtlasBaseURL:    "https://atlas.redline.ac/api/v1",
	}
}

// Options configures RF reachability and Cheburcheck checks.
type Options struct {
	Lang             i18n.Lang
	Deep             bool
	SSHPort          int
	CheburcheckToken string
	SkipLocalProbe   bool
	Endpoints        Endpoints
}

// Run checks Cheburcheck.ru blocklists and live inbound TCP/SSH reachability from Russian ISPs & DCs.
func Run(ctx context.Context, stack *netx.Stack, f netx.Family, pubIP string, opts Options) *model.RUAccessReport {
	ep := opts.Endpoints
	def := DefaultEndpoints()
	if ep.CheburcheckBaseURL == "" {
		ep.CheburcheckBaseURL = def.CheburcheckBaseURL
	}
	if ep.GlobalpingBaseURL == "" {
		ep.GlobalpingBaseURL = def.GlobalpingBaseURL
	}
	if ep.CheckHostBaseURL == "" {
		ep.CheckHostBaseURL = def.CheckHostBaseURL
	}
	if ep.RedAtlasBaseURL == "" {
		ep.RedAtlasBaseURL = def.RedAtlasBaseURL
	}

	budget := 6800 * time.Millisecond
	if opts.Deep {
		budget = 8200 * time.Millisecond
	}
	runCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	port, portSrc := DetectSSHPort(opts.SSHPort)
	var localOpen bool
	var banner string
	if !opts.SkipLocalProbe {
		localOpen, banner = ProbeLocalSSHBanner(runCtx, f, port)
	}

	out := &model.RUAccessReport{
		SSHPort:       port,
		SSHPortSource: portSrc,
		LocalSSHOpen:  localOpen,
		SSHBanner:     banner,
	}

	var (
		wg         sync.WaitGroup
		chebur     model.CheburcheckSummary
		subnetNote string
		gpProbes   []model.RUProbeNode
		chProbes   []model.RUProbeNode
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		chebur = queryCheburcheck(runCtx, stack, f, pubIP, strings.TrimSpace(opts.CheburcheckToken), ep.CheburcheckBaseURL)
	}()

	go func() {
		defer wg.Done()
		gpProbes = runGlobalpingSSH(runCtx, stack, f, pubIP, port, opts.Deep, ep.GlobalpingBaseURL)
	}()

	go func() {
		defer wg.Done()
		chProbes = runCheckHostSSH(runCtx, stack, f, pubIP, port, ep.CheckHostBaseURL)
	}()

	if f == netx.V4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			subnetNote = queryRedAtlasSubnet(runCtx, stack, f, pubIP, ep.RedAtlasBaseURL)
		}()
	}

	wg.Wait()

	out.Cheburcheck = chebur
	out.SubnetStatus = subnetNote
	out.Probes = mergeProbes(gpProbes, chProbes)
	evaluateVerdict(out, opts.Lang == i18n.EN)
	return out
}

func doAPI(ctx context.Context, stack *netx.Stack, f netx.Family, req netx.Request) (*netx.Response, error) {
	resp, err := stack.Do(ctx, f, req)
	if err == nil {
		return resp, nil
	}
	// External vantage-point APIs measure inbound reachability FROM Russia TO pubIP,
	// so if an API host lacks AAAA records on a dual-stack server, allow IPv4 API transport.
	if f == netx.V6 && stack.Interface() == "" && !stack.SourceIP(netx.V6).IsValid() {
		if resp4, err4 := stack.Do(ctx, netx.V4, req); err4 == nil {
			return resp4, nil
		}
	}
	return nil, err
}

// --- 1. Cheburcheck.ru API (/api/v1/check & optional /api/v1/probe/<id> SSE) ---

type cheburCheckResp struct {
	ID             string                              `json:"id"`
	Blocked        bool                                `json:"blocked"`
	RKNDomain      string                              `json:"rkn_domain"`
	BlockedSubnets []string                            `json:"blocked_subnets"`
	CDNProviders   map[string][]cheburCDNNetworkRecord `json:"cdn_providers"`
	Whitelist      json.RawMessage                     `json:"whitelist"`
	Complaints     []struct {
		Date  string `json:"date"`
		Count int    `json:"count"`
	} `json:"complaints"`
}

type cheburCDNNetworkRecord struct {
	Provider string `json:"provider"`
	CIDR     string `json:"cidr"`
}

func queryCheburcheck(ctx context.Context, stack *netx.Stack, f netx.Family, pubIP, token, baseURL string) model.CheburcheckSummary {
	var res model.CheburcheckSummary
	u := strings.TrimRight(baseURL, "/") + "/check?target=" + url.QueryEscape(pubIP)
	resp, err := doAPI(ctx, stack, f, netx.Request{
		Method:        http.MethodGet,
		URL:           u,
		Headers:       map[string]string{"Accept": "application/json"},
		CustomTimeout: 4 * time.Second,
	})
	if err != nil || resp == nil || resp.Status != http.StatusOK {
		return res
	}

	var parsed cheburCheckResp
	if err := json.Unmarshal(resp.Body, &parsed); err != nil {
		return res
	}

	res.Reachable = true
	res.Blocked = parsed.Blocked
	res.RKNListed = parsed.RKNDomain != "" || len(parsed.BlockedSubnets) > 0
	res.BlockedSubnets = parsed.BlockedSubnets
	if len(parsed.Whitelist) > 0 && string(parsed.Whitelist) != "null" {
		res.Whitelisted = true
	}
	for _, c := range parsed.Complaints {
		if c.Count > 0 {
			res.Complaints30d += c.Count
		}
	}
	if len(parsed.CDNProviders) > 0 {
		keys := make([]string, 0, len(parsed.CDNProviders))
		for k := range parsed.CDNProviders {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			recs := parsed.CDNProviders[k]
			if len(recs) > 0 && recs[0].CIDR != "" {
				res.CDNRestricted = append(res.CDNRestricted, fmt.Sprintf("%s (%s)", k, recs[0].CIDR))
			} else {
				res.CDNRestricted = append(res.CDNRestricted, k)
			}
		}
	}

	if token != "" && parsed.ID != "" {
		res.ScannerVerdicts = queryCheburcheckSSE(ctx, stack, f, parsed.ID, token, baseURL)
	}
	return res
}

func queryCheburcheckSSE(ctx context.Context, stack *netx.Stack, f netx.Family, checkID, token, baseURL string) []string {
	u := strings.TrimRight(baseURL, "/") + "/probe/" + url.PathEscape(checkID)
	resp, err := doAPI(ctx, stack, f, netx.Request{
		Method: http.MethodGet,
		URL:    u,
		Headers: map[string]string{
			"Accept":        "text/event-stream",
			"Authorization": "Bearer " + token,
		},
		MaxBytes:      256 << 10,
		CustomTimeout: 5200 * time.Millisecond,
	})
	if err != nil || resp == nil || resp.Status != http.StatusOK {
		return nil
	}

	var out []string
	var curEvent string
	sc := bufio.NewScanner(bytes.NewReader(resp.Body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "event:") {
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") && curEvent == "result" {
			raw := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			var ev struct {
				Region   string   `json:"region"`
				Provider string   `json:"provider"`
				Verdicts []string `json:"verdicts"`
			}
			if json.Unmarshal([]byte(raw), &ev) == nil && len(ev.Verdicts) > 0 {
				loc := strings.TrimSpace(ev.Region)
				if ev.Provider != "" {
					if loc != "" {
						loc += "/" + ev.Provider
					} else {
						loc = ev.Provider
					}
				}
				if loc == "" {
					loc = "scanner"
				}
				out = append(out, fmt.Sprintf("%s:%s", loc, strings.Join(ev.Verdicts, "+")))
			}
		}
	}
	return out
}

// --- 2. Optional Red Atlas /24 Hoster Subnet Status ---

func queryRedAtlasSubnet(ctx context.Context, stack *netx.Stack, f netx.Family, pubIP, baseURL string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(pubIP))
	if err != nil || !ip.Is4() {
		return ""
	}
	b := ip.As4()
	slash24 := fmt.Sprintf("%d.%d.%d.0", b[0], b[1], b[2])
	u := strings.TrimRight(baseURL, "/") + "/subnets/" + slash24
	resp, err := doAPI(ctx, stack, f, netx.Request{
		Method:        http.MethodGet,
		URL:           u,
		Headers:       map[string]string{"Accept": "application/json"},
		CustomTimeout: 2500 * time.Millisecond,
	})
	if err != nil || resp == nil || resp.Status != http.StatusOK {
		return ""
	}
	var data struct {
		Status     string `json:"status"`
		RUOK       int    `json:"ru_ok"`
		RUTotal    int    `json:"ru_total"`
		NChecks    int    `json:"n_checks"`
		HosterName string `json:"hoster_name"`
	}
	if err := json.Unmarshal(resp.Body, &data); err != nil || data.Status == "" || data.NChecks <= 0 {
		return ""
	}
	if data.RUTotal > 0 {
		return fmt.Sprintf("%s/24: %s (%d/%d RU)", slash24, data.Status, data.RUOK, data.RUTotal)
	}
	return fmt.Sprintf("%s/24: %s", slash24, data.Status)
}

// --- 3. Globalping TCP/SSH probes from Russian residential ISPs + EU control ---

type gpCreateReq struct {
	Type               string       `json:"type"`
	Target             string       `json:"target"`
	InProgressUpdates  bool         `json:"inProgressUpdates"`
	Locations          []gpLocation `json:"locations"`
	MeasurementOptions gpOptions    `json:"measurementOptions"`
}

type gpLocation struct {
	Country string   `json:"country"`
	Tags    []string `json:"tags,omitempty"`
	Limit   int      `json:"limit"`
}

type gpOptions struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Packets  int    `json:"packets"`
}

type gpCreateResp struct {
	ID string `json:"id"`
}

type gpPollResp struct {
	Status  string          `json:"status"`
	Results []gpProbeResult `json:"results"`
}

type gpProbeResult struct {
	Probe struct {
		Country string   `json:"country"`
		City    string   `json:"city"`
		Network string   `json:"network"`
		ASN     int      `json:"asn"`
		Tags    []string `json:"tags"`
	} `json:"probe"`
	Result struct {
		Status    string `json:"status"`
		RawOutput string `json:"rawOutput"`
		Stats     *struct {
			Avg  *float64 `json:"avg"`
			Loss *float64 `json:"loss"`
			Rcv  int      `json:"rcv"`
		} `json:"stats"`
	} `json:"result"`
}

func runGlobalpingSSH(ctx context.Context, stack *netx.Stack, f netx.Family, pubIP string, port int, deep bool, baseURL string) []model.RUProbeNode {
	ruLimit := 4
	if deep {
		ruLimit = 5
	}
	locs := []gpLocation{
		{Country: "DE", Limit: 1},
	}
	if f == netx.V4 {
		locs = append(locs, gpLocation{
			Country: "RU",
			Tags:    []string{"eyeball-network"},
			Limit:   ruLimit,
		})
	} else {
		locs = append(locs, gpLocation{
			Country: "RU",
			Limit:   ruLimit,
		})
	}

	payload, err := json.Marshal(gpCreateReq{
		Type:              "ping",
		Target:            pubIP,
		InProgressUpdates: false,
		Locations:         locs,
		MeasurementOptions: gpOptions{
			Protocol: "TCP",
			Port:     port,
			Packets:  1,
		},
	})
	if err != nil {
		return nil
	}

	createURL := strings.TrimRight(baseURL, "/") + "/measurements"
	cResp, err := doAPI(ctx, stack, f, netx.Request{
		Method:  http.MethodPost,
		URL:     createURL,
		RawBody: payload,
		Headers: map[string]string{
			"Content-Type": "application/json",
			"Accept":       "application/json",
		},
		CustomTimeout: 3200 * time.Millisecond,
	})
	if err != nil || cResp == nil || (cResp.Status != http.StatusAccepted && cResp.Status != http.StatusOK) {
		return nil
	}

	var created gpCreateResp
	if err := json.Unmarshal(cResp.Body, &created); err != nil || created.ID == "" {
		return nil
	}

	pollURL := createURL + "/" + url.PathEscape(created.ID)
	var latest gpPollResp

	timer := time.NewTimer(750 * time.Millisecond)
	defer timer.Stop()

	for attempt := 0; attempt < 8; attempt++ {
		select {
		case <-ctx.Done():
			goto parseLatest
		case <-timer.C:
		}

		pResp, perr := doAPI(ctx, stack, f, netx.Request{
			Method:        http.MethodGet,
			URL:           pollURL,
			Headers:       map[string]string{"Accept": "application/json"},
			CustomTimeout: 2200 * time.Millisecond,
		})
		if perr == nil && pResp != nil && pResp.Status == http.StatusOK {
			if json.Unmarshal(pResp.Body, &latest) == nil && latest.Status != "in-progress" {
				break
			}
		}
		timer.Reset(650 * time.Millisecond)
	}

parseLatest:
	if len(latest.Results) == 0 {
		return nil
	}
	out := make([]model.RUProbeNode, 0, len(latest.Results))
	for _, r := range latest.Results {
		role := "ru_isp"
		if !strings.EqualFold(r.Probe.Country, "RU") {
			role = "eu_ctrl"
		} else if hasTag(r.Probe.Tags, "datacenter-network") && !hasTag(r.Probe.Tags, "eyeball-network") {
			role = "ru_dc"
		}

		city := strings.TrimSpace(r.Probe.City)
		if !strings.EqualFold(r.Probe.Country, "RU") && r.Probe.Country != "" {
			if city != "" {
				city += " " + strings.ToUpper(r.Probe.Country)
			} else {
				city = strings.ToUpper(r.Probe.Country)
			}
		}

		state := "timeout"
		rtt := 0.0
		switch r.Result.Status {
		case "finished":
			rawLower := strings.ToLower(r.Result.RawOutput)
			if r.Result.Stats != nil && (r.Result.Stats.Rcv > 0 || (r.Result.Stats.Loss != nil && *r.Result.Stats.Loss < 100)) {
				if strings.Contains(rawLower, "refused") || strings.Contains(rawLower, "reset") {
					state = "rst"
				} else {
					state = "open"
				}
				if r.Result.Stats.Avg != nil {
					rtt = *r.Result.Stats.Avg
				}
			} else if strings.Contains(rawLower, "refused") {
				state = "rst"
			}
		case "in-progress":
			// TCP SYN still unanswered at measurement deadline -> packet dropped / filtered
			state = "timeout"
		default:
			continue
		}

		out = append(out, model.RUProbeNode{
			Source:  "globalping",
			Role:    role,
			City:    shortCity(city),
			Network: shortISPName(r.Probe.Network),
			ASN:     r.Probe.ASN,
			State:   state,
			RTTMs:   rtt,
		})
	}
	return out
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, want) {
			return true
		}
	}
	return false
}

// --- 4. Check-Host.net TCP/SSH probes from Russian DCs + Frankfurt EU control ---

type checkHostNodeMeta struct {
	id      string
	role    string
	city    string
	network string
}

var defaultCheckHostNodes = []checkHostNodeMeta{
	{id: "de1.node.check-host.net", role: "eu_ctrl", city: "Frankfurt DE", network: "Check-Host EU"},
	{id: "ru1.node.check-host.net", role: "ru_dc", city: "Moscow", network: "Check-Host MSK #1"},
	{id: "ru2.node.check-host.net", role: "ru_dc", city: "Moscow", network: "Check-Host MSK #2"},
	{id: "ru3.node.check-host.net", role: "ru_dc", city: "St. Petersburg", network: "Check-Host SPB #1"},
}

func runCheckHostSSH(ctx context.Context, stack *netx.Stack, f netx.Family, pubIP string, port int, baseURL string) []model.RUProbeNode {
	ip, err := netip.ParseAddr(strings.TrimSpace(pubIP))
	if err != nil || !ip.Is4() {
		return nil
	}

	q := url.Values{}
	q.Set("host", fmt.Sprintf("%s:%d", ip.String(), port))
	for _, n := range defaultCheckHostNodes {
		q.Add("node", n.id)
	}

	initURL := strings.TrimRight(baseURL, "/") + "/check-tcp?" + q.Encode()
	cResp, err := doAPI(ctx, stack, f, netx.Request{
		Method:        http.MethodGet,
		URL:           initURL,
		Headers:       map[string]string{"Accept": "application/json"},
		CustomTimeout: 3 * time.Second,
	})
	if err != nil || cResp == nil || cResp.Status != http.StatusOK {
		return nil
	}

	var initData struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(cResp.Body, &initData); err != nil || initData.RequestID == "" {
		return nil
	}

	resURL := strings.TrimRight(baseURL, "/") + "/check-result/" + url.PathEscape(initData.RequestID)
	var rawMap map[string]json.RawMessage

	timer := time.NewTimer(1000 * time.Millisecond)
	defer timer.Stop()

	for attempt := 0; attempt < 6; attempt++ {
		select {
		case <-ctx.Done():
			goto buildOut
		case <-timer.C:
		}

		pResp, perr := doAPI(ctx, stack, f, netx.Request{
			Method:        http.MethodGet,
			URL:           resURL,
			Headers:       map[string]string{"Accept": "application/json"},
			CustomTimeout: 2200 * time.Millisecond,
		})
		if perr == nil && pResp != nil && pResp.Status == http.StatusOK {
			if json.Unmarshal(pResp.Body, &rawMap) == nil && allNodesResolved(rawMap, defaultCheckHostNodes) {
				break
			}
		}
		timer.Reset(750 * time.Millisecond)
	}

buildOut:
	if len(rawMap) == 0 {
		return nil
	}
	var out []model.RUProbeNode
	for _, meta := range defaultCheckHostNodes {
		raw, ok := rawMap[meta.id]
		if !ok || len(raw) == 0 || string(raw) == "null" {
			continue
		}
		var items []struct {
			Time    *float64 `json:"time"`
			Address string   `json:"address"`
			Error   string   `json:"error"`
		}
		if json.Unmarshal(raw, &items) != nil || len(items) == 0 {
			continue
		}
		it := items[0]
		state := "timeout"
		rtt := 0.0
		if it.Error == "" && it.Time != nil {
			state = "open"
			rtt = *it.Time * 1000.0
		} else if strings.Contains(strings.ToLower(it.Error), "refused") {
			state = "rst"
		}
		out = append(out, model.RUProbeNode{
			Source:  "check-host",
			Role:    meta.role,
			City:    meta.city,
			Network: meta.network,
			State:   state,
			RTTMs:   rtt,
		})
	}
	return out
}

func allNodesResolved(m map[string]json.RawMessage, nodes []checkHostNodeMeta) bool {
	for _, n := range nodes {
		raw, ok := m[n.id]
		if !ok || len(raw) == 0 || string(raw) == "null" {
			return false
		}
	}
	return true
}

func mergeProbes(gp, ch []model.RUProbeNode) []model.RUProbeNode {
	var ctrl, ruISP, ruDC []model.RUProbeNode
	for _, p := range append(gp, ch...) {
		switch p.Role {
		case "eu_ctrl":
			ctrl = append(ctrl, p)
		case "ru_isp":
			ruISP = append(ruISP, p)
		default:
			ruDC = append(ruDC, p)
		}
	}
	// Keep at most 1 EU control node (prefer open one if available) to keep the card compact
	var out []model.RUProbeNode
	if len(ctrl) > 0 {
		chosen := ctrl[0]
		for _, c := range ctrl {
			if c.State == "open" {
				chosen = c
				break
			}
		}
		out = append(out, chosen)
	}
	out = append(out, ruISP...)
	out = append(out, ruDC...)
	return out
}

func evaluateVerdict(r *model.RUAccessReport, en bool) {
	var euTotal, euOpen, euRST int
	var ruTotal, ruOpen, ruRST int

	for _, p := range r.Probes {
		if p.Role == "eu_ctrl" {
			euTotal++
			switch p.State {
			case "open":
				euOpen++
			case "rst":
				euRST++
			}
			continue
		}
		ruTotal++
		switch p.State {
		case "open":
			ruOpen++
		case "rst":
			ruRST++
		}
	}

	r.EUControlOK = euOpen > 0
	r.RUTotal = ruTotal
	r.RUOpen = ruOpen

	regBlocked := r.Cheburcheck.Reachable && r.Cheburcheck.Blocked && !r.Cheburcheck.Whitelisted

	switch {
	case ruTotal == 0 && !r.Cheburcheck.Reachable:
		r.Verdict = "unknown"
		if en {
			r.Summary = "External RF probes temporarily unreachable"
		} else {
			r.Summary = "Внешние сканеры РФ временно недоступны"
		}

	case euTotal > 0 && euOpen == 0 && ruOpen == 0:
		if euRST > 0 && ruRST > 0 {
			r.Verdict = "port_closed"
			if en {
				r.Summary = fmt.Sprintf("Host reachable from RF (TCP RST), but sshd is not listening on :%d", r.SSHPort)
			} else {
				r.Summary = fmt.Sprintf("IP доступен из РФ (TCP RST), но порт :%d закрыт", r.SSHPort)
			}
		} else {
			r.Verdict = "closed_firewall"
			if en {
				r.Summary = fmt.Sprintf("Port :%d/tcp is filtered externally (no reply from EU or RF — check firewall / --ssh-port)", r.SSHPort)
			} else {
				r.Summary = fmt.Sprintf("Порт :%d/tcp закрыт снаружи (таймаут и из ЕС, и из РФ — firewall/NAT или иной --ssh-port)", r.SSHPort)
			}
		}

	case ruTotal > 0 && ruOpen == 0 && euOpen > 0:
		r.Verdict = "blocked_ru"
		if en {
			r.Summary = fmt.Sprintf("BLOCKED FROM RF: SSH :%d is open from EU, but 0/%d RF networks connected", r.SSHPort, ruTotal)
		} else {
			r.Summary = fmt.Sprintf("НЕДОСТУПЕН ИЗ РФ: порт :%d открыт из ЕС, но 0/%d сетей РФ смогли подключиться", r.SSHPort, ruTotal)
		}

	case ruTotal > 0 && ruOpen == 0 && euTotal == 0:
		r.Verdict = "closed_firewall"
		if en {
			r.Summary = fmt.Sprintf("No reply on :%d/tcp from %d RF networks (EU control unavailable — check firewall)", r.SSHPort, ruTotal)
		} else {
			r.Summary = fmt.Sprintf("Порт :%d/tcp не ответил из %d сетей РФ (контроль ЕС недоступен — проверьте firewall)", r.SSHPort, ruTotal)
		}

	case ruTotal > 0 && ruOpen < ruTotal:
		r.Verdict = "partial"
		if en {
			r.Summary = fmt.Sprintf("Partial RF reachability: %d/%d networks connected to SSH :%d", ruOpen, ruTotal, r.SSHPort)
		} else {
			r.Summary = fmt.Sprintf("Частичная доступность из РФ: %d/%d сетей подключились к SSH :%d", ruOpen, ruTotal, r.SSHPort)
		}

	case ruTotal > 0 && ruOpen == ruTotal:
		if regBlocked {
			r.Verdict = "registry_warn"
			if en {
				r.Summary = fmt.Sprintf("SSH :%d open (%d/%d RF), but IP/subnet is listed in Cheburcheck blocklists", r.SSHPort, ruOpen, ruTotal)
			} else {
				r.Summary = fmt.Sprintf("SSH :%d открыт (%d/%d РФ), но IP/подсеть числится в списках Cheburcheck", r.SSHPort, ruOpen, ruTotal)
			}
		} else {
			r.Verdict = "ok"
			if en {
				r.Summary = fmt.Sprintf("Reachable from RF: %d/%d ISP & DC probes connected to SSH :%d", ruOpen, ruTotal, r.SSHPort)
			} else {
				r.Summary = fmt.Sprintf("Доступен из РФ: %d/%d провайдеров и ДЦ подключились к SSH :%d", ruOpen, ruTotal, r.SSHPort)
			}
		}

	default:
		if regBlocked {
			r.Verdict = "registry_warn"
			if en {
				r.Summary = "Listed in Cheburcheck blocklists"
			} else {
				r.Summary = "Найдено в списках ограничений Cheburcheck"
			}
		} else {
			r.Verdict = "ok"
			if en {
				r.Summary = "Not listed in Cheburcheck blocklists"
			} else {
				r.Summary = "Чисто по спискам Cheburcheck"
			}
		}
	}
}

func shortCity(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.ReplaceAll(s, "Saint Petersburg", "St. Petersburg")
	return s
}

func shortISPName(raw string) string {
	s := strings.TrimSpace(raw)
	repl := []struct{ old, new string }{
		{"OJSC National Cable Networks", "National Cable Net"},
		{"Moscow city telephone network", "MGTS (Moscow)"},
		{"ER-Telecom Holding", "ER-Telecom (Dom.ru)"},
		{"Limited Company Information and Consulting Agency", "ICA Regional ISP"},
		{"PJSC Rostelecom", "Rostelecom"},
		{"PJSC MegaFon", "MegaFon"},
		{"PJSC VimpelCom", "Beeline"},
	}
	for _, r := range repl {
		if strings.EqualFold(s, r.old) {
			return r.new
		}
	}
	return s
}
