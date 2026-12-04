package speedtest

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

// EndpointCandidate represents one iperf3 host and port range inside a regional hub.
type EndpointCandidate struct {
	Label   string
	Host    string
	PortMin int
	PortMax int
}

// Hub defines a logical speedtest location (EU or RU) with redundant server candidates.
type Hub struct {
	ID          string
	Name        string
	RegionGroup string // EU or RU
	Location    string
	Candidates  []EndpointCandidate
}

// DefaultHubs returns curated European and Russian 10G–100G public iperf3 hubs with failover pools.
func DefaultHubs() []Hub {
	return []Hub{
		// European hubs
		{
			ID: "eu_fra", Name: "Frankfurt Hub", RegionGroup: "EU", Location: "Frankfurt, DE",
			Candidates: []EndpointCandidate{
				{Label: "Clouvider FRA", Host: "fra.speedtest.clouvider.net", PortMin: 5200, PortMax: 5209},
				{Label: "Leaseweb FRA", Host: "speedtest.fra1.de.leaseweb.net", PortMin: 5201, PortMax: 5210},
				{Label: "Hostkey FRA", Host: "spd-desrv.hostkey.com", PortMin: 5201, PortMax: 5209},
				{Label: "Wobcom FRA", Host: "a205.speedtest.wobcom.de", PortMin: 5201, PortMax: 5201},
			},
		},
		{
			ID: "eu_ams", Name: "Amsterdam Hub", RegionGroup: "EU", Location: "Amsterdam, NL",
			Candidates: []EndpointCandidate{
				{Label: "Eranium AMS (100G)", Host: "iperf-ams-nl.eranium.net", PortMin: 5201, PortMax: 5210},
				{Label: "Clouvider LON", Host: "lon.speedtest.clouvider.net", PortMin: 5200, PortMax: 5209},
			},
		},
		{
			ID: "eu_hel", Name: "Nordic Hub", RegionGroup: "EU", Location: "Helsinki / Vienna",
			Candidates: []EndpointCandidate{
				{Label: "Hostkey HEL", Host: "spd-fisrv.hostkey.com", PortMin: 5201, PortMax: 5209},
				{Label: "Alwyzon VIE (100G)", Host: "iperf3-vie-at.alwyzon.net", PortMin: 5201, PortMax: 5210},
				{Label: "Init7 ZRH", Host: "speedtest.init7.net", PortMin: 5201, PortMax: 5204},
			},
		},
		{
			ID: "eu_par", Name: "Paris / London Hub", RegionGroup: "EU", Location: "Paris, FR / London, GB",
			Candidates: []EndpointCandidate{
				{Label: "Moji PAR (100G)", Host: "iperf3.moji.fr", PortMin: 5200, PortMax: 5220},
				{Label: "Scaleway PAR", Host: "iperf.online.net", PortMin: 5200, PortMax: 5209},
				{Label: "Hostkey LON", Host: "spd-uksrv.hostkey.com", PortMin: 5201, PortMax: 5209},
			},
		},

		// Russian hubs (from active daily-monitored russian-iperf3-servers pools)
		{
			ID: "ru_msk", Name: "Moscow", RegionGroup: "RU", Location: "Moscow, RU",
			Candidates: []EndpointCandidate{
				{Label: "Hostkey MSK", Host: "spd-rudp.hostkey.ru", PortMin: 5201, PortMax: 5209},
				{Label: "MTS MSK", Host: "mskst.st.mtsws.net", PortMin: 3333, PortMax: 3333},
			},
		},
		{
			ID: "ru_spb", Name: "Saint Petersburg", RegionGroup: "RU", Location: "Saint Petersburg, RU",
			Candidates: []EndpointCandidate{
				{Label: "ER-Telecom SPb", Host: "st.spb.ertelecom.ru", PortMin: 5201, PortMax: 5209},
			},
		},
		{
			ID: "ru_volga", Name: "Volga (NN / Kazan)", RegionGroup: "RU", Location: "Nizhny Novgorod / Kazan, RU",
			Candidates: []EndpointCandidate{
				{Label: "ER-Telecom NN", Host: "st.nn.ertelecom.ru", PortMin: 5202, PortMax: 5209},
				{Label: "ER-Telecom Kazan", Host: "st.kzn.ertelecom.ru", PortMin: 5201, PortMax: 5209},
				{Label: "TTK NN", Host: "speed-nn.vtt.net", PortMin: 5201, PortMax: 5201},
			},
		},
		{
			ID: "ru_ural", Name: "Ural / Siberia", RegionGroup: "RU", Location: "Yekaterinburg / Novosibirsk, RU",
			Candidates: []EndpointCandidate{
				{Label: "ER-Telecom Ekat", Host: "st.ekat.ertelecom.ru", PortMin: 5201, PortMax: 5209},
				{Label: "ER-Telecom NSK", Host: "st.nsk.ertelecom.ru", PortMin: 5201, PortMax: 5209},
			},
		},
	}
}

// Options configures the speedtest suite.
type Options struct {
	Family   netx.Family
	Lang     i18n.Lang
	Duration time.Duration
	Streams  int
	Hubs     []Hub
	HTTPS    *HTTPSpeedEndpoints
	OnStep   func(label string)
}

// Run executes sequential bandwidth tests (HTTPS:443 edge + EU iperf3 hubs + RU iperf3 hubs)
// so tests never compete with each other for NIC bandwidth.
func Run(ctx context.Context, stack *netx.Stack, opts Options) *model.SpeedReport {
	if opts.Family == 0 {
		opts.Family = netx.V4
	}
	if opts.Duration <= 0 {
		opts.Duration = 3500 * time.Millisecond
	}
	if opts.Streams <= 0 {
		opts.Streams = 4
	}
	hubs := opts.Hubs
	if hubs == nil {
		hubs = DefaultHubs()
	}

	var results []model.SpeedNodeResult

	// 1. HTTPS:443 Edge baseline (represents VLESS-Reality / XHTTPS port 443 transport)
	httpEps := DefaultCloudflareSpeed()
	if opts.HTTPS != nil {
		httpEps = *opts.HTTPS
	}
	if opts.OnStep != nil {
		opts.OnStep("HTTPS:443 Edge")
	}
	hRes, hErr := RunHTTPSpeed(ctx, stack, opts.Family, httpEps, opts.Streams, opts.Duration)
	cdnNode := model.SpeedNodeResult{
		ID:          "https_edge",
		Name:        "HTTPS:443 Edge (TLS)",
		RegionGroup: "CDN",
		Location:    "Nearest Anycast PoP",
		Protocol:    "https",
		ServerUsed:  "speed.cloudflare.com:443",
		Status:      "ok",
	}
	if hErr != nil || (hRes.DownloadMbps == 0 && hRes.UploadMbps == 0) {
		cdnNode.Status = "failed"
		if hErr != nil {
			cdnNode.Error = hErr.Error()
		}
	} else {
		cdnNode.DownloadMbps = round1(hRes.DownloadMbps)
		cdnNode.UploadMbps = round1(hRes.UploadMbps)
		cdnNode.RTTMs = round1(hRes.RTTMs)
		cdnNode.Retransmits = hRes.Retransmits
	}
	results = append(results, cdnNode)

	// 2. EU and RU iperf3 hubs (sequential!)
	for _, hub := range hubs {
		if ctx.Err() != nil {
			break
		}
		if opts.OnStep != nil {
			opts.OnStep(hub.Name + " (" + hub.RegionGroup + ")")
		}
		results = append(results, runHub(ctx, stack, opts, hub))
	}

	return &model.SpeedReport{
		Nodes:      results,
		Diagnostic: buildDiagnostic(results, opts.Lang),
	}
}

func runHub(ctx context.Context, stack *netx.Stack, opts Options, hub Hub) model.SpeedNodeResult {
	res := model.SpeedNodeResult{
		ID:          hub.ID,
		Name:        hub.Name,
		RegionGroup: hub.RegionGroup,
		Location:    hub.Location,
		Protocol:    "iperf3",
		Status:      "failed",
	}

	sawBusy := false
	var lastErr error

	for _, cand := range hub.Candidates {
		if ctx.Err() != nil {
			break
		}
		// Try up to 2 random ports per candidate when busy
		attempts := 2
		if cand.PortMin == cand.PortMax {
			attempts = 1
		}
		for a := 0; a < attempts; a++ {
			port := cand.PortMin
			if cand.PortMax > cand.PortMin {
				port = cand.PortMin + rand.IntN(cand.PortMax-cand.PortMin+1)
			}

			// Download (-R: server -> VPN node; or node -> user depending on direction; we measure both!)
			dlCtx, dlCancel := context.WithTimeout(ctx, opts.Duration+5*time.Second)
			dl, dlErr := RunIPerf3(dlCtx, stack, IPerf3Config{
				Host:     cand.Host,
				Port:     port,
				Family:   opts.Family,
				Reverse:  true,
				Streams:  opts.Streams,
				Duration: opts.Duration,
			})
			dlCancel()
			if dlErr != nil {
				lastErr = dlErr
				if errors.Is(dlErr, ErrServerBusy) {
					sawBusy = true
					continue
				}
				break // unreachable host, move to next candidate in hub
			}

			// Brief pause so public iperf3 server releases the session cleanly
			select {
			case <-time.After(350 * time.Millisecond):
			case <-ctx.Done():
			}

			// Upload (VPN node -> target server: critical direction for VPN traffic sent to users!)
			portUp := cand.PortMin
			if cand.PortMax > cand.PortMin {
				portUp = cand.PortMin + rand.IntN(cand.PortMax-cand.PortMin+1)
			}
			ulCtx, ulCancel := context.WithTimeout(ctx, opts.Duration+5*time.Second)
			ul, ulErr := RunIPerf3(ulCtx, stack, IPerf3Config{
				Host:     cand.Host,
				Port:     portUp,
				Family:   opts.Family,
				Reverse:  false,
				Streams:  opts.Streams,
				Duration: opts.Duration,
			})
			ulCancel()

			res.ServerUsed = fmt.Sprintf("%s (%s:%d)", cand.Label, cand.Host, port)
			res.DownloadMbps = round1(dl.Mbps)
			res.RTTMs = round1(dl.RTTMs)
			res.Retransmits = dl.Retransmits
			res.Status = "ok"

			if ulErr == nil {
				res.UploadMbps = round1(ul.Mbps)
				res.Retransmits += ul.Retransmits
				if ul.RTTMs > 0 && (res.RTTMs == 0 || ul.RTTMs < res.RTTMs) {
					res.RTTMs = round1(ul.RTTMs)
				}
			}
			return res
		}
	}

	if sawBusy {
		res.Status = "busy"
		res.Error = "all public slots busy"
	} else if lastErr != nil {
		res.Error = lastErr.Error()
	}
	return res
}

func buildDiagnostic(nodes []model.SpeedNodeResult, lang i18n.Lang) string {
	var httpsMbps, bestEUMbps, bestRUMbps float64
	ruOK := 0
	highRetrans := false

	for _, n := range nodes {
		if n.Status != "ok" {
			continue
		}
		peak := math.Max(n.DownloadMbps, n.UploadMbps)
		switch n.RegionGroup {
		case "CDN":
			httpsMbps = peak
		case "EU":
			if peak > bestEUMbps {
				bestEUMbps = peak
			}
		case "RU":
			ruOK++
			if peak > bestRUMbps {
				bestRUMbps = peak
			}
		}
		if n.Retransmits > 500 {
			highRetrans = true
		}
	}

	var notes []string
	if ruOK == 0 && httpsMbps > 50 {
		if lang == i18n.EN {
			notes = append(notes, "Public iperf3 ports (5201-5209) to RU failed/blocked while HTTPS:443 works normally; possible non-443 port filtering on cross-border path.")
		} else {
			notes = append(notes, "Порты iperf3 (5201-5209) до узлов РФ недоступны или заняты при рабочем HTTPS:443: возможна фильтрация нестандартных портов на трансграничном стыке.")
		}
	} else if bestEUMbps > 300 && bestRUMbps > 0 && bestRUMbps < bestEUMbps*0.18 {
		if lang == i18n.EN {
			notes = append(notes, fmt.Sprintf("Throughput to RU (%.0f Mbps) is >5x lower than EU (%.0f Mbps); check BBR + fq and peering transit.", bestRUMbps, bestEUMbps))
		} else {
			notes = append(notes, fmt.Sprintf("Скорость до РФ (%.0f Мбит/с) более чем в 5 раз ниже европейской (%.0f Мбит/с): проверьте маршрут автономок и включение BBR + fq.", bestRUMbps, bestEUMbps))
		}
	}
	if highRetrans {
		if lang == i18n.EN {
			notes = append(notes, "Elevated TCP retransmits detected under load; enabling BBR + fq is strongly recommended.")
		} else {
			notes = append(notes, "Под нагрузкой зафиксированы повышенные TCP-ретрансмиты: настоятельно рекомендуется включить BBR + fq.")
		}
	}
	if len(notes) == 0 {
		return ""
	}
	out := notes[0]
	for i := 1; i < len(notes); i++ {
		out += " " + notes[i]
	}
	return out
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
