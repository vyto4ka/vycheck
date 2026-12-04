package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/netx"
)

// Options controls report rendering.
type Options struct {
	Lang   i18n.Lang
	Color  bool
	MaskIP bool
	Detail bool
}

type palette struct {
	on bool
}

func (p palette) wrap(code, s string) string {
	if !p.on || s == "" {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func (p palette) bold(s string) string   { return p.wrap("1", s) }
func (p palette) dim(s string) string    { return p.wrap("2", s) }
func (p palette) cyan(s string) string   { return p.wrap("36", s) }
func (p palette) boldCy(s string) string { return p.wrap("1;36", s) }
func (p palette) green(s string) string  { return p.wrap("32", s) }
func (p palette) yellow(s string) string { return p.wrap("33", s) }
func (p palette) red(s string) string    { return p.wrap("31", s) }

// WriteJSON serializes Report as indented JSON.
func WriteJSON(w io.Writer, rep *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// WriteTerminal renders a clean, structured terminal report in Russian or English.
func WriteTerminal(w io.Writer, rep *model.Report, opts Options) {
	pal := palette{on: opts.Color}
	en := opts.Lang == i18n.EN

	rule := pal.dim(strings.Repeat("-", 78))
	_, _ = fmt.Fprintln(w, rule)
	title := fmt.Sprintf("vycheck %s  |  mode: %s  |  %s", rep.Version, strings.ToUpper(string(rep.Mode)), rep.StartedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	if !en {
		title = fmt.Sprintf("vycheck %s  |  режим: %s  |  %s", rep.Version, strings.ToUpper(string(rep.Mode)), rep.StartedAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	_, _ = fmt.Fprintln(w, pal.boldCy(title))
	_, _ = fmt.Fprintln(w, rule)

	// 1. Environment warnings / distortions
	if len(rep.Findings) > 0 {
		_, _ = fmt.Fprintln(w)
		for _, f := range rep.Findings {
			tag := "[INFO]"
			col := pal.cyan
			switch f.Severity {
			case model.SeverityWarn:
				tag = "[WARN]"
				col = pal.yellow
			case model.SeverityAlert:
				tag = "[ALERT]"
				col = pal.red
			}
			_, _ = fmt.Fprintf(w, "%s %s: %s\n", col(tag), pal.bold(f.Title), f.Detail)
		}
	}

	// 2. Kernel / BBR audit (shown in med/full, or when present)
	if rep.KernelNet != nil {
		renderKernelAudit(w, rep.KernelNet, pal, en)
	}

	// 3. Per-stack reports (IPv4 and IPv6)
	for _, st := range []*model.StackReport{rep.IPv4, rep.IPv6} {
		if st == nil {
			continue
		}
		renderStack(w, st, rep.ExpectedCC, opts, pal, en)
	}

	// 4. Dual-stack DNS latency table
	if len(rep.DNSPing) > 0 {
		renderDNSPing(w, rep.DNSPing, pal, en)
	}

	// 5. Speedtest (EU + RU + HTTPS:443)
	if rep.Speedtest != nil && len(rep.Speedtest.Nodes) > 0 {
		renderSpeedtest(w, rep.Speedtest, pal, en)
	}

	// 6. Hardware passport & benchmarks (full mode)
	if rep.SysInfo != nil {
		renderSysInfo(w, rep.SysInfo, pal, en)
	}
	if rep.HWBench != nil {
		renderHWBench(w, rep.HWBench, pal, en)
	}

	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, rule)
	durSec := float64(rep.DurationMs) / 1000.0
	if en {
		_, _ = fmt.Fprintf(w, "%s %.1fs (zero files left on disk)\n", pal.dim("Completed in:"), durSec)
	} else {
		_, _ = fmt.Fprintf(w, "%s %.1f сек (следов и временных файлов на диске нет)\n", pal.dim("Завершено за:"), durSec)
	}
}

func renderKernelAudit(w io.Writer, k *model.KernelAudit, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	hdr := "Сетевой стек ядра (read-only аудит)"
	if en {
		hdr = "Kernel network stack (read-only audit)"
	}
	_, _ = fmt.Fprintln(w, pal.boldCy("== "+hdr+" =="))

	bbrStatus := pal.red("OFF")
	if k.BBREnabled && k.FQEnabled {
		bbrStatus = pal.green("OK (" + k.CongestionControl + " + " + k.DefaultQdisc + ")")
	} else if k.BBREnabled {
		bbrStatus = pal.yellow(k.CongestionControl + " (qdisc=" + k.DefaultQdisc + ", want fq)")
	} else if k.CongestionControl != "" {
		bbrStatus = pal.yellow(k.CongestionControl + " + " + k.DefaultQdisc)
	}

	udpBuf := pal.yellow(fmt.Sprintf("rmem=%d KiB / wmem=%d KiB (low for QUIC/Hysteria2)", k.RmemMax/1024, k.WmemMax/1024))
	if k.UDPBufOptimal {
		udpBuf = pal.green(fmt.Sprintf("OK (rmem=%d KiB / wmem=%d KiB)", k.RmemMax/1024, k.WmemMax/1024))
	} else if k.RmemMax == 0 {
		udpBuf = pal.dim("n/a")
	}

	p25 := pal.dim(k.Port25Outbound)
	switch k.Port25Outbound {
	case "blocked":
		if en {
			p25 = pal.green("blocked (safe from spam abuse)")
		} else {
			p25 = pal.green("закрыт хостером (защита от спам-абуз)")
		}
	case "open":
		if en {
			p25 = pal.yellow("open (block 25/tcp in firewall for VPN exits)")
		} else {
			p25 = pal.yellow("открыт (рекомендуется закрыть 25/tcp в файрволе на VPN-ноде)")
		}
	}

	if en {
		_, _ = fmt.Fprintf(w, "  %-22s %s\n", "TCP BBR + fq:", bbrStatus)
		_, _ = fmt.Fprintf(w, "  %-22s %s\n", "UDP / QUIC Buffers:", udpBuf)
		_, _ = fmt.Fprintf(w, "  %-22s iface=%s  mtu=%d  ip_fwd(v4=%v, v6=%v)  port25=%s\n",
			"Interface & Routing:", emptyDash(k.PrimaryIface), k.MTU, k.IPv4Forwarding, k.IPv6Forwarding, p25)
		if k.BBRCommandHint != "" {
			_, _ = fmt.Fprintf(w, "  %-22s %s\n", pal.yellow("Enable BBR hint:"), pal.dim(k.BBRCommandHint))
		}
	} else {
		_, _ = fmt.Fprintf(w, "  %-22s %s\n", "TCP BBR + fq:", bbrStatus)
		_, _ = fmt.Fprintf(w, "  %-22s %s\n", "Буферы UDP / QUIC:", udpBuf)
		_, _ = fmt.Fprintf(w, "  %-22s iface=%s  mtu=%d  ip_fwd(v4=%v, v6=%v)  порт 25=%s\n",
			"Интерфейс и роутинг:", emptyDash(k.PrimaryIface), k.MTU, k.IPv4Forwarding, k.IPv6Forwarding, p25)
		if k.BBRCommandHint != "" {
			_, _ = fmt.Fprintf(w, "  %-22s %s\n", pal.yellow("Команда для BBR:"), pal.dim(k.BBRCommandHint))
		}
	}
}

func renderStack(w io.Writer, st *model.StackReport, expectedCC string, opts Options, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	famLabel := strings.ToUpper(st.Family)
	if !st.Online {
		if en {
			_, _ = fmt.Fprintf(w, "%s %s\n", pal.boldCy("== "+famLabel+" =="), pal.dim("offline / not configured"))
		} else {
			_, _ = fmt.Fprintf(w, "%s %s\n", pal.boldCy("== "+famLabel+" =="), pal.dim("недоступен / не настроен"))
		}
		return
	}

	dispIP := st.Identity.IP
	if opts.MaskIP && st.Identity.MaskedIP != "" {
		dispIP = st.Identity.MaskedIP
	} else if opts.MaskIP {
		dispIP = netx.MaskIP(dispIP)
	}

	_, _ = fmt.Fprintf(w, "%s\n", pal.boldCy(fmt.Sprintf("== %s: %s ==", famLabel, dispIP)))

	asnText := "-"
	if st.Identity.ASN > 0 {
		asnText = fmt.Sprintf("AS%d %s [%s]", st.Identity.ASN, st.Identity.ASName, emptyDash(st.Identity.ASCountry))
	}
	natNote := "Direct Public IP"
	if !en {
		natNote = "Прямой белый IP на интерфейсе"
	}
	if st.Identity.NATDetected {
		if en {
			natNote = "1:1 Cloud NAT (local " + st.Identity.LocalIP + ")"
		} else {
			natNote = "За NAT (" + st.Identity.LocalIP + ")"
		}
	}

	if en {
		_, _ = fmt.Fprintf(w, "  %-22s %s  (Prefix: %s)\n", "BGP / ASN:", pal.bold(asnText), emptyDash(st.Identity.BGPPrefix))
		_, _ = fmt.Fprintf(w, "  %-22s %s  |  %s\n", "PTR (rDNS) / NIC:", emptyDash(st.Identity.PTR), natNote)
	} else {
		_, _ = fmt.Fprintf(w, "  %-22s %s  (Префикс: %s)\n", "Автономка (BGP):", pal.bold(asnText), emptyDash(st.Identity.BGPPrefix))
		_, _ = fmt.Fprintf(w, "  %-22s %s  |  %s\n", "PTR (rDNS) / Сеть:", emptyDash(st.Identity.PTR), natNote)
	}

	// Priority Block: Google Internal Geo DB
	renderGoogleGeo(w, &st.GoogleGeo, opts.Lang, pal, en)

	// GeoIP Consensus
	renderGeoConsensus(w, &st.Geo, expectedCC, opts.Lang, pal, en)

	// Reputation & DNSBL
	if st.Reputation != nil {
		renderReputation(w, st.Reputation, pal, en)
	}

	// Services without login
	if len(st.Services) > 0 {
		renderServices(w, st.Services, pal, en)
	}

	// MTR ASN Path
	if st.MTR != nil {
		renderMTR(w, st.MTR, opts.Detail, pal, en)
	}
}

func renderGoogleGeo(w io.Writer, g *model.GoogleGeoReport, lang i18n.Lang, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	hdr := "  [Регион по внутренней БД Google]"
	if en {
		hdr = "  [Google Internal Geo Database]"
	}
	_, _ = fmt.Fprintln(w, pal.bold(hdr))

	primaryLabel := i18n.CountryLabel(lang, g.PrimaryCountry)
	if g.SubRegion != "" {
		primaryLabel += " / " + g.SubRegion
	}
	verdictCol := pal.green
	if g.DriftDetected {
		verdictCol = pal.yellow
	}
	if g.PrimaryCountry == "" {
		verdictCol = pal.dim
	}

	edgeText := "-"
	if g.GGCIATA != "" {
		edgeText = fmt.Sprintf("%s (%s, %s)", g.GGCIATA, emptyDash(g.GGCCity), emptyDash(g.GGCCountry))
	}

	if en {
		_, _ = fmt.Fprintf(w, "    %-20s %s   |   GGC Cache PoP: %s\n", "Google DB Region:", verdictCol(primaryLabel), pal.cyan(edgeText))
	} else {
		_, _ = fmt.Fprintf(w, "    %-20s %s   |   Кэш-узел GGC: %s\n", "Вердикт БД Google:", verdictCol(primaryLabel), pal.cyan(edgeText))
	}

	var parts []string
	for _, s := range g.Signals {
		val := s.Country
		if val == "" {
			if strings.Contains(strings.ToLower(s.Detail), "unknown") {
				val = "Unknown"
			} else {
				val = "-"
			}
		}
		parts = append(parts, fmt.Sprintf("%s=%s", shortGoogleSignalName(s.ID), val))
	}
	_, _ = fmt.Fprintf(w, "    %-20s %s\n", pal.dim("Signals:"), pal.dim(strings.Join(parts, "  ")))

	if g.DriftDetected && g.DriftNote != "" {
		_, _ = fmt.Fprintf(w, "    %s\n", pal.yellow("! "+g.DriftNote))
	}
}

func shortGoogleSignalName(id string) string {
	switch id {
	case "google_core":
		return "Core/Gemini"
	case "google_search":
		return "Search"
	case "google_play":
		return "Play"
	case "youtube_gl":
		return "YouTube"
	case "google_ggc":
		return "GGC"
	default:
		return id
	}
}

func renderGeoConsensus(w io.Writer, geoRep *model.GeoConsensusReport, expectedCC string, lang i18n.Lang, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	hdr := "  [Консенсус баз GeoIP и CDN]"
	if en {
		hdr = "  [GeoIP Databases & CDN Consensus]"
	}
	_, _ = fmt.Fprintln(w, pal.bold(hdr))

	consText := fmt.Sprintf("%s — %d/%d (%d%%)", i18n.CountryLabel(lang, geoRep.Country), geoRep.AgreeCount, geoRep.TotalAnswered, geoRep.AgreementPct)
	col := pal.green
	if geoRep.AgreementPct < 80 {
		col = pal.yellow
	}
	if geoRep.MatchesExpected != nil && !*geoRep.MatchesExpected {
		col = pal.red
		if en {
			consText += fmt.Sprintf("  [MISMATCH: expected %s]", strings.ToUpper(expectedCC))
		} else {
			consText += fmt.Sprintf("  [НЕСОВПАДЕНИЕ: заявлен %s]", strings.ToUpper(expectedCC))
		}
	}
	if en {
		_, _ = fmt.Fprintf(w, "    %-20s %s\n", "Primary Region:", col(consText))
	} else {
		_, _ = fmt.Fprintf(w, "    %-20s %s\n", "Основной регион:", col(consText))
	}

	var tokens []string
	for _, e := range geoRep.Entries {
		cc := e.Country
		if cc == "" {
			cc = "--"
		}
		tok := fmt.Sprintf("%s:%s", e.Name, cc)
		if e.Country != "" && e.Country != geoRep.Country {
			tok = pal.yellow(tok)
		}
		tokens = append(tokens, tok)
	}
	for i := 0; i < len(tokens); i += 5 {
		end := i + 5
		if end > len(tokens) {
			end = len(tokens)
		}
		_, _ = fmt.Fprintf(w, "    %s\n", strings.Join(tokens[i:end], "  |  "))
	}
}

func renderReputation(w io.Writer, rep *model.ReputationReport, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	hdr := "  [Чистота IP, тип подсети и риск-скоринг]"
	if en {
		hdr = "  [IP Cleanliness, Subnet Type & Risk Score]"
	}
	_, _ = fmt.Fprintln(w, pal.bold(hdr))

	typeCol := pal.cyan
	if rep.DoubleISP || strings.Contains(strings.ToLower(rep.SpaceType), "residential") || strings.HasPrefix(rep.SpaceType, "ISP") {
		typeCol = pal.green
	} else if strings.Contains(strings.ToLower(rep.SpaceType), "hosting") {
		typeCol = pal.yellow
	}

	riskCol := pal.green
	switch rep.RiskLevel {
	case "medium":
		riskCol = pal.yellow
	case "high", "critical":
		riskCol = pal.red
	}
	riskStr := riskCol(fmt.Sprintf("%d/100 (%s)", rep.RiskScore, rep.RiskLevel))

	flagsStr := pal.green("clean (none)")
	if !en {
		flagsStr = pal.green("чисто (нет меток)")
	}
	if len(rep.Flags) > 0 {
		flagsStr = pal.yellow(strings.Join(rep.Flags, ", "))
	}

	if en {
		_, _ = fmt.Fprintf(w, "    %-20s %s   |   Risk Score: %s\n", "Address Type:", typeCol(rep.SpaceType), riskStr)
		_, _ = fmt.Fprintf(w, "    %-20s %s\n", "Active Flags:", flagsStr)
	} else {
		_, _ = fmt.Fprintf(w, "    %-20s %s   |   Индекс риска: %s\n", "Тип IP / подсети:", typeCol(rep.SpaceType), riskStr)
		_, _ = fmt.Fprintf(w, "    %-20s %s\n", "Флаги детекта:", flagsStr)
	}

	if len(rep.Sources) > 0 {
		var srcParts []string
		for _, s := range rep.Sources {
			if s.Score >= 0 {
				srcParts = append(srcParts, fmt.Sprintf("%s=%d", s.Name, s.Score))
			} else if s.Type != "" {
				srcParts = append(srcParts, fmt.Sprintf("%s(%s)", s.Name, s.Type))
			}
		}
		if len(srcParts) > 0 {
			_, _ = fmt.Fprintf(w, "    %-20s %s\n", pal.dim("Sources:"), pal.dim(strings.Join(srcParts, "  |  ")))
		}
	}

	if rep.DNSBL != nil {
		dnsblTxt := pal.green(fmt.Sprintf("%d/%d clean", rep.DNSBL.Clean, rep.DNSBL.Checked))
		if rep.DNSBL.Listed > 0 {
			dnsblTxt = pal.red(fmt.Sprintf("LISTED in %d/%d (%s)", rep.DNSBL.Listed, rep.DNSBL.Checked, strings.Join(rep.DNSBL.Zones, ", ")))
		}
		_, _ = fmt.Fprintf(w, "    %-20s %s\n", "DNSBL Blacklists:", dnsblTxt)
	}
}

func renderServices(w io.Writer, list []model.ServiceResult, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	hdr := "  [Доступность сервисов и ИИ без логина]"
	if en {
		hdr = "  [Unauthenticated Service & AI Availability]"
	}
	_, _ = fmt.Fprintln(w, pal.bold(hdr))

	for i := 0; i < len(list); i += 2 {
		left := formatServiceCell(list[i], pal)
		right := ""
		if i+1 < len(list) {
			right = formatServiceCell(list[i+1], pal)
		}
		_, _ = fmt.Fprintf(w, "    %-44s %s\n", left, right)
	}
}

func formatServiceCell(s model.ServiceResult, pal palette) string {
	var badge string
	switch s.State {
	case model.ServiceAvailable:
		tag := "OK"
		if s.Region != "" {
			tag = "OK [" + s.Region + "]"
		}
		if s.Detail == "Full catalogue" {
			tag += " Full"
		}
		badge = pal.green(tag)
	case model.ServiceRestricted:
		tag := "WARN"
		if s.Region != "" {
			tag += " [" + s.Region + "]"
		}
		if s.Detail != "" {
			tag += " " + truncateStr(s.Detail, 16)
		}
		badge = pal.yellow(tag)
	case model.ServiceChallenged:
		badge = pal.yellow("CAPTCHA")
	case model.ServiceBlocked:
		tag := "BLOCKED"
		if s.Region != "" {
			tag += " [" + s.Region + "]"
		}
		badge = pal.red(tag)
	default:
		badge = pal.dim("ERR")
	}
	return fmt.Sprintf("%-24s %s", s.Name+":", badge)
}

func renderMTR(w io.Writer, m *model.MTRSummaryReport, detail bool, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	hdr := fmt.Sprintf("  [Маршрутизация по автономкам (MTR/%s)  |  балл: %d/100  |  floor: %.1f мс]", strings.ToUpper(m.Method), m.Score, m.FloorMs)
	if en {
		hdr = fmt.Sprintf("  [Autonomous Systems Path (MTR/%s)  |  score: %d/100  |  floor: %.1f ms]", strings.ToUpper(m.Method), m.Score, m.FloorMs)
	}
	_, _ = fmt.Fprintln(w, pal.bold(hdr))
	if m.CapabilityHint != "" {
		_, _ = fmt.Fprintf(w, "    %s\n", pal.dim(m.CapabilityHint))
	}

	_, _ = fmt.Fprintf(w, "    %-24s %-11s %8s %6s  %s\n",
		pal.dim("Target"), pal.dim("Verdict"), pal.dim("RTT"), pal.dim("Loss"), pal.dim("ASN Path / Transits"))

	for _, t := range m.Targets {
		vCol := pal.cyan
		switch t.Verdict {
		case "direct":
			vCol = pal.green
		case "peered":
			vCol = pal.cyan
		case "transit":
			vCol = pal.yellow
		case "detour", "unreachable", "intercepted":
			vCol = pal.red
		}
		rttStr := "-"
		if t.RTTMs > 0 {
			rttStr = fmt.Sprintf("%.1f ms", t.RTTMs)
		}
		chain := formatASNChain(t.ASNPath)
		if chain == "" && t.Note != "" {
			chain = t.Note
		}
		_, _ = fmt.Fprintf(w, "    %-24s %-20s %8s %5.0f%%  %s\n",
			truncateStr(t.Name, 24),
			vCol(fmt.Sprintf("%-11s", t.Verdict)),
			rttStr,
			t.LossPct,
			chain,
		)
		if detail && len(t.Hops) > 0 {
			for _, h := range t.Hops {
				if !h.Responded {
					continue
				}
				asTxt := ""
				if h.ASN > 0 {
					asTxt = fmt.Sprintf("AS%d %s [%s]", h.ASN, h.ASName, h.ASCountry)
				}
				_, _ = fmt.Fprintf(w, "       %2d. %-16s %6.1f ms  %s\n", h.TTL, h.Address, h.BestMs, pal.dim(asTxt))
			}
		}
	}
}

func formatASNChain(steps []model.ASNStep) string {
	if len(steps) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(steps))
	for _, s := range steps {
		name := truncateStr(s.Name, 14)
		if name != "" {
			parts = append(parts, fmt.Sprintf("AS%d(%s)", s.ASN, name))
		} else {
			parts = append(parts, fmt.Sprintf("AS%d", s.ASN))
		}
	}
	return strings.Join(parts, " -> ")
}

func renderDNSPing(w io.Writer, list []model.DNSResult, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	hdr := "Пинг популярных DNS-серверов (IPv4 + IPv6)"
	if en {
		hdr = "Popular DNS Resolvers Latency (IPv4 + IPv6)"
	}
	_, _ = fmt.Fprintln(w, pal.boldCy("== "+hdr+" =="))
	_, _ = fmt.Fprintf(w, "  %-18s %-6s %-24s %9s %9s %8s %8s %9s\n",
		pal.dim("Resolver"), pal.dim("Stack"), pal.dim("Address"), pal.dim("UDP Min"), pal.dim("UDP Avg"), pal.dim("Jitter"), pal.dim("Loss"), pal.dim("DoT/853"))

	for _, r := range list {
		if !r.Reachable {
			_, _ = fmt.Fprintf(w, "  %-18s %-6s %-24s %9s %9s %8s %7.0f%% %9s\n",
				r.Name, r.Family, r.Address, "-", "-", "-", r.LossPct, pal.red("down"))
			continue
		}
		dotStr := "-"
		if r.TCPDoTMs > 0 {
			dotStr = fmt.Sprintf("%.1f ms", r.TCPDoTMs)
		}
		_, _ = fmt.Fprintf(w, "  %-18s %-6s %-24s %6.1f ms %6.1f ms %5.1f ms %7.0f%% %9s\n",
			r.Name, r.Family, r.Address, r.UDPMsMin, r.UDPMsAvg, r.JitterMs, r.LossPct, dotStr)
	}
}

func renderSpeedtest(w io.Writer, sp *model.SpeedReport, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	hdr := "Скорость канала до узлов Европы и РФ (iperf3 + HTTPS:443)"
	if en {
		hdr = "Network Speed to Europe & Russia Nodes (iperf3 + HTTPS:443)"
	}
	_, _ = fmt.Fprintln(w, pal.boldCy("== "+hdr+" =="))
	_, _ = fmt.Fprintf(w, "  %-22s %-5s %-14s %12s %12s %9s %8s\n",
		pal.dim("Node / Hub"), pal.dim("Zone"), pal.dim("Proto"), pal.dim("Download"), pal.dim("Upload"), pal.dim("RTT"), pal.dim("Retrans"))

	for _, n := range sp.Nodes {
		if n.Status != "ok" {
			st := pal.yellow(n.Status)
			if n.Status == "failed" {
				st = pal.red("unreachable")
			}
			_, _ = fmt.Fprintf(w, "  %-22s %-5s %-14s %12s %12s %9s %8s\n",
				truncateStr(n.Name, 22), n.RegionGroup, n.Protocol, st, "-", "-", "-")
			continue
		}
		dl := fmt.Sprintf("%.1f Mbps", n.DownloadMbps)
		ul := "-"
		if n.UploadMbps > 0 {
			ul = fmt.Sprintf("%.1f Mbps", n.UploadMbps)
		}
		rtt := "-"
		if n.RTTMs > 0 {
			rtt = fmt.Sprintf("%.1f ms", n.RTTMs)
		}
		_, _ = fmt.Fprintf(w, "  %-22s %-5s %-14s %12s %12s %9s %8d\n",
			truncateStr(n.Name, 22), n.RegionGroup, n.Protocol, pal.green(dl), pal.cyan(ul), rtt, n.Retransmits)
	}
	if sp.Diagnostic != "" {
		_, _ = fmt.Fprintf(w, "  %s\n", pal.yellow("! "+sp.Diagnostic))
	}
}

func renderSysInfo(w io.Writer, s *model.SysInfo, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	hdr := "Паспорт железа и виртуализации"
	if en {
		hdr = "Hardware & Virtualization Passport"
	}
	_, _ = fmt.Fprintln(w, pal.boldCy("== "+hdr+" =="))

	aesStr := pal.red("Disabled")
	if s.AESHardware {
		aesStr = pal.green("Enabled (" + strings.Join(s.CryptoFlags, ", ") + ")")
	}
	upDur := time.Duration(s.UptimeSec) * time.Second

	if en {
		_, _ = fmt.Fprintf(w, "  %-22s %s (%d vCPU @ %.0f MHz, cache %s)\n", "CPU:", emptyDash(s.CPUModel), s.CPUCores, s.CPUMHz, emptyDash(s.CPUCache))
		_, _ = fmt.Fprintf(w, "  %-22s %s\n", "Crypto ISA:", aesStr)
		_, _ = fmt.Fprintf(w, "  %-22s %s  |  %s (%s)  |  up %s\n", "Virt / OS:", s.Virtualization, s.OS, s.Kernel, upDur.Round(time.Minute))
		_, _ = fmt.Fprintf(w, "  %-22s RAM %s (%s avail)  |  Swap %s  |  Disk %s (%s free)\n",
			"Memory & Storage:", humanBytes(s.RAMTotalBytes), humanBytes(s.RAMAvailBytes), humanBytes(s.SwapTotalBytes), humanBytes(s.DiskTotalBytes), humanBytes(s.DiskFreeBytes))
	} else {
		_, _ = fmt.Fprintf(w, "  %-22s %s (%d ядер @ %.0f МГц, кэш %s)\n", "Процессор:", emptyDash(s.CPUModel), s.CPUCores, s.CPUMHz, emptyDash(s.CPUCache))
		_, _ = fmt.Fprintf(w, "  %-22s %s\n", "Крипто-ускорение:", aesStr)
		_, _ = fmt.Fprintf(w, "  %-22s %s  |  %s (%s)  |  up %s\n", "Виртуализация / ОС:", s.Virtualization, s.OS, s.Kernel, upDur.Round(time.Minute))
		_, _ = fmt.Fprintf(w, "  %-22s RAM %s (свободно %s)  |  Swap %s  |  Диск %s (свободно %s)\n",
			"Память и диск:", humanBytes(s.RAMTotalBytes), humanBytes(s.RAMAvailBytes), humanBytes(s.SwapTotalBytes), humanBytes(s.DiskTotalBytes), humanBytes(s.DiskFreeBytes))
	}
}

func renderHWBench(w io.Writer, b *model.HWBench, pal palette, en bool) {
	_, _ = fmt.Fprintln(w)
	hdr := "Бенчмарк железа: % выделенного CPU, шифрование VPN, память и диск"
	if en {
		hdr = "Hardware Benchmark: Allocated CPU %, VPN Crypto, RAM & Disk I/O"
	}
	_, _ = fmt.Fprintln(w, pal.boldCy("== "+hdr+" =="))

	pctCol := pal.green
	if b.EstimatedCorePct < 80 || b.CPUStealPct >= 5 {
		pctCol = pal.yellow
	}
	if b.EstimatedCorePct < 50 || b.CPUStealPct >= 15 {
		pctCol = pal.red
	}
	allocText := pctCol(fmt.Sprintf("~%d%% (%s)", b.EstimatedCorePct, b.CPUAllocationGrade))

	if en {
		_, _ = fmt.Fprintf(w, "  %-22s 1-Core: %.0f ev/s  |  Multi: %.0f ev/s (scaling %.2fx)  |  Steal: %.1f%%\n",
			"CPU Compute:", b.CPUSingleEventsSec, b.CPUMultiEventsSec, b.CPUScalingRatio, b.CPUStealPct)
		_, _ = fmt.Fprintf(w, "  %-22s %s  [ref: %s]\n", "Allocated Core Share:", allocText, b.ReferenceBaseline)
		_, _ = fmt.Fprintf(w, "  %-22s AES-128-GCM: %.2f Gbps (1c) / %.2f Gbps (all)  |  ChaCha20: %.2f / %.2f Gbps\n",
			"VPN Crypto Capacity:", b.AES128GCMSingleGbps, b.AES128GCMMultiGbps, b.ChaCha20SingleGbps, b.ChaCha20MultiGbps)
		_, _ = fmt.Fprintf(w, "  %-22s Read %.0f MB/s  |  Write %.0f MB/s\n", "RAM Throughput:", b.RAMReadMBps, b.RAMWriteMBps)
	} else {
		_, _ = fmt.Fprintf(w, "  %-22s 1 поток: %.0f ev/s  |  Все ядра: %.0f ev/s (x%.2f)  |  Steal: %.1f%%\n",
			"Тест CPU (prime):", b.CPUSingleEventsSec, b.CPUMultiEventsSec, b.CPUScalingRatio, b.CPUStealPct)
		_, _ = fmt.Fprintf(w, "  %-22s %s  [эталон: %s]\n", "Выделенный % ядра:", allocText, b.ReferenceBaseline)
		_, _ = fmt.Fprintf(w, "  %-22s AES-128-GCM: %.2f Гбит/с (1c) / %.2f Гбит/с (все)  |  ChaCha20: %.2f / %.2f Гбит/с\n",
			"Шифрование VPN:", b.AES128GCMSingleGbps, b.AES128GCMMultiGbps, b.ChaCha20SingleGbps, b.ChaCha20MultiGbps)
		_, _ = fmt.Fprintf(w, "  %-22s Чтение %.0f МБ/с  |  Запись %.0f МБ/с\n", "Скорость ОЗУ:", b.RAMReadMBps, b.RAMWriteMBps)
	}

	if b.DiskSkippedReason != "" {
		_, _ = fmt.Fprintf(w, "  %-22s %s\n", "Disk I/O:", pal.yellow(b.DiskSkippedReason))
		return
	}
	if len(b.DiskBlocks) > 0 {
		_, _ = fmt.Fprintf(w, "  %-22s %s\n", "Disk I/O ("+b.DiskMechanism+"):", "")
		for _, d := range b.DiskBlocks {
			_, _ = fmt.Fprintf(w, "    %-6s %-13s  Read: %7.1f MB/s (%7.0f IOPS)  |  Write: %7.1f MB/s (%7.0f IOPS)\n",
				strings.ToUpper(d.BlockSize), d.Mode, d.ReadMBps, d.ReadIOPS, d.WriteMBps, d.WriteIOPS)
		}
	}
}

func humanBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 2 {
		return s[:maxLen]
	}
	return s[:maxLen-1] + "~"
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
