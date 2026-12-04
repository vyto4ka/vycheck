package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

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

// WriteTerminal renders a compact 76-column TUI boxed report in Russian or English.
func WriteTerminal(w io.Writer, rep *model.Report, opts Options) {
	pal := palette{on: opts.Color}
	en := opts.Lang == i18n.EN

	// Top summary bar
	_, _ = fmt.Fprintln(w, boxTop("", pal))
	leftHdr := pal.boldCy("vycheck " + rep.Version)
	midHdr := "режим: " + strings.ToUpper(string(rep.Mode))
	if en {
		midHdr = "mode: " + strings.ToUpper(string(rep.Mode))
	}
	rightHdr := pal.dim(rep.StartedAt.UTC().Format("2006-01-02 15:04 UTC"))
	hdrLine := padRight(leftHdr, 22) + padRight(pal.bold(midHdr), 28) + padLeft(rightHdr, 22)
	_, _ = fmt.Fprintln(w, boxRow(hdrLine, pal))
	_, _ = fmt.Fprintln(w, boxBottom(pal))

	// 1. Environment warnings / distortions
	if len(rep.Findings) > 0 {
		title := "Предупреждения среды"
		if en {
			title = "Environment Alerts"
		}
		_, _ = fmt.Fprintln(w, boxTop(title, pal))
		for idx, f := range rep.Findings {
			if idx > 0 {
				_, _ = fmt.Fprintln(w, boxSub("", pal))
			}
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
			for i, ln := range wrapVis(tag+" "+f.Title+": "+f.Detail, innerWidth) {
				if i == 0 {
					_, _ = fmt.Fprintln(w, boxRow(col(ln), pal))
				} else {
					_, _ = fmt.Fprintln(w, boxRow("  "+col(truncVis(ln, innerWidth-2)), pal))
				}
			}
		}
		_, _ = fmt.Fprintln(w, boxBottom(pal))
	}

	// 2. Kernel / BBR audit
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
		v6Offline := rep.IPv6 != nil && !rep.IPv6.Online && rep.IPv4 != nil && rep.IPv4.Online
		renderDNSPing(w, rep.DNSPing, v6Offline, pal, en)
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

	// Compact footer box
	durSec := float64(rep.DurationMs) / 1000.0
	foot := fmt.Sprintf("Завершено за %.1f сек · временных файлов на диске нет", durSec)
	if en {
		foot = fmt.Sprintf("Completed in %.1fs · zero files left on disk", durSec)
	}
	_, _ = fmt.Fprintln(w, pal.dim("  "+foot))
}

func renderKernelAudit(w io.Writer, k *model.KernelAudit, pal palette, en bool) {
	hdr := "Сетевой стек ядра (read-only)"
	if en {
		hdr = "Kernel Network Stack (read-only)"
	}
	_, _ = fmt.Fprintln(w, boxTop(hdr, pal))

	bbrTxt := "OFF"
	bbrCol := pal.red
	if k.BBREnabled && k.FQEnabled {
		bbrTxt = "OK (" + k.CongestionControl + " + " + k.DefaultQdisc + ")"
		bbrCol = pal.green
	} else if k.BBREnabled {
		bbrTxt = k.CongestionControl + " (qdisc=" + k.DefaultQdisc + ", нужен fq)"
		if en {
			bbrTxt = k.CongestionControl + " (qdisc=" + k.DefaultQdisc + ", want fq)"
		}
		bbrCol = pal.yellow
	} else if k.CongestionControl != "" {
		bbrTxt = k.CongestionControl + " + " + k.DefaultQdisc
		bbrCol = pal.yellow
	}

	udpTxt := "n/a"
	udpCol := pal.dim
	if k.RmemMax > 0 {
		if k.UDPBufOptimal {
			udpTxt = fmt.Sprintf("OK (rmem %d KiB / wmem %d KiB)", k.RmemMax/1024, k.WmemMax/1024)
			udpCol = pal.green
		} else {
			udpTxt = fmt.Sprintf("rmem %d KiB / wmem %d KiB (мало для UDP/QUIC)", k.RmemMax/1024, k.WmemMax/1024)
			if en {
				udpTxt = fmt.Sprintf("rmem %d KiB / wmem %d KiB (low for UDP/QUIC)", k.RmemMax/1024, k.WmemMax/1024)
			}
			udpCol = pal.yellow
		}
	}

	ifaceTxt := fmt.Sprintf("%s · MTU %d · ip_fwd v4:%s v6:%s",
		emptyDash(k.PrimaryIface), k.MTU, onOff(k.IPv4Forwarding), onOff(k.IPv6Forwarding))

	p25Txt := k.Port25Outbound
	p25Col := pal.dim
	switch k.Port25Outbound {
	case "blocked":
		p25Col = pal.green
		if en {
			p25Txt = "blocked (safe from spam abuse)"
		} else {
			p25Txt = "закрыт хостером (защита от спам-абуз)"
		}
	case "open":
		p25Col = pal.yellow
		if en {
			p25Txt = "open (consider restricting outbound 25/tcp)"
		} else {
			p25Txt = "открыт (рекомендуется контролировать 25/tcp)"
		}
	}

	const kw = 17
	if en {
		printLines(w, boxKV("TCP BBR + fq", bbrTxt, bbrCol, kw, pal))
		printLines(w, boxKV("UDP / QUIC Buf", udpTxt, udpCol, kw, pal))
		printLines(w, boxKV("Interface", ifaceTxt, nil, kw, pal))
		printLines(w, boxKV("Outbound 25/tcp", p25Txt, p25Col, kw, pal))
		if k.BBRCommandHint != "" {
			_, _ = fmt.Fprintln(w, boxSub("Enable BBR hint", pal))
			for _, ln := range wrapVis(k.BBRCommandHint, innerWidth) {
				_, _ = fmt.Fprintln(w, boxRow(pal.dim(ln), pal))
			}
		}
	} else {
		printLines(w, boxKV("TCP BBR + fq", bbrTxt, bbrCol, kw, pal))
		printLines(w, boxKV("Буферы UDP/QUIC", udpTxt, udpCol, kw, pal))
		printLines(w, boxKV("Интерфейс", ifaceTxt, nil, kw, pal))
		printLines(w, boxKV("Порт 25/tcp", p25Txt, p25Col, kw, pal))
		if k.BBRCommandHint != "" {
			_, _ = fmt.Fprintln(w, boxSub("Команда включения BBR", pal))
			for _, ln := range wrapVis(k.BBRCommandHint, innerWidth) {
				_, _ = fmt.Fprintln(w, boxRow(pal.dim(ln), pal))
			}
		}
	}
	_, _ = fmt.Fprintln(w, boxBottom(pal))
}

func renderStack(w io.Writer, st *model.StackReport, expectedCC string, opts Options, pal palette, en bool) {
	famLabel := strings.ToUpper(st.Family)
	if !st.Online {
		msg := famLabel + " · недоступен / не настроен"
		if en {
			msg = famLabel + " · offline / not configured"
		}
		_, _ = fmt.Fprintln(w, boxTop(famLabel, pal))
		_, _ = fmt.Fprintln(w, boxRow(pal.dim(msg), pal))
		_, _ = fmt.Fprintln(w, boxBottom(pal))
		return
	}

	dispIP := st.Identity.IP
	dispPTR := st.Identity.PTR
	if opts.MaskIP {
		if st.Identity.MaskedIP != "" {
			dispIP = st.Identity.MaskedIP
		} else {
			dispIP = netx.MaskIP(dispIP)
		}
		dispPTR = netx.MaskPTR(dispPTR, st.Identity.IP)
	}

	// Card A: Exit IP + Google Internal Geo DB + GeoIP Consensus + Cleanliness
	_, _ = fmt.Fprintln(w, boxTop(famLabel+" · "+dispIP, pal))

	const kw = 17
	asnText := "-"
	if st.Identity.ASN > 0 {
		asnText = fmt.Sprintf("AS%d %s [%s]", st.Identity.ASN, cleanOrgName(st.Identity.ASName), emptyDash(st.Identity.ASCountry))
		if st.Identity.BGPPrefix != "" {
			asnText += " · " + st.Identity.BGPPrefix
		}
	}
	natNote := "прямой белый IP"
	if en {
		natNote = "direct public IP"
	}
	if st.Identity.NATDetected {
		natNote = "NAT (" + st.Identity.LocalIP + ")"
	}
	ptrAndNat := emptyDash(dispPTR) + " · " + natNote

	if en {
		printLines(w, boxKV("BGP / ASN", asnText, pal.bold, kw, pal))
		printLines(w, boxKV("PTR / NIC", ptrAndNat, nil, kw, pal))
	} else {
		printLines(w, boxKV("Автономка", asnText, pal.bold, kw, pal))
		printLines(w, boxKV("PTR / Сеть", ptrAndNat, nil, kw, pal))
	}

	// Subsection: Google Internal Geo DB
	renderGoogleGeoSub(w, &st.GoogleGeo, opts.Lang, pal, en)

	// Subsection: GeoIP Consensus
	renderGeoConsensusSub(w, &st.Geo, expectedCC, opts.Lang, pal, en)

	// Subsection: Reputation & DNSBL
	if st.Reputation != nil {
		renderReputationSub(w, st.Reputation, pal, en)
	}
	_, _ = fmt.Fprintln(w, boxBottom(pal))

	// Card B: Inbound RF Reachability (Cheburcheck.ru + SSH TCP from Russian ISPs & DCs)
	if st.RUAccess != nil {
		renderRUAccessCard(w, famLabel, st.RUAccess, pal, en)
	}

	// Card C: Services & AI without login
	if len(st.Services) > 0 {
		renderServicesCard(w, famLabel, st.Services, pal, en)
	}

	// Card D: MTR Autonomous Systems Path
	if st.MTR != nil {
		renderMTRCard(w, famLabel, st.Identity.ASN, st.MTR, opts.Detail, pal, en)
	}
}

func renderRUAccessCard(w io.Writer, famLabel string, r *model.RUAccessReport, pal palette, en bool) {
	hdr := fmt.Sprintf("Доступность из РФ · Cheburcheck и SSH :%d (%s)", r.SSHPort, famLabel)
	if en {
		hdr = fmt.Sprintf("RF Reachability · Cheburcheck & SSH :%d (%s)", r.SSHPort, famLabel)
	}
	_, _ = fmt.Fprintln(w, boxTop(hdr, pal))

	const kw = 17
	srcLabel := r.SSHPortSource
	switch r.SSHPortSource {
	case "ssh_env":
		if en {
			srcLabel = "active SSH session"
		} else {
			srcLabel = "текущая сессия SSH"
		}
	case "cli":
		srcLabel = "--ssh-port"
	case "default":
		if !en {
			srcLabel = "по умолчанию"
		}
	}
	portTxt := fmt.Sprintf("%d/tcp (%s)", r.SSHPort, srcLabel)
	if r.SSHBanner != "" {
		portTxt += " · " + r.SSHBanner
	}

	cheburTxt := "недоступен (таймаут API)"
	cheburCol := pal.dim
	if en {
		cheburTxt = "unreachable (API timeout)"
	}
	if r.Cheburcheck.Reachable {
		switch {
		case r.Cheburcheck.Whitelisted:
			cheburCol = pal.green
			if en {
				cheburTxt = "whitelisted exception"
			} else {
				cheburTxt = "в белом списке (исключение)"
			}
		case r.Cheburcheck.Blocked:
			cheburCol = pal.red
			var reasons []string
			if len(r.Cheburcheck.BlockedSubnets) > 0 {
				reasons = append(reasons, strings.Join(r.Cheburcheck.BlockedSubnets, ", "))
			}
			if len(r.Cheburcheck.CDNRestricted) > 0 {
				reasons = append(reasons, strings.Join(r.Cheburcheck.CDNRestricted, ", "))
			}
			if en {
				cheburTxt = "LISTED"
			} else {
				cheburTxt = "В СПИСКАХ ОГРАНИЧЕНИЙ"
			}
			if len(reasons) > 0 {
				cheburTxt += ": " + strings.Join(reasons, " · ")
			}
		default:
			cheburCol = pal.green
			if en {
				cheburTxt = "clean (not in RKN or blocked CDN lists)"
			} else {
				cheburTxt = "чисто (нет в списках РКН и заблокированных CDN)"
			}
		}
		if r.Cheburcheck.Complaints30d > 0 {
			if en {
				cheburTxt += fmt.Sprintf(" · complaints: %d", r.Cheburcheck.Complaints30d)
			} else {
				cheburTxt += fmt.Sprintf(" · жалоб: %d", r.Cheburcheck.Complaints30d)
			}
		}
	}

	verdictCol := pal.green
	switch r.Verdict {
	case "blocked_ru":
		verdictCol = pal.red
	case "partial", "registry_warn", "closed_firewall", "port_closed":
		verdictCol = pal.yellow
	case "unknown":
		verdictCol = pal.dim
	}

	if en {
		printLines(w, boxKV("SSH Target", portTxt, nil, kw, pal))
		printLines(w, boxKV("Cheburcheck.ru", cheburTxt, cheburCol, kw, pal))
		if len(r.Cheburcheck.ScannerVerdicts) > 0 {
			printLines(w, boxKV("Chebur Scanners", strings.Join(r.Cheburcheck.ScannerVerdicts, " · "), pal.cyan, kw, pal))
		}
		if r.SubnetStatus != "" {
			printLines(w, boxKV("Subnet /24", r.SubnetStatus, pal.dim, kw, pal))
		}
		printLines(w, boxKV("RF Verdict", r.Summary, verdictCol, kw, pal))
	} else {
		printLines(w, boxKV("Порт SSH", portTxt, nil, kw, pal))
		printLines(w, boxKV("Cheburcheck.ru", cheburTxt, cheburCol, kw, pal))
		if len(r.Cheburcheck.ScannerVerdicts) > 0 {
			printLines(w, boxKV("Сканеры Chebur", strings.Join(r.Cheburcheck.ScannerVerdicts, " · "), pal.cyan, kw, pal))
		}
		if r.SubnetStatus != "" {
			printLines(w, boxKV("Подсеть /24", r.SubnetStatus, pal.dim, kw, pal))
		}
		printLines(w, boxKV("Вердикт из РФ", r.Summary, verdictCol, kw, pal))
	}

	if len(r.Probes) > 0 {
		sub := fmt.Sprintf("Входящий TCP :%d из сетей РФ и контроля ЕС", r.SSHPort)
		if en {
			sub = fmt.Sprintf("Inbound TCP :%d from RF Networks & EU Control", r.SSHPort)
		}
		_, _ = fmt.Fprintln(w, boxSub(sub, pal))

		// Columns (exact 72 inner runes):
		// Location(15) + " " + Role(4) + " " + Network(22) + " " + ASN(8) + " " + State(9) + " " + RTT(9) = 72
		th := cellLeft("Location", 15) + " " +
			cellLeft("Role", 4) + " " +
			cellLeft("Network / ISP", 22) + " " +
			cellRight("ASN", 8) + " " +
			cellLeft("State", 9) + " " +
			cellRight("RTT", 9)
		_, _ = fmt.Fprintln(w, boxRow(pal.dim(th), pal))

		for _, p := range r.Probes {
			roleShort := "ISP"
			switch p.Role {
			case "eu_ctrl":
				roleShort = "ctrl"
			case "ru_dc":
				roleShort = "DC"
			}
			asnTxt := "-"
			if p.ASN > 0 {
				asnTxt = fmt.Sprintf("AS%d", p.ASN)
			}
			stCol := pal.red
			switch p.State {
			case "open":
				stCol = pal.green
			case "rst":
				stCol = pal.yellow
			}
			rttTxt := "-"
			if p.RTTMs > 0 {
				rttTxt = truncVis(fmt.Sprintf("%.1fms", p.RTTMs), 9)
			}
			row := cellLeft(emptyDash(p.City), 15) + " " +
				cellLeft(roleShort, 4) + " " +
				cellLeft(emptyDash(p.Network), 22) + " " +
				cellRight(asnTxt, 8) + " " +
				padRight(stCol(truncVis(p.State, 9)), 9) + " " +
				cellRight(rttTxt, 9)
			_, _ = fmt.Fprintln(w, boxRow(row, pal))
		}
	}
	_, _ = fmt.Fprintln(w, boxBottom(pal))
}

func renderGoogleGeoSub(w io.Writer, g *model.GoogleGeoReport, lang i18n.Lang, pal palette, en bool) {
	sub := "Регион по внутренней БД Google"
	if en {
		sub = "Google Internal Geo Database"
	}
	_, _ = fmt.Fprintln(w, boxSub(sub, pal))

	const kw = 17
	primaryLabel := i18n.CountryLabel(lang, g.PrimaryCountry)
	if g.SubRegion != "" {
		primaryLabel += " · " + g.SubRegion
	}
	verdictCol := pal.green
	if g.DriftDetected {
		verdictCol = pal.yellow
	} else if g.PrimaryCountry == "" {
		verdictCol = pal.dim
	}

	edgeText := "-"
	if g.GGCIATA != "" {
		if g.GGCCity != "" {
			edgeText = fmt.Sprintf("%s (%s, %s)", g.GGCIATA, g.GGCCity, g.GGCCountry)
		} else {
			edgeText = g.GGCIATA
		}
	}

	var sigParts []string
	for _, s := range g.Signals {
		val := s.Country
		if val == "" {
			if strings.Contains(strings.ToLower(s.Detail), "unknown") {
				val = "??"
			} else {
				val = "-"
			}
		}
		sigParts = append(sigParts, fmt.Sprintf("%s:%s", shortGoogleSignalName(s.ID), val))
	}

	if en {
		printLines(w, boxKV("Google DB", primaryLabel, verdictCol, kw, pal))
		printLines(w, boxKV("GGC Cache PoP", edgeText, pal.cyan, kw, pal))
		printLines(w, boxKV("Signals", strings.Join(sigParts, "  "), pal.dim, kw, pal))
	} else {
		printLines(w, boxKV("Вердикт Google", primaryLabel, verdictCol, kw, pal))
		printLines(w, boxKV("Кэш-узел GGC", edgeText, pal.cyan, kw, pal))
		printLines(w, boxKV("Срезы БД", strings.Join(sigParts, "  "), pal.dim, kw, pal))
	}

	if g.DriftDetected && g.DriftNote != "" {
		for i, ln := range wrapVis("! "+g.DriftNote, innerWidth) {
			if i > 0 {
				ln = "  " + truncVis(ln, innerWidth-2)
			}
			_, _ = fmt.Fprintln(w, boxRow(pal.yellow(ln), pal))
		}
	}
}

func shortGoogleSignalName(id string) string {
	switch id {
	case "google_core":
		return "Core"
	case "google_search":
		return "Search"
	case "google_play":
		return "Play"
	case "youtube_gl":
		return "YT"
	case "google_ggc":
		return "GGC"
	default:
		return id
	}
}

func renderGeoConsensusSub(w io.Writer, geoRep *model.GeoConsensusReport, expectedCC string, lang i18n.Lang, pal palette, en bool) {
	sub := fmt.Sprintf("Консенсус баз GeoIP и CDN (%d/%d · %d%%)", geoRep.AgreeCount, geoRep.TotalAnswered, geoRep.AgreementPct)
	if en {
		sub = fmt.Sprintf("GeoIP & CDN Consensus (%d/%d · %d%%)", geoRep.AgreeCount, geoRep.TotalAnswered, geoRep.AgreementPct)
	}
	_, _ = fmt.Fprintln(w, boxSub(sub, pal))

	const kw = 17
	consText := i18n.CountryLabel(lang, geoRep.Country)
	col := pal.green
	if geoRep.AgreementPct < 80 {
		col = pal.yellow
	}
	if geoRep.MatchesExpected != nil && !*geoRep.MatchesExpected {
		col = pal.red
		if en {
			consText += fmt.Sprintf(" [MISMATCH: want %s]", strings.ToUpper(expectedCC))
		} else {
			consText += fmt.Sprintf(" [НЕСОВПАДЕНИЕ: ждали %s]", strings.ToUpper(expectedCC))
		}
	}
	if en {
		printLines(w, boxKV("Primary Region", consText, col, kw, pal))
	} else {
		printLines(w, boxKV("Основной регион", consText, col, kw, pal))
	}

	// Render 3 neat 24-char columns per row (24*3 = 72 inner width!)
	const colW = 24
	var cells []string
	for _, e := range geoRep.Entries {
		cc := e.Country
		if cc == "" {
			cc = "--"
		}
		shortProv := shortProviderName(e.ID, e.Name)
		plain := fmt.Sprintf("%s: %s", shortProv, cc)
		styled := pal.dim(shortProv+": ") + pal.bold(cc)
		if cc == "--" {
			styled = pal.dim(plain)
		} else if e.Country != geoRep.Country {
			styled = pal.yellow(plain)
		}
		cells = append(cells, padRight(styled, colW))
	}
	for i := 0; i < len(cells); i += 3 {
		row := cells[i]
		if i+1 < len(cells) {
			row += cells[i+1]
		}
		if i+2 < len(cells) {
			row += cells[i+2]
		}
		_, _ = fmt.Fprintln(w, boxRow(row, pal))
	}
}

func shortProviderName(id, fallback string) string {
	switch id {
	case "ripe_rdap":
		return "RIPE/RDAP"
	case "maxmind":
		return "MaxMind"
	case "ipinfo":
		return "IPinfo"
	case "cloudflare":
		return "Cloudflare"
	case "ipregistry":
		return "ipregistry"
	case "ipapi_is":
		return "ipapi.is"
	case "ipapi_co":
		return "ipapi.co"
	case "ipwhois":
		return "ipwho.is"
	case "ipquery":
		return "ipquery.io"
	case "country_is":
		return "country.is"
	case "geojs":
		return "geojs.io"
	case "ip_api_com":
		return "ip-api.com"
	case "iplocation":
		return "iplocation"
	case "2ip":
		return "2ip.io"
	case "netflix_oca":
		return "Netflix CDN"
	default:
		return truncVis(fallback, 16)
	}
}

func renderReputationSub(w io.Writer, rep *model.ReputationReport, pal palette, en bool) {
	sub := "Чистота IP и риск-скоринг"
	if en {
		sub = "IP Cleanliness & Risk Score"
	}
	_, _ = fmt.Fprintln(w, boxSub(sub, pal))

	const kw = 17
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

	spaceShort := truncVis(rep.SpaceType, 26)
	typeAndRisk := typeCol(spaceShort) + pal.dim(" · ") + riskCol(fmt.Sprintf("риск %d/100 (%s)", rep.RiskScore, rep.RiskLevel))
	if en {
		typeAndRisk = typeCol(spaceShort) + pal.dim(" · ") + riskCol(fmt.Sprintf("risk %d/100 (%s)", rep.RiskScore, rep.RiskLevel))
	}
	lblType := "Тип и риск"
	if en {
		lblType = "Type & Risk"
	}
	_, _ = fmt.Fprintln(w, boxRow(pal.dim(cellLeft(lblType, kw))+" "+typeAndRisk, pal))

	flagsTxt := "чисто (меток нет)"
	flagsCol := pal.green
	if en {
		flagsTxt = "clean (no flags)"
	}
	if len(rep.Flags) > 0 {
		flagsTxt = strings.Join(rep.Flags, ", ")
		flagsCol = pal.yellow
	}
	if en {
		printLines(w, boxKV("Flags", flagsTxt, flagsCol, kw, pal))
	} else {
		printLines(w, boxKV("Флаги", flagsTxt, flagsCol, kw, pal))
	}

	var srcParts []string
	for _, s := range rep.Sources {
		if s.Score >= 0 {
			srcParts = append(srcParts, fmt.Sprintf("%s:%d", s.Name, s.Score))
		} else if s.Type != "" {
			srcParts = append(srcParts, fmt.Sprintf("%s(%s)", s.Name, s.Type))
		}
	}
	if len(srcParts) > 0 {
		lblSrc := "Базы"
		if en {
			lblSrc = "Sources"
		}
		printLines(w, boxKV(lblSrc, strings.Join(srcParts, " · "), pal.dim, kw, pal))
	}

	if rep.DNSBL != nil {
		dnsblTxt := fmt.Sprintf("%d/%d clean", rep.DNSBL.Clean, rep.DNSBL.Checked)
		dnsblCol := pal.green
		if rep.DNSBL.Listed > 0 {
			dnsblTxt = fmt.Sprintf("LISTED %d/%d (%s)", rep.DNSBL.Listed, rep.DNSBL.Checked, strings.Join(rep.DNSBL.Zones, ", "))
			dnsblCol = pal.red
		}
		printLines(w, boxKV("DNSBL", dnsblTxt, dnsblCol, kw, pal))
	}
}

func renderServicesCard(w io.Writer, famLabel string, list []model.ServiceResult, pal palette, en bool) {
	hdr := fmt.Sprintf("Доступность сервисов и ИИ без логина (%s)", famLabel)
	if en {
		hdr = fmt.Sprintf("Unauthenticated Services & AI (%s)", famLabel)
	}
	_, _ = fmt.Fprintln(w, boxTop(hdr, pal))

	// Two strictly aligned 35-rune cells separated by " │ " (35 + 3 + 34 = 72 inner runes)
	const leftW = 35
	const rightW = 34
	for i := 0; i < len(list); i += 2 {
		c1 := formatServiceColumn(list[i], leftW, pal)
		c2 := strings.Repeat(" ", rightW)
		if i+1 < len(list) {
			c2 = formatServiceColumn(list[i+1], rightW, pal)
		}
		_, _ = fmt.Fprintln(w, boxRow(c1+pal.dim(" │ ")+c2, pal))
	}
	_, _ = fmt.Fprintln(w, boxBottom(pal))
}

func formatServiceColumn(s model.ServiceResult, totalW int, pal palette) string {
	name := shortServiceName(s.ID, s.Name)
	const badgeMax = 14
	nameW := totalW - badgeMax - 1

	var plainBadge string
	var col func(string) string
	switch s.State {
	case model.ServiceAvailable:
		plainBadge = "OK"
		if s.Region != "" {
			plainBadge = "OK [" + s.Region + "]"
		}
		if s.Detail == "Full catalogue" {
			plainBadge += " Full"
		}
		col = pal.green
	case model.ServiceRestricted:
		plainBadge = "WARN"
		if s.Region != "" {
			plainBadge = "ORIG [" + s.Region + "]"
		}
		col = pal.yellow
	case model.ServiceChallenged:
		plainBadge = "CAPTCHA"
		col = pal.yellow
	case model.ServiceBlocked:
		plainBadge = "BLOCK"
		if s.Region != "" {
			plainBadge = "BLOCK [" + s.Region + "]"
		}
		col = pal.red
	default:
		plainBadge = "ERR"
		col = pal.dim
	}
	plainBadge = truncVis(plainBadge, badgeMax)
	styledBadge := padRight(col(plainBadge), badgeMax)
	return cellLeft(name, nameW) + " " + styledBadge
}

func shortServiceName(id, fallback string) string {
	switch id {
	case "google_captcha":
		return "Google Search"
	case "cloudflare_edge":
		return "Cloudflare Edge"
	case "youtube_premium":
		return "YouTube Premium"
	case "youtube_music":
		return "YouTube Music"
	case "chatgpt_web":
		return "ChatGPT Web"
	case "chatgpt_app":
		return "ChatGPT Mobile"
	case "claude":
		return "Claude AI"
	case "notebooklm":
		return "NotebookLM"
	case "reddit":
		return "Reddit Guest"
	case "apple":
		return "Apple Services"
	default:
		return fallback
	}
}

func renderMTRCard(w io.Writer, famLabel string, originASN int, m *model.MTRSummaryReport, detail bool, pal palette, en bool) {
	hdr := fmt.Sprintf("Автономки · MTR/%s (%s) · %d/100 · floor %.1f ms",
		strings.ToUpper(m.Method), famLabel, m.Score, m.FloorMs)
	if en {
		hdr = fmt.Sprintf("ASN Paths · MTR/%s (%s) · %d/100 · floor %.1f ms",
			strings.ToUpper(m.Method), famLabel, m.Score, m.FloorMs)
	}
	_, _ = fmt.Fprintln(w, boxTop(hdr, pal))

	if m.CapabilityHint != "" {
		for _, ln := range wrapVis(m.CapabilityHint, innerWidth) {
			_, _ = fmt.Fprintln(w, boxRow(pal.dim(ln), pal))
		}
		_, _ = fmt.Fprintln(w, boxSub("", pal))
	}

	// Columns (total 72 inner runes):
	// Target(18) + " " + Verdict(7) + " " + RTT(7) + " " + Loss(4) + " " + Path(32) = 72
	th := cellLeft("Target", 18) + " " +
		cellLeft("Verdict", 7) + " " +
		cellRight("RTT", 7) + " " +
		cellRight("Loss", 4) + " " +
		cellLeft("ASN Route", 32)
	_, _ = fmt.Fprintln(w, boxRow(pal.dim(th), pal))

	for _, t := range m.Targets {
		vCol := pal.cyan
		vShort := t.Verdict
		switch t.Verdict {
		case "direct":
			vCol = pal.green
		case "peered":
			vCol = pal.cyan
		case "transit":
			vCol = pal.yellow
		case "detour":
			vCol = pal.red
		case "unreachable":
			vCol = pal.red
			vShort = "down"
		case "intercepted":
			vCol = pal.red
			vShort = "hijack"
		}

		rttTxt := "-"
		if t.RTTMs > 0 {
			rttTxt = fmt.Sprintf("%.1fms", t.RTTMs)
		}
		lossTxt := fmt.Sprintf("%.0f%%", t.LossPct)

		chain := compactASNChain(t.ASNPath, originASN)
		if chain == "-" && t.Note != "" {
			chain = t.Note
		}
		chainLines := wrapASNChain(chain, 32)

		firstRow := cellLeft(shortTargetName(t.ID, t.Name), 18) + " " +
			padRight(vCol(truncVis(vShort, 7)), 7) + " " +
			cellRight(rttTxt, 7) + " " +
			cellRight(lossTxt, 4) + " " +
			pal.dim(cellLeft(chainLines[0], 32))
		_, _ = fmt.Fprintln(w, boxRow(firstRow, pal))

		for k := 1; k < len(chainLines); k++ {
			cont := strings.Repeat(" ", 40) + pal.dim(cellLeft(chainLines[k], 32))
			_, _ = fmt.Fprintln(w, boxRow(cont, pal))
		}

		if detail && len(t.Hops) > 0 {
			for _, h := range t.Hops {
				if !h.Responded {
					continue
				}
				asTxt := ""
				if h.ASN > 0 {
					asTxt = fmt.Sprintf("AS%d %s [%s]", h.ASN, cleanOrgName(h.ASName), h.ASCountry)
				}
				hopLine := fmt.Sprintf("  %2d. %s %6.1fms  %s", h.TTL, cellLeft(h.Address, 15), h.BestMs, truncVis(asTxt, 38))
				_, _ = fmt.Fprintln(w, boxRow(pal.dim(hopLine), pal))
			}
		}
	}
	_, _ = fmt.Fprintln(w, boxBottom(pal))
}

func shortTargetName(id, fallback string) string {
	switch id {
	case "steam_fra":
		return "Valve / Steam EU"
	case "instagram":
		return "Meta / Instagram"
	case "discord":
		return "Discord Gateway"
	case "anthropic":
		return "Anthropic Claude"
	case "tg_dc1":
		return "Telegram DC1 US"
	case "tg_dc2":
		return "Telegram DC2 AMS"
	case "tg_dc3":
		return "Telegram DC3 US"
	case "tg_dc4":
		return "Telegram DC4 AMS"
	case "tg_dc5":
		return "Telegram DC5 SG"
	case "ru_vk_selectel":
		return "VK / Selectel RU"
	case "ru_rostelecom":
		return "Rostelecom RU"
	case "ru_ertelecom":
		return "ER-Telecom RU"
	default:
		return fallback
	}
}

var knownShortASN = map[int]string{
	13335:  "Cloudflare",
	15169:  "Google",
	1299:   "Arelion",
	3356:   "Lumen",
	174:    "Cogent",
	3257:   "GTT",
	2914:   "NTT",
	6939:   "HE",
	6453:   "Tata",
	6461:   "Zayo",
	9002:   "RETN",
	57304:  "RETN-RU",
	20764:  "Rascom",
	50952:  "DATAIX",
	12389:  "Rostelecom",
	8359:   "MTS",
	31133:  "MegaFon",
	3216:   "Beeline",
	9049:   "ER-Telecom",
	51570:  "ER-Telecom",
	20485:  "TTK",
	13238:  "Yandex",
	47764:  "VK",
	47541:  "VK",
	49505:  "Selectel",
	62041:  "Telegram",
	62014:  "Telegram",
	59930:  "Telegram",
	16509:  "AWS",
	20940:  "Akamai",
	54113:  "Fastly",
	8075:   "Microsoft",
	32590:  "Valve",
	32934:  "Meta",
	714:    "Apple",
	399358: "Anthropic",
	24940:  "Hetzner",
	16276:  "OVH",
	14061:  "DigitalOcean",
}

func cleanOrgName(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, " - "); idx > 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return truncVis(s, 24)
}

func compactASNChain(steps []model.ASNStep, originASN int) string {
	if len(steps) == 0 {
		return "-"
	}
	// Omit the server's own origin ASN at hop 0 when there are downstream hops
	filtered := steps
	if len(steps) > 1 && originASN > 0 && steps[0].ASN == originASN {
		filtered = steps[1:]
	}
	var parts []string
	for i, st := range filtered {
		label, known := knownShortASN[st.ASN]
		if !known {
			label = cleanOrgName(st.Name)
			label = strings.TrimSuffix(label, "-AS")
			label = truncVis(label, 10)
		}
		var tok string
		if i == len(filtered)-1 {
			if label != "" {
				tok = fmt.Sprintf("%s(AS%d)", label, st.ASN)
			} else {
				tok = fmt.Sprintf("AS%d", st.ASN)
			}
		} else {
			if label != "" {
				tok = label
			} else {
				tok = fmt.Sprintf("AS%d", st.ASN)
			}
		}
		if len(parts) == 0 || parts[len(parts)-1] != tok {
			parts = append(parts, tok)
		}
	}
	return strings.Join(parts, " -> ")
}

func wrapASNChain(chain string, width int) []string {
	if utf8.RuneCountInString(chain) <= width {
		return []string{chain}
	}
	hops := strings.Split(chain, " -> ")
	var lines []string
	cur := ""
	for _, h := range hops {
		if cur == "" {
			cur = truncVis(h, width)
			continue
		}
		cand := cur + " -> " + h
		if utf8.RuneCountInString(cand) <= width {
			cur = cand
		} else {
			lines = append(lines, cur)
			cur = "-> " + truncVis(h, width-3)
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func renderDNSPing(w io.Writer, list []model.DNSResult, skipOfflineV6 bool, pal palette, en bool) {
	hdr := "Пинг популярных DNS-серверов"
	if en {
		hdr = "Popular DNS Resolvers Latency"
	}
	if skipOfflineV6 {
		if en {
			hdr += " (IPv4 · IPv6 offline)"
		} else {
			hdr += " (IPv4 · IPv6 оффлайн)"
		}
	}
	_, _ = fmt.Fprintln(w, boxTop(hdr, pal))

	// Columns (72 inner runes):
	// Resolver(13) + " " + St(2) + " " + Address(20) + " " + Min(7) + " " + Avg(7) + " " + Jit(6) + " " + Loss(4) + " " + DoT(6) = 72
	th := cellLeft("Resolver", 13) + " " +
		cellLeft("St", 2) + " " +
		cellLeft("Address", 20) + " " +
		cellRight("Min", 7) + " " +
		cellRight("Avg", 7) + " " +
		cellRight("Jit", 6) + " " +
		cellRight("Loss", 4) + " " +
		cellRight("DoT", 6)
	_, _ = fmt.Fprintln(w, boxRow(pal.dim(th), pal))

	for _, r := range list {
		if skipOfflineV6 && r.Family == "ipv6" && !r.Reachable {
			continue
		}
		stShort := "v4"
		if r.Family == "ipv6" {
			stShort = "v6"
		}
		name := strings.TrimSuffix(r.Name, " (RU)")
		if name == "System Resolver" {
			name = "System DNS"
		}
		if !r.Reachable {
			row := cellLeft(name, 13) + " " +
				cellLeft(stShort, 2) + " " +
				cellLeft(r.Address, 20) + " " +
				cellRight("-", 7) + " " +
				cellRight("-", 7) + " " +
				cellRight("-", 6) + " " +
				cellRight("100%", 4) + " " +
				padLeft(pal.red("down"), 6)
			_, _ = fmt.Fprintln(w, boxRow(row, pal))
			continue
		}
		dotTxt := "-"
		if r.TCPDoTMs > 0 {
			dotTxt = truncVis(fmt.Sprintf("%.0fms", r.TCPDoTMs), 6)
		}
		minTxt := truncVis(fmt.Sprintf("%.1fms", r.UDPMsMin), 7)
		avgTxt := fmt.Sprintf("%.1fms", r.UDPMsAvg)
		jitTxt := fmt.Sprintf("%.1fms", r.JitterMs)
		lossTxt := fmt.Sprintf("%.0f%%", r.LossPct)

		row := cellLeft(name, 13) + " " +
			cellLeft(stShort, 2) + " " +
			cellLeft(r.Address, 20) + " " +
			padLeft(pal.green(minTxt), 7) + " " +
			cellRight(avgTxt, 7) + " " +
			cellRight(jitTxt, 6) + " " +
			cellRight(lossTxt, 4) + " " +
			cellRight(dotTxt, 6)
		_, _ = fmt.Fprintln(w, boxRow(row, pal))
	}
	_, _ = fmt.Fprintln(w, boxBottom(pal))
}

func renderSpeedtest(w io.Writer, sp *model.SpeedReport, pal palette, en bool) {
	hdr := "Скорость канала · Европа и РФ (iperf3 + HTTPS:443)"
	if en {
		hdr = "Bandwidth · Europe & Russia (iperf3 + HTTPS:443)"
	}
	_, _ = fmt.Fprintln(w, boxTop(hdr, pal))

	// Columns (72 inner runes):
	// Node(19) + " " + Zn(3) + " " + Proto(6) + " " + Down(12) + " " + Up(12) + " " + RTT(7) + " " + Retr(7) = 72
	th := cellLeft("Node / Hub", 19) + " " +
		cellLeft("Zn", 3) + " " +
		cellLeft("Proto", 6) + " " +
		cellRight("Download", 12) + " " +
		cellRight("Upload", 12) + " " +
		cellRight("RTT", 7) + " " +
		cellRight("Retr", 7)
	_, _ = fmt.Fprintln(w, boxRow(pal.dim(th), pal))

	for _, n := range sp.Nodes {
		name := strings.TrimSuffix(n.Name, " (TLS)")
		if n.Status != "ok" {
			st := "busy"
			stCol := pal.yellow
			if n.Status == "failed" {
				st = "down"
				stCol = pal.red
			}
			row := cellLeft(name, 19) + " " +
				cellLeft(n.RegionGroup, 3) + " " +
				cellLeft(n.Protocol, 6) + " " +
				padLeft(stCol(st), 12) + " " +
				cellRight("-", 12) + " " +
				cellRight("-", 7) + " " +
				cellRight("-", 7)
			_, _ = fmt.Fprintln(w, boxRow(row, pal))
			continue
		}

		dl := fmt.Sprintf("%.1f Mbps", n.DownloadMbps)
		ulCol := pal.dim
		ul := "-"
		if n.UploadMbps > 0 {
			ul = fmt.Sprintf("%.1f Mbps", n.UploadMbps)
			ulCol = pal.cyan
		}
		rtt := "-"
		if n.RTTMs > 0 {
			rtt = fmt.Sprintf("%.1fms", n.RTTMs)
		}
		retr := formatCompactCount(n.Retransmits)

		row := cellLeft(name, 19) + " " +
			cellLeft(n.RegionGroup, 3) + " " +
			cellLeft(n.Protocol, 6) + " " +
			padLeft(pal.green(dl), 12) + " " +
			padLeft(ulCol(ul), 12) + " " +
			cellRight(rtt, 7) + " " +
			cellRight(retr, 7)
		_, _ = fmt.Fprintln(w, boxRow(row, pal))
	}

	if sp.Diagnostic != "" {
		_, _ = fmt.Fprintln(w, boxSub("", pal))
		for i, ln := range wrapVis("! "+sp.Diagnostic, innerWidth) {
			if i > 0 {
				ln = "  " + truncVis(ln, innerWidth-2)
			}
			_, _ = fmt.Fprintln(w, boxRow(pal.yellow(ln), pal))
		}
	}
	_, _ = fmt.Fprintln(w, boxBottom(pal))
}

func formatCompactCount(n int) string {
	if n >= 10000 {
		return fmt.Sprintf("%.1fk", float64(n)/1000.0)
	}
	return fmt.Sprintf("%d", n)
}

func renderSysInfo(w io.Writer, s *model.SysInfo, pal palette, en bool) {
	hdr := "Паспорт железа и виртуализации"
	if en {
		hdr = "Hardware & Virtualization Passport"
	}
	_, _ = fmt.Fprintln(w, boxTop(hdr, pal))

	const kw = 17
	cpuTxt := fmt.Sprintf("%s (%d vCPU", emptyDash(s.CPUModel), s.CPUCores)
	if s.CPUMHz > 0 {
		cpuTxt += fmt.Sprintf(" @ %.0f MHz", s.CPUMHz)
	}
	if s.CPUCache != "" {
		cpuTxt += ", " + s.CPUCache
	}
	cpuTxt += ")"

	aesTxt := "Disabled"
	aesCol := pal.red
	if s.AESHardware {
		aesTxt = "OK (" + strings.Join(s.CryptoFlags, ", ") + ")"
		aesCol = pal.green
	}

	upDur := (time.Duration(s.UptimeSec) * time.Second).Round(time.Minute)
	osTxt := fmt.Sprintf("%s · %s (%s) · up %s", s.Virtualization, s.OS, s.Kernel, upDur)
	memTxt := fmt.Sprintf("RAM %s (avail %s) · Swap %s · Disk %s (free %s)",
		humanBytes(s.RAMTotalBytes), humanBytes(s.RAMAvailBytes), humanBytes(s.SwapTotalBytes),
		humanBytes(s.DiskTotalBytes), humanBytes(s.DiskFreeBytes))

	if en {
		printLines(w, boxKV("CPU", cpuTxt, pal.bold, kw, pal))
		printLines(w, boxKV("Crypto ISA", aesTxt, aesCol, kw, pal))
		printLines(w, boxKV("Virt / OS", osTxt, nil, kw, pal))
		printLines(w, boxKV("RAM & Disk", memTxt, nil, kw, pal))
	} else {
		printLines(w, boxKV("Процессор", cpuTxt, pal.bold, kw, pal))
		printLines(w, boxKV("Криптофлаги", aesTxt, aesCol, kw, pal))
		printLines(w, boxKV("Вирт. / ОС", osTxt, nil, kw, pal))
		printLines(w, boxKV("Память и диск", memTxt, nil, kw, pal))
	}
	_, _ = fmt.Fprintln(w, boxBottom(pal))
}

func renderHWBench(w io.Writer, b *model.HWBench, pal palette, en bool) {
	hdr := "Бенчмарк железа · % ядра CPU, шифрование AEAD, ОЗУ и диск"
	if en {
		hdr = "Hardware Benchmark · CPU %, AEAD Crypto, RAM & Disk I/O"
	}
	_, _ = fmt.Fprintln(w, boxTop(hdr, pal))

	const kw = 17
	pctCol := pal.green
	if b.EstimatedCorePct < 80 || b.CPUStealPct >= 5 {
		pctCol = pal.yellow
	}
	if b.EstimatedCorePct < 50 || b.CPUStealPct >= 15 {
		pctCol = pal.red
	}

	cpuLine := fmt.Sprintf("1c: %.0f ev/s · all: %.0f ev/s (x%.2f) · steal %.1f%%",
		b.CPUSingleEventsSec, b.CPUMultiEventsSec, b.CPUScalingRatio, b.CPUStealPct)
	allocLine := fmt.Sprintf("~%d%% · %s [%s]", b.EstimatedCorePct, b.CPUAllocationGrade, b.ReferenceBaseline)
	aeadLine := fmt.Sprintf("AES-GCM %.2f / %.2f Gbps · ChaCha20 %.2f / %.2f Gbps",
		b.AES128GCMSingleGbps, b.AES128GCMMultiGbps, b.ChaCha20SingleGbps, b.ChaCha20MultiGbps)
	ramLine := fmt.Sprintf("Read %.0f MB/s · Write %.0f MB/s", b.RAMReadMBps, b.RAMWriteMBps)

	if en {
		printLines(w, boxKV("CPU Prime", cpuLine, nil, kw, pal))
		printLines(w, boxKV("Core Share", allocLine, pctCol, kw, pal))
		printLines(w, boxKV("AEAD Crypto", aeadLine, pal.cyan, kw, pal))
		printLines(w, boxKV("RAM Speed", ramLine, nil, kw, pal))
	} else {
		printLines(w, boxKV("Тест CPU", cpuLine, nil, kw, pal))
		printLines(w, boxKV("Доля ядра", allocLine, pctCol, kw, pal))
		printLines(w, boxKV("Шифрование AEAD", aeadLine, pal.cyan, kw, pal))
		printLines(w, boxKV("Скорость ОЗУ", ramLine, nil, kw, pal))
	}

	if b.DiskSkippedReason != "" {
		printLines(w, boxKV("Disk I/O", b.DiskSkippedReason, pal.yellow, kw, pal))
		_, _ = fmt.Fprintln(w, boxBottom(pal))
		return
	}
	if len(b.DiskBlocks) > 0 {
		_, _ = fmt.Fprintln(w, boxSub("Disk I/O ("+b.DiskMechanism+")", pal))
		// Columns (72 inner runes): Block(6) + " " + Mode(13) + " " + Read(25) + " " + Write(25) = 72
		th := cellLeft("Block", 6) + " " +
			cellLeft("Pattern", 13) + " " +
			cellRight("Read (IOPS)", 25) + " " +
			cellRight("Write (IOPS)", 25)
		_, _ = fmt.Fprintln(w, boxRow(pal.dim(th), pal))
		for _, d := range b.DiskBlocks {
			rCell := fmt.Sprintf("%.1f MB/s (%5.0f)", d.ReadMBps, d.ReadIOPS)
			wCell := fmt.Sprintf("%.1f MB/s (%5.0f)", d.WriteMBps, d.WriteIOPS)
			row := cellLeft(strings.ToUpper(d.BlockSize), 6) + " " +
				cellLeft(d.Mode, 13) + " " +
				padLeft(pal.green(rCell), 25) + " " +
				padLeft(pal.cyan(wCell), 25)
			_, _ = fmt.Fprintln(w, boxRow(row, pal))
		}
	}
	_, _ = fmt.Fprintln(w, boxBottom(pal))
}

func printLines(w io.Writer, lines []string) {
	for _, ln := range lines {
		_, _ = fmt.Fprintln(w, ln)
	}
}

func onOff(v bool) string {
	if v {
		return "on"
	}
	return "off"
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

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
