package runner

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/vyto4ka/vycheck/internal/access"
	"github.com/vyto4ka/vycheck/internal/detect"
	"github.com/vyto4ka/vycheck/internal/dnsping"
	"github.com/vyto4ka/vycheck/internal/geo"
	"github.com/vyto4ka/vycheck/internal/hwbench"
	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
	"github.com/vyto4ka/vycheck/internal/mtr"
	"github.com/vyto4ka/vycheck/internal/netx"
	"github.com/vyto4ka/vycheck/internal/reputation"
	"github.com/vyto4ka/vycheck/internal/rucheck"
	"github.com/vyto4ka/vycheck/internal/speedtest"
	"github.com/vyto4ka/vycheck/internal/sysinfo"
	"github.com/vyto4ka/vycheck/internal/version"
)

// Config holds runtime parameters for a complete vycheck session.
type Config struct {
	Mode             model.Mode
	Lang             i18n.Lang
	IPv4             bool
	IPv6             bool
	Interface        string
	ExpectCC         string
	MaskIP           bool
	SSHPort          int
	CheburcheckToken string
	Timeout          time.Duration
	ProgressTo       io.Writer // nil suppresses progress updates
}

// Run executes the requested mode (min, med, or full) and returns the structured Report.
func Run(ctx context.Context, cfg Config) (*model.Report, error) {
	started := time.Now()
	stack, err := netx.New(netx.Options{
		Interface: cfg.Interface,
		Timeout:   cfg.Timeout,
	})
	if err != nil {
		return nil, err
	}

	progress := func(msgRU, msgEN string) {
		if cfg.ProgressTo == nil {
			return
		}
		txt := msgRU
		if cfg.Lang == i18n.EN {
			txt = msgEN
		}
		_, _ = fmt.Fprintf(cfg.ProgressTo, "\r\033[2K-> %s...", txt)
	}
	clearProgress := func() {
		if cfg.ProgressTo != nil {
			_, _ = fmt.Fprint(cfg.ProgressTo, "\r\033[2K")
		}
	}
	defer clearProgress()

	rep := &model.Report{
		SchemaVersion: "1.0",
		Version:       version.Version,
		Mode:          cfg.Mode,
		Lang:          string(cfg.Lang),
		StartedAt:     started,
		ExpectedCC:    i18n.NormalizeCountry(cfg.ExpectCC),
		Interface:     cfg.Interface,
	}

	isMedOrFull := cfg.Mode == model.ModeMed || cfg.Mode == model.ModeFull

	// Phase 1: Tamper detection + Kernel network audit + dual-stack IPv4/IPv6 + DNS ping
	progress("Проверка IP, внутренней БД Google, GeoIP, сервисов, DNS и маршрутов ASN",
		"Checking exit IP, Google Geo DB, GeoIP, services, DNS & ASN paths")

	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		rep.Findings = detect.RunFindings(ctx, stack, detect.Options{
			Lang:    cfg.Lang,
			Timeout: 3 * time.Second,
		})
	}()

	if isMedOrFull {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep.KernelNet = detect.AuditKernel(ctx, stack, detect.Options{
				Lang:      cfg.Lang,
				ProbePort: true,
			})
		}()
	}

	if cfg.IPv4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep.IPv4 = runStack(ctx, stack, netx.V4, cfg, isMedOrFull)
		}()
	}

	if cfg.IPv6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep.IPv6 = runStack(ctx, stack, netx.V6, cfg, isMedOrFull)
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		rounds := 4
		if isMedOrFull {
			rounds = 5
		}
		rep.DNSPing = dnsping.Run(ctx, stack, cfg.IPv4, cfg.IPv6, rounds, nil)
	}()

	wg.Wait()

	// Surface confirmed inbound SSH block from RF or Cheburcheck blocklist hit in top-level Findings
	for _, st := range []*model.StackReport{rep.IPv4, rep.IPv6} {
		if st == nil || st.RUAccess == nil {
			continue
		}
		if st.RUAccess.Verdict == "blocked_ru" {
			title := fmt.Sprintf("Входящий SSH (%s :%d) недоступен из сетей РФ", strings.ToUpper(st.Family), st.RUAccess.SSHPort)
			if cfg.Lang == i18n.EN {
				title = fmt.Sprintf("Inbound SSH (%s :%d) blocked from RF networks", strings.ToUpper(st.Family), st.RUAccess.SSHPort)
			}
			rep.Findings = append(rep.Findings, model.Finding{
				ID:       "RU_SSH_BLOCKED_" + strings.ToUpper(st.Family),
				Severity: model.SeverityAlert,
				Title:    title,
				Detail:   st.RUAccess.Summary,
			})
		} else if st.RUAccess.Cheburcheck.Blocked && !st.RUAccess.Cheburcheck.Whitelisted {
			title := fmt.Sprintf("Адрес %s найден в списках Cheburcheck.ru", strings.ToUpper(st.Family))
			detail := "IP или подсеть присутствуют в реестре ограничений / заблокированных CDN."
			if cfg.Lang == i18n.EN {
				title = fmt.Sprintf("%s address listed in Cheburcheck.ru", strings.ToUpper(st.Family))
				detail = "IP or subnet appears in RKN / restricted CDN blocklists."
			}
			rep.Findings = append(rep.Findings, model.Finding{
				ID:       "CHEBURCHECK_LISTED_" + strings.ToUpper(st.Family),
				Severity: model.SeverityWarn,
				Title:    title,
				Detail:   detail,
			})
		}
	}

	// Phase 2: Bandwidth speedtests to EU & RU hubs (med and full modes; run sequentially after MTR/DNS so latency isn't polluted!)
	if isMedOrFull && ctx.Err() == nil {
		fam := netx.V4
		if !cfg.IPv4 || (rep.IPv4 != nil && !rep.IPv4.Online && rep.IPv6 != nil && rep.IPv6.Online) {
			fam = netx.V6
		}
		bbrOn := rep.KernelNet != nil && rep.KernelNet.BBREnabled && rep.KernelNet.FQEnabled
		rep.Speedtest = speedtest.Run(ctx, stack, speedtest.Options{
			Family:       fam,
			Lang:         cfg.Lang,
			Duration:     3200 * time.Millisecond,
			Streams:      4,
			BBRAlreadyOn: bbrOn,
			OnStep: func(label string) {
				progress("Замер скорости канала: "+label, "Measuring bandwidth: "+label)
			},
		})
	}

	// Phase 3: Hardware passport + CPU / Crypto / RAM / Zero-trace Disk benchmark (full mode only)
	if cfg.Mode == model.ModeFull && ctx.Err() == nil {
		progress("Сбор паспорта железа и тест ресурсов сервера", "Collecting hardware passport & running benchmarks")
		rep.SysInfo = sysinfo.Collect()
		var cpuModel string
		var ramAvail uint64
		if rep.SysInfo != nil {
			cpuModel = rep.SysInfo.CPUModel
			ramAvail = rep.SysInfo.RAMAvailBytes
		}
		rep.HWBench = hwbench.Run(ctx, hwbench.Options{
			Lang:     cfg.Lang,
			CPUModel: cpuModel,
			RAMAvail: ramAvail,
			OnStep: func(label string) {
				progress("Тест железа: "+label, "Hardware benchmark: "+label)
			},
		})
	}

	clearProgress()
	rep.DurationMs = time.Since(started).Milliseconds()
	return rep, nil
}

func runStack(ctx context.Context, stack *netx.Stack, f netx.Family, cfg Config, deep bool) *model.StackReport {
	sr := &model.StackReport{
		Family: f.String(),
	}
	pubIP, ok := geo.DiscoverPublicIP(ctx, stack, f)
	if !ok {
		sr.Online = false
		return sr
	}
	sr.Online = true

	var wg sync.WaitGroup
	wg.Add(6)

	go func() {
		defer wg.Done()
		sr.Identity = geo.BuildIdentity(ctx, stack, f, pubIP, cfg.MaskIP)
	}()

	go func() {
		defer wg.Done()
		sr.GoogleGeo = geo.CheckGoogleGeo(ctx, stack, f, geo.DefaultGoogleEndpoints())
	}()

	go func() {
		defer wg.Done()
		sr.Geo = geo.CheckGeoConsensus(ctx, stack, f, pubIP, cfg.ExpectCC, nil)
	}()

	go func() {
		defer wg.Done()
		sr.Reputation = reputation.Check(ctx, stack, f, pubIP, reputation.Options{
			Deep: deep,
		})
	}()

	go func() {
		defer wg.Done()
		sr.RUAccess = rucheck.Run(ctx, stack, f, pubIP.String(), rucheck.Options{
			Lang:             cfg.Lang,
			Deep:             deep,
			SSHPort:          cfg.SSHPort,
			CheburcheckToken: cfg.CheburcheckToken,
		})
	}()

	go func() {
		defer wg.Done()
		sr.Services = access.RunAll(ctx, stack, f, nil)
	}()

	// MTR runs concurrently with HTTP Geo/Service probes (light paced ICMP packets)
	wg.Add(1)
	go func() {
		defer wg.Done()
		sr.MTR = mtr.Run(ctx, stack, f, mtr.Options{
			Minimal: !deep,
			Lang:    cfg.Lang,
		})
	}()

	wg.Wait()

	// Cross-check Google internal DB against GeoIP consensus / expected country for Drift diagnosis
	geo.EvaluateGoogleDrift(&sr.GoogleGeo, sr.Geo.Country, cfg.ExpectCC, cfg.Lang)
	return sr
}
