package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
)

func buildFullSampleReport() *model.Report {
	mismatch := false
	return &model.Report{
		SchemaVersion: "1.0",
		Version:       "0.1.2",
		Mode:          model.ModeFull,
		Lang:          "ru",
		ExpectedCC:    "NL",
		StartedAt:     time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
		DurationMs:    12300,
		Findings: []model.Finding{
			{
				ID:       "GOOGLE_DB_DRIFT",
				Severity: model.SeverityWarn,
				Title:    "Расхождение БД Google и физического региона",
				Detail:   "Физически сервер во Франкфурте (DE), но внутренняя база Google определяет IP как RU из-за трафика пользователей.",
			},
		},
		KernelNet: &model.KernelAudit{
			CongestionControl: "cubic",
			DefaultQdisc:      "fq_codel",
			BBREnabled:        false,
			FQEnabled:         false,
			RmemMax:           212992,
			WmemMax:           212992,
			PrimaryIface:      "eth0",
			MTU:               1500,
			IPv4Forwarding:    true,
			IPv6Forwarding:    false,
			Port25Outbound:    "blocked",
			BBRCommandHint:    `echo -e "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf && sysctl -p`,
		},
		IPv4: &model.StackReport{
			Family: "ipv4",
			Online: true,
			Identity: model.IdentityInfo{
				IP:        "203.0.113.77",
				MaskedIP:  "203.0.113.*",
				PTR:       "static.77.113.0.203.clients.example.net",
				ASN:       209693,
				ASName:    "OC-NETWORK - ~",
				ASCountry: "EE",
				BGPPrefix: "203.0.113.0/24",
			},
			GoogleGeo: model.GoogleGeoReport{
				PrimaryCountry: "RU",
				SubRegion:      "Moscow",
				GGCIATA:        "FRA",
				GGCCountry:     "DE",
				GGCCity:        "Frankfurt",
				DriftDetected:  true,
				DriftFrom:      "DE",
				DriftTo:        "RU",
				DriftNote:      "Google DB Drift (DE -> RU): физический кэш во Франкфурте, локаль Google смещена в RU",
				Signals: []model.GoogleSignal{
					{ID: "google_core", Country: "RU"},
					{ID: "google_search", Country: "RU"},
					{ID: "google_play", Country: "DE"},
					{ID: "youtube_gl", Country: "RU"},
					{ID: "google_ggc", Country: "DE"},
				},
			},
			Geo: model.GeoConsensusReport{
				Country:         "DE",
				TotalAnswered:   14,
				AgreeCount:      13,
				AgreementPct:    92,
				MatchesExpected: &mismatch,
				Entries: []model.GeoEntry{
					{ID: "ripe_rdap", Name: "RIPE RDAP", Country: "DE"},
					{ID: "maxmind", Name: "MaxMind", Country: "DE"},
					{ID: "ipinfo", Name: "IPinfo", Country: "DE"},
					{ID: "cloudflare", Name: "Cloudflare", Country: "DE"},
					{ID: "ipregistry", Name: "ipregistry", Country: "DE"},
					{ID: "ipapi_is", Name: "ipapi.is", Country: "NL"},
					{ID: "2ip", Name: "2ip.io", Country: ""},
				},
			},
			Reputation: &model.ReputationReport{
				SpaceType: "ISP / Residential (Double ISP)",
				DoubleISP: true,
				RiskScore: 14,
				RiskLevel: "low",
				Flags:     []string{"datacenter_subnet", "shared_nat"},
				Sources: []model.RiskSource{
					{Name: "ipapi.is", Score: 12},
					{Name: "proxycheck", Score: 16},
					{Name: "ipinfo", Score: -1, Type: "hosting"},
				},
				DNSBL: &model.DNSBLSummary{
					Checked: 8,
					Clean:   8,
					Listed:  0,
				},
			},
			RUAccess: &model.RUAccessReport{
				SSHPort:       22,
				SSHPortSource: "ssh_env",
				LocalSSHOpen:  true,
				SSHBanner:     "OpenSSH_9.6p1",
				Verdict:       "ok",
				Summary:       "Доступен из РФ: 4/4 провайдеров и ДЦ подключились к SSH :22",
				EUControlOK:   true,
				RUTotal:       4,
				RUOpen:        4,
				SubnetStatus:  "203.0.113.0/24: open (4/4 RU)",
				Cheburcheck: model.CheburcheckSummary{
					Reachable:       true,
					Blocked:         false,
					Complaints30d:   1,
					ScannerVerdicts: []string{"Moscow/MTS:ok"},
				},
				Probes: []model.RUProbeNode{
					{Source: "check-host", Role: "eu_ctrl", City: "Frankfurt DE", Network: "Check-Host EU", State: "open", RTTMs: 4.5},
					{Source: "globalping", Role: "ru_isp", City: "Moscow", Network: "National Cable Net", ASN: 42610, State: "open", RTTMs: 41.2},
					{Source: "globalping", Role: "ru_isp", City: "Novosibirsk", Network: "MTS", ASN: 8359, State: "open", RTTMs: 88.7},
					{Source: "check-host", Role: "ru_dc", City: "St. Petersburg", Network: "Check-Host SPB #1", ASN: 207713, State: "open", RTTMs: 33.4},
				},
			},
			Services: []model.ServiceResult{
				{ID: "google_captcha", Name: "Google Search Captcha", State: model.ServiceAvailable},
				{ID: "netflix", Name: "Netflix", State: model.ServiceAvailable, Region: "DE", Detail: "Full catalogue"},
				{ID: "youtube_premium", Name: "YouTube Premium", State: model.ServiceRestricted, Region: "RU"},
				{ID: "chatgpt_web", Name: "ChatGPT Web", State: model.ServiceChallenged},
				{ID: "claude", Name: "Claude", State: model.ServiceBlocked, Region: "RU"},
			},
			MTR: &model.MTRSummaryReport{
				Method:         "tcp443",
				Score:          86,
				FloorMs:        1.8,
				CapabilityHint: "Raw ICMP недоступен без CAP_NET_RAW, использован TCP/443.",
				Targets: []model.MTRTargetReport{
					{
						ID:      "cloudflare",
						Name:    "Cloudflare Anycast",
						Verdict: "direct",
						RTTMs:   1.9,
						LossPct: 0,
						ASNPath: []model.ASNStep{
							{ASN: 209693, Name: "OC-NETWORK - ~", Country: "EE"},
							{ASN: 13335, Name: "CLOUDFLARENET - Cloudflare, Inc.", Country: "US"},
						},
						Hops: []model.MTRHop{
							{TTL: 1, Address: "203.0.113.1", Responded: true, BestMs: 0.4, ASN: 209693, ASName: "OC-NETWORK - ~", ASCountry: "EE"},
							{TTL: 2, Address: "1.1.1.1", Responded: true, BestMs: 1.9, ASN: 13335, ASName: "CLOUDFLARENET - Cloudflare", ASCountry: "US"},
						},
					},
					{
						ID:      "ru_rostelecom",
						Name:    "Rostelecom RU",
						Verdict: "transit",
						RTTMs:   44.5,
						LossPct: 0,
						ASNPath: []model.ASNStep{
							{ASN: 209693, Name: "OC-NETWORK - ~", Country: "EE"},
							{ASN: 1299, Name: "TWELVE99 - Arelion Sweden AB", Country: "SE"},
							{ASN: 9002, Name: "RETN-AS - RETN Limited", Country: "GB"},
							{ASN: 12389, Name: "ROSTELECOM-AS", Country: "RU"},
						},
					},
				},
			},
		},
		IPv6: &model.StackReport{
			Family: "ipv6",
			Online: false,
		},
		DNSPing: []model.DNSResult{
			{Name: "Cloudflare", Family: "ipv4", Address: "1.1.1.1", Reachable: true, UDPMsMin: 1.1, UDPMsAvg: 1.3, JitterMs: 0.2, LossPct: 0, TCPDoTMs: 4},
			{Name: "Yandex DNS (RU)", Family: "ipv4", Address: "77.88.8.8", Reachable: true, UDPMsMin: 18.4, UDPMsAvg: 19.2, JitterMs: 0.6, LossPct: 0, TCPDoTMs: 39},
			{Name: "Cloudflare", Family: "ipv6", Address: "2606:4700:4700::1111", Reachable: false},
		},
		Speedtest: &model.SpeedReport{
			Nodes: []model.SpeedNodeResult{
				{Name: " Amsterdam NL · WorldStream", RegionGroup: "EU", Protocol: "iperf3", Status: "ok", DownloadMbps: 942.5, UploadMbps: 918.3, RTTMs: 12.4, Retransmits: 65848},
				{Name: "Cloudflare Edge (TLS)", RegionGroup: "EU", Protocol: "https", Status: "ok", DownloadMbps: 615.2, UploadMbps: 0, RTTMs: 2.1, Retransmits: 14},
				{Name: "Moscow RU · BusyHub", RegionGroup: "RU", Protocol: "iperf3", Status: "busy"},
			},
			Diagnostic: "Высокое число TCP-ретрансмитов на дальних узлах при тестировании полосы.",
		},
		SysInfo: &model.SysInfo{
			CPUModel:       "AMD EPYC 7763 64-Core Processor",
			CPUCores:       4,
			CPUMHz:         2450,
			CPUCache:       "512 KB",
			AESHardware:    true,
			CryptoFlags:    []string{"aes", "avx2", "pclmulqdq"},
			Virtualization: "KVM",
			OS:             "Debian GNU/Linux 12",
			Kernel:         "6.1.0-28-amd64",
			UptimeSec:      864000,
			RAMTotalBytes:  8 * 1024 * 1024 * 1024,
			RAMAvailBytes:  6 * 1024 * 1024 * 1024,
			SwapTotalBytes: 1024 * 1024 * 1024,
			DiskTotalBytes: 80 * 1024 * 1024 * 1024,
			DiskFreeBytes:  62 * 1024 * 1024 * 1024,
		},
		HWBench: &model.HWBench{
			CPUSingleEventsSec:  2200,
			CPUMultiEventsSec:   8500,
			CPUScalingRatio:     3.86,
			CPUStealPct:         0.3,
			EstimatedCorePct:    98,
			CPUAllocationGrade:  "Честное выделенное ядро",
			ReferenceBaseline:   "AMD Zen 3",
			AES128GCMSingleGbps: 14.5,
			AES128GCMMultiGbps:  52.1,
			ChaCha20SingleGbps:  6.2,
			ChaCha20MultiGbps:   23.4,
			RAMReadMBps:         19500,
			RAMWriteMBps:        14200,
			DiskMechanism:       "O_TMPFILE+O_DIRECT",
			DiskBlocks: []model.DiskBlockResult{
				{BlockSize: "4k", Mode: "rand_rw", ReadMBps: 92.4, ReadIOPS: 23654, WriteMBps: 88.1, WriteIOPS: 22553},
				{BlockSize: "1m", Mode: "seq_rw", ReadMBps: 1840.0, ReadIOPS: 1840, WriteMBps: 1620.5, WriteIOPS: 1620},
			},
		},
	}
}

func TestWriteTerminalMaskAndGoogleDrift(t *testing.T) {
	rep := buildFullSampleReport()

	var buf bytes.Buffer
	WriteTerminal(&buf, rep, Options{
		Lang:   i18n.RU,
		Color:  false,
		MaskIP: true,
	})
	out := buf.String()

	if strings.Contains(out, "203.0.113.77") || strings.Contains(out, "static.77.113.0.203") {
		t.Fatalf("unmasked IP or PTR leaked despite MaskIP=true:\n%s", out)
	}
	if !strings.Contains(out, "203.0.113.*") {
		t.Fatalf("expected masked IP 203.0.113.* in output:\n%s", out)
	}
	if !strings.Contains(out, "static.*.113.0.203.clients.example.net") {
		t.Fatalf("expected masked PTR in output:\n%s", out)
	}
	if !strings.Contains(out, "Google DB Drift (DE -> RU)") {
		t.Fatalf("expected Google DB Drift notice in output:\n%s", out)
	}
	if !strings.Contains(out, "~98%") {
		t.Fatalf("expected CPU core share in output:\n%s", out)
	}
	if !strings.Contains(out, "65.8k") {
		t.Fatalf("expected compact retransmit count 65.8k in output:\n%s", out)
	}
	if strings.Contains(out, "2606:4700:4700::1111") {
		t.Fatalf("expected unreachable IPv6 DNS rows to be collapsed when IPv6 stack is offline:\n%s", out)
	}
	if strings.Contains(out, "TWELVE99") {
		t.Fatalf("expected verbose Cymru handle TWELVE99 to be shortened to Arelion:\n%s", out)
	}

	var jsonBuf bytes.Buffer
	if err := WriteJSON(&jsonBuf, rep); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if !strings.Contains(jsonBuf.String(), `"drift_detected": true`) {
		t.Fatalf("expected drift_detected in JSON")
	}
}

func TestTUIBoxStrict76ColumnAlignment(t *testing.T) {
	rep := buildFullSampleReport()

	cases := []struct {
		name   string
		lang   i18n.Lang
		color  bool
		detail bool
	}{
		{name: "ru_plain", lang: i18n.RU, color: false, detail: false},
		{name: "ru_color_detail", lang: i18n.RU, color: true, detail: true},
		{name: "en_plain", lang: i18n.EN, color: false, detail: false},
		{name: "en_color_detail", lang: i18n.EN, color: true, detail: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			WriteTerminal(&buf, rep, Options{
				Lang:   tc.lang,
				Color:  tc.color,
				MaskIP: true,
				Detail: tc.detail,
			})
			lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
			if len(lines) < 20 {
				t.Fatalf("unexpectedly short output (%d lines)", len(lines))
			}

			for idx, rawLine := range lines {
				plain := stripANSI(rawLine)
				vl := visLen(rawLine)

				// Last line is the compact footer note outside the box
				if idx == len(lines)-1 {
					if vl > BoxWidth {
						t.Fatalf("footer line %d exceeds BoxWidth (%d > %d): %q", idx+1, vl, BoxWidth, plain)
					}
					continue
				}

				if vl != BoxWidth {
					t.Fatalf("line %d visible width = %d, want exact BoxWidth=%d:\nplain: %q\nraw:   %q",
						idx+1, vl, BoxWidth, plain, rawLine)
				}
				if !strings.HasPrefix(plain, "╭") &&
					!strings.HasPrefix(plain, "├") &&
					!strings.HasPrefix(plain, "│") &&
					!strings.HasPrefix(plain, "╰") {
					t.Fatalf("line %d missing TUI left frame border: %q", idx+1, plain)
				}
				if !strings.HasSuffix(plain, "╮") &&
					!strings.HasSuffix(plain, "┤") &&
					!strings.HasSuffix(plain, "│") &&
					!strings.HasSuffix(plain, "╯") {
					t.Fatalf("line %d missing TUI right frame border: %q", idx+1, plain)
				}
			}
		})
	}
}
