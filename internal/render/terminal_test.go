package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
)

func TestWriteTerminalMaskAndGoogleDrift(t *testing.T) {
	rep := &model.Report{
		SchemaVersion: "1.0",
		Version:       "0.1.0",
		Mode:          model.ModeFull,
		Lang:          "ru",
		StartedAt:     time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
		DurationMs:    12300,
		KernelNet: &model.KernelAudit{
			CongestionControl: "cubic",
			DefaultQdisc:      "fq_codel",
			BBREnabled:        false,
			FQEnabled:         false,
			RmemMax:           212992,
			WmemMax:           212992,
			BBRCommandHint:    "sysctl -p",
		},
		IPv4: &model.StackReport{
			Family: "ipv4",
			Online: true,
			Identity: model.IdentityInfo{
				IP:       "203.0.113.77",
				MaskedIP: "203.0.*.*",
				ASN:      24940,
				ASName:   "HETZNER",
			},
			GoogleGeo: model.GoogleGeoReport{
				PrimaryCountry: "RU",
				GGCIATA:        "FRA",
				GGCCountry:     "DE",
				GGCCity:        "Frankfurt",
				DriftDetected:  true,
				DriftFrom:      "DE",
				DriftTo:        "RU",
				DriftNote:      "Google DB Drift (DE -> RU)",
			},
			Geo: model.GeoConsensusReport{
				Country:       "DE",
				TotalAnswered: 14,
				AgreeCount:    13,
				AgreementPct:  92,
			},
		},
		HWBench: &model.HWBench{
			CPUSingleEventsSec:  2200,
			CPUMultiEventsSec:   8500,
			CPUScalingRatio:     0.97,
			CPUStealPct:         0.3,
			EstimatedCorePct:    98,
			CPUAllocationGrade:  "Честное ядро",
			ReferenceBaseline:   "AMD Zen 3",
			AES128GCMSingleGbps: 14.5,
			AES128GCMMultiGbps:  52.1,
			ChaCha20SingleGbps:  6.2,
			ChaCha20MultiGbps:   23.4,
			RAMReadMBps:         19500,
			RAMWriteMBps:        14200,
			DiskMechanism:       "O_TMPFILE+O_DIRECT",
		},
	}

	var buf bytes.Buffer
	WriteTerminal(&buf, rep, Options{
		Lang:   i18n.RU,
		Color:  false,
		MaskIP: true,
	})
	out := buf.String()

	if strings.Contains(out, "203.0.113.77") {
		t.Fatalf("unmasked IP leaked despite MaskIP=true:\n%s", out)
	}
	if !strings.Contains(out, "203.0.*.*") {
		t.Fatalf("expected masked IP 203.0.*.* in output:\n%s", out)
	}
	if !strings.Contains(out, "Google DB Drift (DE -> RU)") {
		t.Fatalf("expected Google DB Drift notice in output:\n%s", out)
	}
	if !strings.Contains(out, "~98%") {
		t.Fatalf("expected CPU core share in output:\n%s", out)
	}

	var jsonBuf bytes.Buffer
	if err := WriteJSON(&jsonBuf, rep); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if !strings.Contains(jsonBuf.String(), `"drift_detected": true`) {
		t.Fatalf("expected drift_detected in JSON")
	}
}
