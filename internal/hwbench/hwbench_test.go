package hwbench

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
)

func TestEstimateCoreAllocation(t *testing.T) {
	base, label := LookupCPUBaseline("AMD EPYC 7763 64-Core Processor", "amd64")
	if base != 2250 || !strings.Contains(label, "Zen 3") {
		t.Fatalf("unexpected baseline: %.0f %s", base, label)
	}

	pctDed, gradeDed := EstimateCoreAllocation(2200, base, 0.96, 0.2, 0, 4, i18n.RU)
	if pctDed < 90 || !strings.Contains(gradeDed, "Честное") {
		t.Fatalf("expected dedicated grade, got %d%% %q", pctDed, gradeDed)
	}

	pctThrot, _ := EstimateCoreAllocation(2100, base, 0.90, 22.0, 80.0, 2, i18n.EN)
	if pctThrot > 45 {
		t.Fatalf("expected cgroup quota (80%% across 2 cores -> 40%% per core) + steal to cap allocation, got %d%%", pctThrot)
	}
}

func TestHWBenchZeroTraceDisk(t *testing.T) {
	tmpDir := t.TempDir()
	entriesBefore, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}

	fd, mech, _, err := OpenZeroTraceDiskFD(tmpDir)
	if err != nil {
		t.Fatalf("OpenZeroTraceDiskFD: %v", err)
	}
	entriesDuring, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("ReadDir during: %v", err)
	}
	if len(entriesDuring) != len(entriesBefore) {
		t.Fatalf("zero-trace disk violation (%s): directory entries appeared while FD open: %v", mech, entriesDuring)
	}
	_ = os.NewFile(uintptr(fd), "tmp").Close()

	res := Run(context.Background(), Options{
		Lang:      i18n.RU,
		CPUModel:  "AMD EPYC 7763",
		RAMAvail:  512 << 20,
		CPUDur:    80 * time.Millisecond,
		CryptoDur: 60 * time.Millisecond,
		DiskDur:   80 * time.Millisecond,
	})
	if res.CPUSingleEventsSec <= 0 || res.AES128GCMSingleGbps <= 0 || res.ChaCha20SingleGbps <= 0 {
		t.Fatalf("unexpected zero CPU/Crypto metrics: %+v", res)
	}
	if res.RAMReadMBps <= 0 || res.RAMWriteMBps <= 0 {
		t.Fatalf("unexpected zero RAM metrics: %+v", res)
	}
}
