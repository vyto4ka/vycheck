package hwbench

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
)

const primeLimit = 20000 // Matches `sysbench cpu --cpu-max-prime=20000`

var preventDCE atomic.Uint64

// Options configures hardware benchmark durations (shortened in unit tests).
type Options struct {
	Lang        i18n.Lang
	CPUModel    string
	RAMAvail    uint64
	CPUDur      time.Duration
	CryptoDur   time.Duration
	DiskDur     time.Duration
	SkipDisk    bool
	OnStep      func(label string)
}

// Run executes CPU compute + steal% + allocated core %, AEAD crypto (AES-GCM & ChaCha20), RAM, and zero-trace disk I/O.
func Run(ctx context.Context, opts Options) *model.HWBench {
	if opts.CPUDur <= 0 {
		opts.CPUDur = 3 * time.Second
	}
	if opts.CryptoDur <= 0 {
		opts.CryptoDur = 1200 * time.Millisecond
	}
	if opts.DiskDur <= 0 {
		opts.DiskDur = 2500 * time.Millisecond
	}

	res := &model.HWBench{
		CgroupQuotaPct: readCgroupCPUQuotaPct(),
	}

	// 1. Single-thread prime benchmark
	if opts.OnStep != nil {
		opts.OnStep("CPU 1-Core")
	}
	res.CPUSingleEventsSec = round1(runPrimeWorkers(ctx, 1, opts.CPUDur))

	// 2. Multi-thread prime benchmark + /proc/stat steal% measurement
	cores := runtime.NumCPU()
	if cores < 1 {
		cores = 1
	}
	if opts.OnStep != nil {
		opts.OnStep("CPU Multi-Core & Steal%")
	}
	statBefore := readProcStatCPU()
	res.CPUMultiEventsSec = round1(runPrimeWorkers(ctx, cores, opts.CPUDur))
	statAfter := readProcStatCPU()
	res.CPUStealPct = round2(calcStealPercent(statBefore, statAfter))

	if res.CPUSingleEventsSec > 0 {
		res.CPUScalingRatio = round2(res.CPUMultiEventsSec / (res.CPUSingleEventsSec * float64(cores)))
	}

	baseScore, baseLabel := LookupCPUBaseline(opts.CPUModel, runtime.GOARCH)
	res.ReferenceBaseline = baseLabel
	res.EstimatedCorePct, res.CPUAllocationGrade = EstimateCoreAllocation(
		res.CPUSingleEventsSec,
		baseScore,
		res.CPUScalingRatio,
		res.CPUStealPct,
		res.CgroupQuotaPct,
		cores,
		opts.Lang,
	)

	// 3. AEAD Crypto throughput (AES-128-GCM and ChaCha20-Poly1305 on 16 KiB buffers)
	if opts.OnStep != nil {
		opts.OnStep("AEAD Crypto (AES-GCM / ChaCha20)")
	}
	res.AES128GCMSingleGbps = round2(runAEADBench(ctx, newAES128GCM, 1, opts.CryptoDur))
	res.AES128GCMMultiGbps = round2(runAEADBench(ctx, newAES128GCM, cores, opts.CryptoDur))
	res.ChaCha20SingleGbps = round2(runAEADBench(ctx, newChaCha20, 1, opts.CryptoDur))
	res.ChaCha20MultiGbps = round2(runAEADBench(ctx, newChaCha20, cores, opts.CryptoDur))

	// 4. Memory bandwidth
	if opts.OnStep != nil {
		opts.OnStep("RAM Bandwidth")
	}
	res.RAMReadMBps, res.RAMWriteMBps = runRAMBench(ctx, opts.RAMAvail)

	// 5. Zero-trace Disk I/O (O_TMPFILE + O_DIRECT)
	if !opts.SkipDisk && ctx.Err() == nil {
		if opts.OnStep != nil {
			opts.OnStep("Disk I/O (Zero-Trace O_TMPFILE)")
		}
		runDiskBench(ctx, res, opts.DiskDur, opts.Lang)
	}
	return res
}

func runPrimeWorkers(ctx context.Context, threads int, dur time.Duration) float64 {
	rctx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()

	var events atomic.Uint64
	start := time.Now()
	var wg sync.WaitGroup
	for t := 0; t < threads; t++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var localEvents uint64
			var acc uint64
			for rctx.Err() == nil {
				acc += countPrimesUpTo(primeLimit)
				localEvents++
			}
			preventDCE.Add(acc)
			events.Add(localEvents)
		}()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		return 0
	}
	return float64(events.Load()) / elapsed
}

// countPrimesUpTo mirrors sysbench's trial-division CPU workload up to limit.
func countPrimesUpTo(limit uint32) uint64 {
	var count uint64
	for c := uint32(3); c <= limit; c++ {
		bound := uint32(math.Sqrt(float64(c)))
		prime := true
		for l := uint32(2); l <= bound; l++ {
			if c%l == 0 {
				prime = false
				break
			}
		}
		if prime {
			count++
		}
	}
	return count
}

func newAES128GCM() (cipher.AEAD, error) {
	var key [16]byte
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func newChaCha20() (cipher.AEAD, error) {
	var key [32]byte
	return chacha20poly1305.New(key[:])
}

func runAEADBench(ctx context.Context, factory func() (cipher.AEAD, error), threads int, dur time.Duration) float64 {
	rctx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()

	var totalBytes atomic.Uint64
	start := time.Now()
	var wg sync.WaitGroup
	const pktSize = 16384

	for t := 0; t < threads; t++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			aead, err := factory()
			if err != nil {
				return
			}
			nonce := make([]byte, aead.NonceSize())
			plain := make([]byte, pktSize)
			dst := make([]byte, 0, pktSize+aead.Overhead())
			var bytesProcessed uint64
			for rctx.Err() == nil {
				for i := 0; i < 64; i++ {
					res := aead.Seal(dst[:0], nonce, plain, nil)
					preventDCE.Add(uint64(res[0]))
					bytesProcessed += pktSize
				}
			}
			totalBytes.Add(bytesProcessed)
		}()
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		return 0
	}
	return (float64(totalBytes.Load()) * 8.0) / (elapsed * 1e9)
}

func runRAMBench(ctx context.Context, ramAvail uint64) (readMBps, writeMBps float64) {
	// Safe buffer size: 32 MiB default, shrunk on tiny VPS (<256 MiB available) so OOM never happens
	size := 32 << 20
	if ramAvail > 0 && ramAvail < 256<<20 {
		size = 8 << 20
	}
	words := size / 8
	buf := make([]uint64, words)

	// Sequential write
	wStart := time.Now()
	itersW := 0
	for time.Since(wStart) < 400*time.Millisecond && ctx.Err() == nil {
		val := uint64(itersW + 1)
		for i := range buf {
			buf[i] = val
		}
		itersW++
	}
	wDur := time.Since(wStart).Seconds()
	if wDur > 0 && itersW > 0 {
		writeMBps = round1((float64(itersW*size) / (1024 * 1024)) / wDur)
	}

	// Sequential read
	rStart := time.Now()
	itersR := 0
	var sum uint64
	for time.Since(rStart) < 400*time.Millisecond && ctx.Err() == nil {
		for i := range buf {
			sum += buf[i]
		}
		itersR++
	}
	preventDCE.Add(sum)
	rDur := time.Since(rStart).Seconds()
	if rDur > 0 && itersR > 0 {
		readMBps = round1((float64(itersR*size) / (1024 * 1024)) / rDur)
	}
	return readMBps, writeMBps
}

// LookupCPUBaseline returns expected 1-thread prime events/sec for a dedicated core of the CPU family.
func LookupCPUBaseline(modelName, arch string) (float64, string) {
	m := strings.ToLower(modelName)
	switch {
	case strings.Contains(m, "9950x") || strings.Contains(m, "9900x") || strings.Contains(m, "9700x") || strings.Contains(m, "epyc 9") && (strings.Contains(m, "54") || strings.Contains(m, "55") || strings.Contains(m, "45")):
		return 3100, "AMD Zen 5"
	case strings.Contains(m, "7950x") || strings.Contains(m, "7900") || strings.Contains(m, "7700") || strings.Contains(m, "epyc 9"):
		return 2650, "AMD Zen 4 (EPYC Genoa / Ryzen 7000)"
	case strings.Contains(m, "5950x") || strings.Contains(m, "5900x") || strings.Contains(m, "5800x") || strings.Contains(m, "epyc 7") && strings.HasSuffix(FieldsFirstMatch(m, "7"), "3"):
		return 2250, "AMD Zen 3 (EPYC Milan / Ryzen 5000)"
	case strings.Contains(m, "3950x") || strings.Contains(m, "3900x") || strings.Contains(m, "epyc 7"):
		return 1850, "AMD Zen 2 / EPYC Rome"
	case strings.Contains(m, "epyc"):
		return 2000, "AMD EPYC"
	case strings.Contains(m, "ryzen"):
		return 2350, "AMD Ryzen"
	case strings.Contains(m, "platinum 84") || strings.Contains(m, "platinum 85") || strings.Contains(m, "gold 64") || strings.Contains(m, "gold 65") || strings.Contains(m, "i9-13") || strings.Contains(m, "i9-14"):
		return 2400, "Intel Sapphire/Emerald Rapids / Raptor Lake"
	case strings.Contains(m, "platinum 83") || strings.Contains(m, "gold 63") || strings.Contains(m, "i9-12"):
		return 1950, "Intel Ice Lake / Alder Lake"
	case strings.Contains(m, "gold 61") || strings.Contains(m, "gold 62") || strings.Contains(m, "silver 4") || strings.Contains(m, "platinum 81") || strings.Contains(m, "platinum 82") || strings.Contains(m, "xeon(r) cpu @"):
		return 1500, "Intel Xeon Skylake / Cascade Lake"
	case strings.Contains(m, "e5-26") || strings.Contains(m, "v4") || strings.Contains(m, "v3"):
		return 1180, "Intel Xeon Broadwell / Haswell"
	case strings.Contains(m, "neoverse") || strings.Contains(m, "altra") || strings.Contains(m, "graviton"):
		return 2050, "ARM Neoverse / Ampere"
	case arch == "arm64":
		return 1900, "ARM64 Generic Server"
	default:
		return 1800, "x86_64 Generic Server"
	}
}

// FieldsFirstMatch finds the first token starting with prefix.
func FieldsFirstMatch(s, prefix string) string {
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(f, prefix) {
			return f
		}
	}
	return ""
}

// EstimateCoreAllocation computes approximate % of physical core delivered and a human-readable grade.
func EstimateCoreAllocation(singleEv, baseline, scaling, stealPct, cgroupPct float64, cores int, lang i18n.Lang) (int, string) {
	if baseline <= 0 {
		baseline = 1800
	}
	pct := (singleEv / baseline) * 100.0
	if cgroupPct > 0 {
		perCoreQuota := cgroupPct / float64(maxInt(cores, 1))
		if perCoreQuota < pct {
			pct = perCoreQuota
		}
	}
	if cores > 1 && scaling > 0 && scaling < 0.65 {
		pct *= (0.5 + 0.5*scaling)
	}
	if stealPct > 5 {
		pct *= (1.0 - math.Min(stealPct, 70.0)/150.0)
	}
	rounded := int(math.Round(pct))
	if rounded > 100 {
		rounded = 100
	}
	if rounded < 5 && singleEv > 0 {
		rounded = 5
	}

	if lang == i18n.EN {
		switch {
		case rounded >= 85 && stealPct < 5:
			return rounded, "Dedicated / Fair-share vCPU"
		case rounded >= 55 && stealPct < 12:
			return rounded, "Shared vCPU (moderate contention)"
		default:
			return rounded, "Throttled / Heavily oversold vCPU"
		}
	}
	switch {
	case rounded >= 85 && stealPct < 5:
		return rounded, "Честное ядро (Dedicated / Fair-share)"
	case rounded >= 55 && stealPct < 12:
		return rounded, "Разделяемый vCPU (умеренный шаринг)"
	default:
		return rounded, "Урезанный vCPU / сильный оверселл хоста"
	}
}

type procStatSample struct {
	total uint64
	steal uint64
}

func readProcStatCPU() procStatSample {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return procStatSample{}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)
			if len(fields) < 9 {
				return procStatSample{}
			}
			var tot, st uint64
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				tot += v
				if i == 8 { // 8th column after "cpu" is steal
					st = v
				}
			}
			return procStatSample{total: tot, steal: st}
		}
	}
	return procStatSample{}
}

func calcStealPercent(a, b procStatSample) float64 {
	if b.total <= a.total {
		return 0
	}
	dTot := b.total - a.total
	var dSteal uint64
	if b.steal > a.steal {
		dSteal = b.steal - a.steal
	}
	return (float64(dSteal) * 100.0) / float64(dTot)
}

func readCgroupCPUQuotaPct() float64 {
	// cgroup v2: /sys/fs/cgroup/cpu.max -> "50000 100000" or "max 100000"
	if b, err := os.ReadFile("/sys/fs/cgroup/cpu.max"); err == nil {
		f := strings.Fields(string(b))
		if len(f) == 2 && f[0] != "max" {
			q, err1 := strconv.ParseFloat(f[0], 64)
			p, err2 := strconv.ParseFloat(f[1], 64)
			if err1 == nil && err2 == nil && q > 0 && p > 0 {
				return round1((q / p) * 100.0)
			}
		}
	}
	// cgroup v1 fallback
	qStr, err1 := os.ReadFile("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
	pStr, err2 := os.ReadFile("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
	if err1 == nil && err2 == nil {
		q, e1 := strconv.ParseFloat(strings.TrimSpace(string(qStr)), 64)
		p, e2 := strconv.ParseFloat(strings.TrimSpace(string(pStr)), 64)
		if e1 == nil && e2 == nil && q > 0 && p > 0 {
			return round1((q / p) * 100.0)
		}
	}
	return 0
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
