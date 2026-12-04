//go:build linux

package sysinfo

import (
	"os"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vyto4ka/vycheck/internal/model"
)

// Collect reads read-only Linux hardware, virtualization, memory, and disk passport data.
func Collect() *model.SysInfo {
	info := &model.SysInfo{
		CPUCores: runtime.NumCPU(),
		Arch:     runtime.GOARCH,
		OS:       readOSRelease(),
		Kernel:   readKernelRelease(),
		LoadAvg:  readLoadAvg(),
		UptimeSec: readUptimeSec(),
	}

	parseCPUInfo(info)
	parseMemInfo(info)
	info.Virtualization = detectVirtualization()
	populateDiskUsage(info)
	return info
}

func parseCPUInfo(info *model.SysInfo) {
	raw, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return
	}
	flagSeen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "model name", "cpu model", "processor":
			if info.CPUModel == "" && val != "" && !isDigitsOnly(val) {
				info.CPUModel = val
			}
		case "cpu mhz":
			if info.CPUMHz == 0 {
				if f, err := strconv.ParseFloat(val, 64); err == nil {
					info.CPUMHz = f
				}
			}
		case "cache size":
			if info.CPUCache == "" {
				info.CPUCache = val
			}
		case "flags", "features":
			for _, fl := range strings.Fields(strings.ToLower(val)) {
				flagSeen[fl] = true
			}
		}
	}

	for _, want := range []string{"aes", "vaes", "pclmulqdq", "pmull", "avx2", "avx512f", "sha_ni", "sha2"} {
		if flagSeen[want] {
			info.CryptoFlags = append(info.CryptoFlags, want)
		}
	}
	info.AESHardware = flagSeen["aes"]
	info.AVX2 = flagSeen["avx2"]
	info.PMULL = flagSeen["pclmulqdq"] || flagSeen["pmull"]
}

func parseMemInfo(info *model.SysInfo) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	var swapFree uint64
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		valKB, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		bytesVal := valKB * 1024
		switch strings.TrimSuffix(fields[0], ":") {
		case "MemTotal":
			info.RAMTotalBytes = bytesVal
		case "MemAvailable":
			info.RAMAvailBytes = bytesVal
		case "SwapTotal":
			info.SwapTotalBytes = bytesVal
		case "SwapFree":
			swapFree = bytesVal
		}
	}
	if info.SwapTotalBytes >= swapFree {
		info.SwapUsedBytes = info.SwapTotalBytes - swapFree
	}
}

func detectVirtualization() string {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "Docker"
	}
	if c := readTrim("/run/systemd/container"); c != "" {
		return strings.ToUpper(c)
	}
	if _, err := os.Stat("/proc/vz"); err == nil {
		if _, err2 := os.Stat("/proc/bc"); err2 != nil {
			return "OpenVZ"
		}
	}
	prod := strings.ToLower(readTrim("/sys/class/dmi/id/product_name"))
	vendor := strings.ToLower(readTrim("/sys/class/dmi/id/sys_vendor"))
	bios := strings.ToLower(readTrim("/sys/class/dmi/id/bios_vendor"))
	combined := prod + " " + vendor + " " + bios

	switch {
	case strings.Contains(combined, "kvm"):
		return "KVM"
	case strings.Contains(combined, "qemu"):
		return "QEMU / KVM"
	case strings.Contains(combined, "vmware"):
		return "VMware"
	case strings.Contains(combined, "virtual machine") && strings.Contains(combined, "microsoft"):
		return "Hyper-V"
	case strings.Contains(combined, "xen"):
		return "Xen"
	case strings.Contains(combined, "hetzner"):
		return "KVM (Hetzner)"
	case strings.Contains(combined, "google compute"):
		return "KVM (GCP)"
	case strings.Contains(combined, "amazon ec2"):
		return "Nitro / KVM (AWS)"
	case strings.Contains(combined, "digitalocean"):
		return "KVM (DigitalOcean)"
	}
	if cpu, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		if strings.Contains(strings.ToLower(string(cpu)), "hypervisor") {
			return "KVM / Hypervisor"
		}
	}
	return "Dedicated / Bare Metal"
}

func populateDiskUsage(info *model.SysInfo) {
	var st unix.Statfs_t
	if err := unix.Statfs("/", &st); err == nil && st.Bsize > 0 {
		bsize := uint64(st.Bsize)
		info.DiskTotalBytes = st.Blocks * bsize
		info.DiskFreeBytes = st.Bavail * bsize
	}
}

func readOSRelease() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Linux"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"' `)
		}
	}
	return "Linux"
}

func readKernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err == nil {
		return unix.ByteSliceToString(u.Release[:])
	}
	return readTrim("/proc/sys/kernel/osrelease")
}

func readUptimeSec() int64 {
	s := readTrim("/proc/uptime")
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return int64(f)
}

func readLoadAvg() string {
	s := readTrim("/proc/loadavg")
	fields := strings.Fields(s)
	if len(fields) >= 3 {
		return fields[0] + " " + fields[1] + " " + fields[2]
	}
	return ""
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
