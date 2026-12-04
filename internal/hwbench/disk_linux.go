//go:build linux

package hwbench

import (
	"context"
	"math/rand/v2"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
)

const tmpfsMagic = 0x01021994

// OpenZeroTraceDiskFD opens an unnamed or immediately-unlinked file descriptor on a real block filesystem.
// No filename remains in any directory entry while I/O runs or if the process is killed with SIGKILL.
func OpenZeroTraceDiskFD(dir string) (fd int, mechanism string, useDirect bool, err error) {
	// 1. Best path: kernel O_TMPFILE + O_DIRECT (unnamed inode, bypasses page cache)
	fd, err = unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR|unix.O_DIRECT, 0600)
	if err == nil {
		return fd, "O_TMPFILE+O_DIRECT", true, nil
	}
	// 2. Second path: kernel O_TMPFILE + fdatasync (unnamed inode on ZFS/VirtioFS/overlayfs)
	fd, err = unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR, 0600)
	if err == nil {
		return fd, "O_TMPFILE+fdatasync", false, nil
	}
	// 3. Universal POSIX fallback: create temp file and unlink IMMEDIATELY before writing a single byte
	f, ferr := os.CreateTemp(dir, ".vycheck-io-*")
	if ferr != nil {
		return -1, "", false, ferr
	}
	name := f.Name()
	_ = os.Remove(name)

	dupFD, derr := unix.Dup(int(f.Fd()))
	_ = f.Close()
	if derr != nil {
		return -1, "", false, derr
	}
	return dupFD, "unlinked_fd+fdatasync", false, nil
}

func selectDiskDir() (dir string, freeBytes uint64) {
	for _, cand := range []string{"/var/tmp", "/"} {
		var st unix.Statfs_t
		if err := unix.Statfs(cand, &st); err == nil && st.Bsize > 0 {
			if st.Type == tmpfsMagic {
				continue
			}
			free := st.Bavail * uint64(st.Bsize)
			if free > 0 {
				return cand, free
			}
		}
	}
	return "/var/tmp", 0
}

func alignedSlice(size int) []byte {
	const align = 4096
	raw := make([]byte, size+align)
	offset := int(uintptr(unsafe.Pointer(&raw[0])) & uintptr(align-1))
	start := 0
	if offset != 0 {
		start = align - offset
	}
	buf := raw[start : start+size]
	for i := range buf {
		buf[i] = byte(i*31 + 7)
	}
	return buf
}

func runDiskBench(ctx context.Context, out *model.HWBench, perTestDur time.Duration, lang i18n.Lang) {
	dir, freeBytes := selectDiskDir()
	const minFree = 384 << 20 // Require at least 384 MiB free space
	if freeBytes > 0 && freeBytes < minFree {
		if lang == i18n.EN {
			out.DiskSkippedReason = "less than 384 MiB free disk space"
		} else {
			out.DiskSkippedReason = "менее 384 МБ свободного места на диске"
		}
		return
	}

	// Adaptive working set: 128 MiB default (256 MiB if > 4 GiB free), never bloated
	workSize := int64(128 << 20)
	if freeBytes > 4<<30 {
		workSize = 256 << 20
	}
	if perTestDur < 500*time.Millisecond {
		workSize = 16 << 20 // Fast path for unit tests
	}

	fd, mech, direct, err := OpenZeroTraceDiskFD(dir)
	if err != nil {
		out.DiskSkippedReason = err.Error()
		return
	}
	defer func() { _ = unix.Close(fd) }()
	out.DiskMechanism = mech

	// Pre-populate working region sequentially with 1 MiB blocks (doubles as 1M Sequential Write test!)
	seqBuf := alignedSlice(1 << 20)
	blocks1M := int(workSize / (1 << 20))
	if blocks1M < 4 {
		blocks1M = 4
	}

	wStart := time.Now()
	var seqWBytes int64
	for i := 0; i < blocks1M && ctx.Err() == nil; i++ {
		n, werr := unix.Pwrite(fd, seqBuf, int64(i)*(1<<20))
		if werr != nil {
			out.DiskSkippedReason = werr.Error()
			return
		}
		seqWBytes += int64(n)
	}
	if !direct {
		_ = unix.Fdatasync(fd)
	}
	wElapsed := time.Since(wStart).Seconds()

	// 1M Sequential Read
	rBuf := alignedSlice(1 << 20)
	rStart := time.Now()
	var seqRBytes int64
	for i := 0; i < blocks1M && ctx.Err() == nil; i++ {
		n, rerr := unix.Pread(fd, rBuf, int64(i)*(1<<20))
		if rerr != nil || n == 0 {
			break
		}
		seqRBytes += int64(n)
	}
	rElapsed := time.Since(rStart).Seconds()

	var seqReadMB, seqWriteMB float64
	if rElapsed > 0 {
		seqReadMB = (float64(seqRBytes) / (1024 * 1024)) / rElapsed
	}
	if wElapsed > 0 {
		seqWriteMB = (float64(seqWBytes) / (1024 * 1024)) / wElapsed
	}

	// Random 50/50 R/W tests for 4K and 64K
	if blk4k, ok := benchRandRW(ctx, fd, workSize, 4096, "4k", direct, perTestDur); ok {
		out.DiskBlocks = append(out.DiskBlocks, blk4k)
	}
	if blk64k, ok := benchRandRW(ctx, fd, workSize, 65536, "64k", direct, perTestDur); ok {
		out.DiskBlocks = append(out.DiskBlocks, blk64k)
	}

	out.DiskBlocks = append(out.DiskBlocks, model.DiskBlockResult{
		BlockSize: "1m",
		Mode:      "seq_rw",
		ReadMBps:  round1(seqReadMB),
		WriteMBps: round1(seqWriteMB),
		TotalMBps: round1(seqReadMB + seqWriteMB),
		ReadIOPS:  round1(seqReadMB),
		WriteIOPS: round1(seqWriteMB),
		TotalIOPS: round1(seqReadMB + seqWriteMB),
	})
}

func benchRandRW(ctx context.Context, fd int, fileSize int64, bs int, label string, direct bool, dur time.Duration) (model.DiskBlockResult, bool) {
	numSlots := int(fileSize / int64(bs))
	if numSlots < 4 {
		return model.DiskBlockResult{}, false
	}

	buf := alignedSlice(bs)
	rctx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()

	var readOps, writeOps int64
	var readBytes, writeBytes int64
	start := time.Now()

	for rctx.Err() == nil {
		slot := rand.IntN(numSlots)
		off := int64(slot) * int64(bs)
		if (readOps+writeOps)%2 == 0 {
			n, err := unix.Pread(fd, buf, off)
			if err != nil {
				break
			}
			readOps++
			readBytes += int64(n)
		} else {
			n, err := unix.Pwrite(fd, buf, off)
			if err != nil {
				break
			}
			if !direct && writeOps%32 == 0 {
				_ = unix.Fdatasync(fd)
			}
			writeOps++
			writeBytes += int64(n)
		}
	}
	if !direct {
		_ = unix.Fdatasync(fd)
	}
	elapsed := time.Since(start).Seconds()
	totOps := readOps + writeOps
	if elapsed <= 0 || totOps == 0 {
		return model.DiskBlockResult{}, false
	}

	rMB := (float64(readBytes) / (1024 * 1024)) / elapsed
	wMB := (float64(writeBytes) / (1024 * 1024)) / elapsed
	rIOPS := float64(readOps) / elapsed
	wIOPS := float64(writeOps) / elapsed
	avgLatMs := (elapsed * 1000.0) / float64(totOps)

	return model.DiskBlockResult{
		BlockSize: label,
		Mode:      "randrw_50_50",
		ReadMBps:  round2(rMB),
		WriteMBps: round2(wMB),
		TotalMBps: round2(rMB + wMB),
		ReadIOPS:  round1(rIOPS),
		WriteIOPS: round1(wIOPS),
		TotalIOPS: round1(rIOPS + wIOPS),
		AvgLatMs:  round2(avgLatMs),
	}, true
}
