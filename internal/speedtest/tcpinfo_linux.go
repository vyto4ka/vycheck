//go:build linux

package speedtest

import (
	"net"

	"golang.org/x/sys/unix"
)

// socketRetransmits reads TCP_INFO.Total_retrans and smoothed RTT (ms) from a net.Conn on Linux.
func socketRetransmits(conn net.Conn) (retrans int, rttMs float64) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return 0, 0
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0, 0
	}
	_ = raw.Control(func(fd uintptr) {
		info, gerr := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if gerr == nil && info != nil {
			retrans = int(info.Total_retrans)
			if info.Rtt > 0 {
				rttMs = float64(info.Rtt) / 1000.0 // kernel reports microseconds
			}
		}
	})
	return retrans, rttMs
}
