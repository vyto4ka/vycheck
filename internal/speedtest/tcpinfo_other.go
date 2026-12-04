//go:build !linux

package speedtest

import "net"

func socketRetransmits(_ net.Conn) (int, float64) {
	return 0, 0
}
