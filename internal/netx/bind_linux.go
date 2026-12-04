//go:build linux

package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func bindRawConnToDevice(c syscall.RawConn, iface string) error {
	if iface == "" {
		return nil
	}
	var bindErr error
	err := c.Control(func(fd uintptr) {
		// Best-effort SO_BINDTODEVICE: succeeds with root/CAP_NET_RAW; without privilege
		// LocalAddr binding in Stack.Dialer still pins traffic to the interface's IP.
		err := unix.BindToDevice(int(fd), iface)
		if err != nil && err != unix.EPERM && err != unix.EACCES {
			bindErr = err
		}
	})
	if err != nil {
		return err
	}
	return bindErr
}
