//go:build !linux

package netx

import "syscall"

func bindRawConnToDevice(_ syscall.RawConn, _ string) error {
	return nil
}
