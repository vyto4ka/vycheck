//go:build !linux

package sysinfo

import (
	"runtime"

	"github.com/vyto4ka/vycheck/internal/model"
)

func Collect() *model.SysInfo {
	return &model.SysInfo{
		CPUCores: runtime.NumCPU(),
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
	}
}
