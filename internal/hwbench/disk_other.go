//go:build !linux

package hwbench

import (
	"context"
	"time"

	"github.com/vyto4ka/vycheck/internal/i18n"
	"github.com/vyto4ka/vycheck/internal/model"
)

func runDiskBench(_ context.Context, out *model.HWBench, _ time.Duration, _ i18n.Lang) {
	out.DiskSkippedReason = "supported on Linux only"
}
