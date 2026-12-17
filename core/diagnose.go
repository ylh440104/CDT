package cdt

import (
	"context"
	"time"

	"cdt/diag"
)

// Diagnose probes independent targets and classifies reachability so callers
// can tell a local fault from on-path interference.
func Diagnose(ctx context.Context, server, sni string) diag.Report {
	return diag.Run(ctx, diag.Options{
		Server:    server,
		ServerSNI: sni,
		Timeout:   6 * time.Second,
	})
}
