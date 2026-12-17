package cdt

import (
	"context"
	"time"

	"cdt/diag"
)

func Diagnose(ctx context.Context, server, sni string) diag.Report {
	return diag.Run(ctx, diag.Options{
		Server:    server,
		ServerSNI: sni,
		Timeout:   6 * time.Second,
	})
}
