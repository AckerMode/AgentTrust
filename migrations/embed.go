package migrations

import "embed"

// FS holds embedded SQL migration files in execution order.
//
//go:embed *.sql
var FS embed.FS
