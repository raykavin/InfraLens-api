package health

import (
	"context"
	"time"

	"github.com/raykavin/gobox/healthcheck"

	"github.com/raykavin/infra-lens/internal/port"
)

// Probe implements port.HealthProbe with the process' health check.
type Probe struct {
	check    *healthcheck.Check
	database string
	// runtime has no database: its report only reads the Go runtime.
	runtime *healthcheck.Check
}

var _ port.HealthProbe = (*Probe)(nil)

// NewProbe reports the database entry named database of check.
func NewProbe(check *healthcheck.Check, database string) *Probe {
	return &Probe{
		check:    check,
		database: database,
		runtime:  healthcheck.New(nil),
	}
}

// Probe pings the database once (bounded by the check's ping timeout) and
// reads the runtime. The latency is the round trip of the ping.
func (p *Probe) Probe(ctx context.Context) port.HealthSnapshot {
	start := time.Now()
	db, err := p.check.CheckDB(ctx, p.database)
	latency := time.Since(start)
	rt := p.runtime.Report(ctx).Runtime
	return port.HealthSnapshot{
		Database: port.DatabaseHealth{
			Reachable:    err == nil && db.Status == "healthy",
			Latency:      latency,
			Open:         db.OpenConnections,
			InUse:        db.InUse,
			Idle:         db.Idle,
			WaitCount:    db.WaitCount,
			WaitDuration: db.WaitDuration,
		},
		Runtime: port.RuntimeHealth{
			Goroutines:  rt.NumGoroutine,
			MemoryBytes: rt.MemSys,
			HeapBytes:   rt.MemAllocated,
			NumGC:       rt.MemNumGC,
			CPUs:        rt.NumCPU,
		},
	}
}
