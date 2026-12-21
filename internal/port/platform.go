package port

import (
	"context"
	"time"
)

// PlatformReader reads the small aggregates the operations view needs from
// the database. Each method is one or two indexed queries.
type PlatformReader interface {
	// NotificationQueue is the backlog of the notification pipeline now;
	// Overdue counts the waiting deliveries due before overdueBefore.
	NotificationQueue(ctx context.Context, overdueBefore time.Time) (NotificationQueue, error)
	// DeliveriesSince counts the deliveries created since t, by channel and status.
	DeliveriesSince(ctx context.Context, since time.Time) ([]DeliveryCount, error)
	// AuditFailuresSince counts the failed audited operations since t: the
	// total and the most frequent operations first (at most limit).
	AuditFailuresSince(ctx context.Context, since time.Time, limit int) (AuditFailureCounts, error)
	// Sessions counts the live sign-in sessions.
	Sessions(ctx context.Context, now time.Time) (SessionCounts, error)
}

// NotificationQueue is the backlog of the notification pipeline.
type NotificationQueue struct {
	// Outbox counts alert events not yet turned into deliveries.
	Outbox       int
	OutboxOldest *time.Time
	// Queued counts pending and processing deliveries; Overdue the ones
	// among them due before the cut asked for.
	Queued  int
	Overdue int
}

// DeliveryCount is the number of deliveries of one channel in one status.
type DeliveryCount struct {
	Channel string
	Status  string
	N       int
}

// AuditFailureCounts counts failed audited operations: Total over all of
// them, Operations the most frequent.
type AuditFailureCounts struct {
	Total      int
	Operations []OperationCount
}

// OperationCount is the number of audited failures of one operation.
type OperationCount struct {
	Operation string
	N         int
	LastAt    time.Time
}

// SessionCounts is the state of sign-in: live sessions, accounts locked
// after repeated wrong passwords, and whether the first access (which
// creates the administrator) is still pending.
type SessionCounts struct {
	Active         int
	LockedAccounts int
	SetupRequired  bool
}

// HealthProbe checks the database and reads the process runtime.
type HealthProbe interface {
	Probe(ctx context.Context) HealthSnapshot
}

// HealthSnapshot is one probe of the database and the process.
type HealthSnapshot struct {
	Database DatabaseHealth
	Runtime  RuntimeHealth
}

// DatabaseHealth is a ping of the database and its connection pool.
type DatabaseHealth struct {
	Reachable    bool
	Latency      time.Duration
	Open         int
	InUse        int
	Idle         int
	WaitCount    int64
	WaitDuration time.Duration
}

// RuntimeHealth is the Go runtime of the API process.
type RuntimeHealth struct {
	Goroutines  int
	MemoryBytes uint64 // memory obtained from the OS
	HeapBytes   uint64
	NumGC       uint32
	CPUs        int
}

// RequestMetrics reads the API traffic recorded in memory since the start.
type RequestMetrics interface {
	// Snapshot returns the last hour minute by minute and the last window
	// minutes (the current one included) as a whole.
	Snapshot(now time.Time, window int) RequestStats
}

// RequestStats is the recent API traffic: one bucket per minute, the oldest
// first, the current minute last.
type RequestStats struct {
	Since   time.Time
	Minutes []RequestMinute
	Window  RequestMinute // the last minutes as a whole; At is where it starts
}

// RequestMinute is the traffic of one minute.
type RequestMinute struct {
	At           time.Time
	Requests     int
	ClientErrors int // 4xx
	ServerErrors int // 5xx
	// Latency of the requests of the minute; zero without requests.
	Average time.Duration
	P95     time.Duration
}

// SchedulerStats is the state of a collector scheduler.
type SchedulerStats struct {
	Running         bool
	StartedAt       *time.Time
	LastTickAt      *time.Time
	LastRefreshAt   *time.Time
	LastRefreshErr  string
	Servers         int
	InFlight        int
	Delayed         int
	Completed       uint64
	Errors          uint64
	MaxConcurrent   int
	IntervalSeconds float64
}

// RetentionRun is the last run of the retention job.
type RetentionRun struct {
	RanAt   time.Time
	Removed int64
	Failed  bool
}

// DeliveryActivity is the liveness of the notification workers.
type DeliveryActivity struct {
	Running        bool
	Workers        int
	LastDispatchAt *time.Time
	LastSendAt     *time.Time
}

// KeyOperationCounts counts the key installs and removals kept in memory
// (running ones and the ones finished in the last 30 minutes).
type KeyOperationCounts struct {
	Running   int
	Succeeded int
	Failed    int
}
