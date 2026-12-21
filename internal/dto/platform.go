package dto

import "time"

// PlatformVerdict is the state of a part of the platform and why. State is
// normal, attention, critical, unavailable, maintenance or unknown (never
// normal when it cannot be told); Reasons are stable codes.
type PlatformVerdict struct {
	State   string   `json:"state"`
	Reasons []string `json:"reasons"`
} // @name PlatformVerdict

// PlatformStatus is the operations view of the platform (GET /platform/status).
type PlatformStatus struct {
	GeneratedAt time.Time `json:"generated_at"`
	// State is the worst state of the platform's own components (the
	// monitored environment is judged in fleet).
	State         string                `json:"state"`
	Problems      []PlatformProblem     `json:"problems"`
	Application   PlatformApplication   `json:"application"`
	Requests      PlatformRequests      `json:"requests"`
	Database      PlatformDatabase      `json:"database"`
	Collectors    []PlatformCollector   `json:"collectors"`
	Notifications PlatformNotifications `json:"notifications"`
	Retention     PlatformRetention     `json:"retention"`
	Auth          PlatformAuth          `json:"auth"`
	KeyOperations PlatformKeyOperations `json:"key_operations"`
	Fleet         PlatformFleet         `json:"fleet"`
	AuditFailures PlatformAuditFailures `json:"audit_failures"`
} // @name PlatformStatus

// PlatformProblem is a component out of its normal state: application,
// requests, database, collector.ssh, collector.docker, notifications,
// retention, auth, channel.webhook, channel.push or fleet.
type PlatformProblem struct {
	Component string `json:"component"`
	PlatformVerdict
} // @name PlatformProblem

// PlatformApplication is the API process.
type PlatformApplication struct {
	PlatformVerdict
	Version          string    `json:"version"`
	StartedAt        time.Time `json:"started_at"`
	UptimeSeconds    int64     `json:"uptime_seconds"`
	Goroutines       int       `json:"goroutines"`
	MemoryBytes      uint64    `json:"memory_bytes"`
	HeapBytes        uint64    `json:"heap_bytes"`
	CPUs             int       `json:"cpus"`
	EventSubscribers int       `json:"event_subscribers"`
} // @name PlatformApplication

// PlatformRequestMinute is the API traffic of a minute (or of the window).
type PlatformRequestMinute struct {
	At           time.Time `json:"at"`
	Requests     int       `json:"requests"`
	ClientErrors int       `json:"client_errors"`
	ServerErrors int       `json:"server_errors"`
	AvgMS        float64   `json:"avg_ms"`
	P95MS        float64   `json:"p95_ms"`
} // @name PlatformRequestMinute

// PlatformRequests is the API traffic counted in memory since `since`
// (live events excluded): the last window_minutes as a whole and the last
// hour minute by minute, the oldest first.
type PlatformRequests struct {
	PlatformVerdict
	Since         time.Time               `json:"since"`
	WindowMinutes int                     `json:"window_minutes"`
	Window        PlatformRequestMinute   `json:"window"`
	Minutes       []PlatformRequestMinute `json:"minutes"`
} // @name PlatformRequests

// PlatformDatabase is one ping of PostgreSQL and its connection pool.
type PlatformDatabase struct {
	PlatformVerdict
	Reachable       bool    `json:"reachable"`
	LatencyMS       float64 `json:"latency_ms"`
	OpenConnections int     `json:"open_connections"`
	InUse           int     `json:"in_use"`
	Idle            int     `json:"idle"`
	WaitCount       int64   `json:"wait_count"`
	WaitMS          float64 `json:"wait_ms"`
} // @name PlatformDatabase

// PlatformCollector is a collector scheduler: ssh (host metrics) or docker.
// Completed and errors count since started_at.
type PlatformCollector struct {
	ID string `json:"id"`
	PlatformVerdict
	Running         bool       `json:"running"`
	StartedAt       *time.Time `json:"started_at"`
	LastTickAt      *time.Time `json:"last_tick_at"`
	LastRefreshAt   *time.Time `json:"last_refresh_at"`
	Servers         int        `json:"servers"`
	InFlight        int        `json:"in_flight"`
	Delayed         int        `json:"delayed"`
	Completed       uint64     `json:"completed"`
	Errors          uint64     `json:"errors"`
	MaxConcurrent   int        `json:"max_concurrent"`
	IntervalSeconds float64    `json:"interval_seconds"`
} // @name PlatformCollector

// PlatformNotificationQueue is the backlog of the notification pipeline.
type PlatformNotificationQueue struct {
	Outbox         int        `json:"outbox"`
	OutboxOldestAt *time.Time `json:"outbox_oldest_at"`
	Queued         int        `json:"queued"`
	Overdue        int        `json:"overdue"`
} // @name PlatformNotificationQueue

// PlatformChannel is a delivery channel (webhook, push) over the window.
type PlatformChannel struct {
	ID string `json:"id"`
	PlatformVerdict
	Accepted   int `json:"accepted"`
	Failed     int `json:"failed"`
	Pending    int `json:"pending"`
	Suppressed int `json:"suppressed"`
} // @name PlatformChannel

// PlatformNotifications is the notification pipeline: its workers, its
// queue and the deliveries created in the last window_hours. queue and
// by_status are null when they could not be read.
type PlatformNotifications struct {
	PlatformVerdict
	WorkersRunning bool                       `json:"workers_running"`
	Workers        int                        `json:"workers"`
	LastDispatchAt *time.Time                 `json:"last_dispatch_at"`
	LastSendAt     *time.Time                 `json:"last_send_at"`
	Queue          *PlatformNotificationQueue `json:"queue"`
	WindowHours    int                        `json:"window_hours"`
	ByStatus       map[string]int             `json:"by_status"`
	Channels       []PlatformChannel          `json:"channels"`
} // @name PlatformNotifications

// PlatformRetention is the retention job and its last run (null before
// the first one).
type PlatformRetention struct {
	PlatformVerdict
	LastRunAt       *time.Time `json:"last_run_at"`
	Removed         int64      `json:"removed"`
	Failed          bool       `json:"failed"`
	IntervalSeconds float64    `json:"interval_seconds"`
} // @name PlatformRetention

// PlatformAuth is sign-in with local accounts; its counts are null when
// they could not be read.
type PlatformAuth struct {
	PlatformVerdict
	// SetupRequired: no account has a password yet; the first access makes
	// its author the administrator. Null when it could not be read.
	SetupRequired  *bool `json:"setup_required"`
	ActiveSessions *int  `json:"active_sessions"`
	// LockedAccounts are locked after repeated wrong passwords.
	LockedAccounts *int `json:"locked_accounts"`
} // @name PlatformAuth

// PlatformKeyOperations counts the key installs and removals kept in
// memory: running, and finished in the last 30 minutes.
type PlatformKeyOperations struct {
	Running   int `json:"running"`
	Succeeded int `json:"succeeded"`
	Failed    int `json:"failed"`
} // @name PlatformKeyOperations

// PlatformFleet is the monitored environment, judged apart from the
// platform. The counts are null when they could not be read.
type PlatformFleet struct {
	PlatformVerdict
	Servers          *int                     `json:"servers"`
	ByState          map[string]int           `json:"by_state"`
	Alerts           *PlatformAlertCounts     `json:"alerts"`
	OpenIncidents    *int                     `json:"open_incidents"`
	OldestIncidentAt *time.Time               `json:"oldest_incident_at"`
	LastCollectionAt *time.Time               `json:"last_collection_at"`
	Containers       *PlatformContainerCounts `json:"containers"`
} // @name PlatformFleet

// PlatformAlertCounts counts open alerts by severity.
type PlatformAlertCounts struct {
	Warning  int `json:"warning"`
	Critical int `json:"critical"`
} // @name PlatformAlertCounts

// PlatformContainerCounts counts the containers of Docker-monitored servers.
type PlatformContainerCounts struct {
	Total     int `json:"total"`
	Running   int `json:"running"`
	Stopped   int `json:"stopped"`
	Unhealthy int `json:"unhealthy"`
} // @name PlatformContainerCounts

// PlatformAuditFailures are the failed audited operations of the last
// window_hours (operations without actors). known is false when they could
// not be read.
type PlatformAuditFailures struct {
	Known       bool                     `json:"known"`
	WindowHours int                      `json:"window_hours"`
	Total       int                      `json:"total"`
	Operations  []PlatformOperationCount `json:"operations"`
} // @name PlatformAuditFailures

// PlatformOperationCount is the number of failures of one operation.
type PlatformOperationCount struct {
	Operation string    `json:"operation"`
	Count     int       `json:"count"`
	LastAt    time.Time `json:"last_at"`
} // @name PlatformOperationCount
