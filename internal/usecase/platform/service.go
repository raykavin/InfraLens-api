package platform

import (
	"sync"
	"time"

	domain "github.com/raykavin/infra-lens/internal/domain/platform"
	"github.com/raykavin/infra-lens/internal/port"
)

// Windows and budgets of the view.
const (
	// RequestWindow is how many minutes of API traffic are judged.
	RequestWindow = 5
	// RecentWindow is the window of deliveries and audited failures.
	RecentWindow = 24 * time.Hour
	// auditLimit is how many failing operations are listed.
	auditLimit = 5
	// queryBudget bounds all the database reads of one status: a slow
	// database must not hold the view.
	queryBudget = 3 * time.Second
	// defaultCache is how long a computed status is served again, so many
	// screens cost one computation.
	defaultCache = 5 * time.Second
)

// Service computes the operational status. Reading it never changes
// anything.
type Service struct {
	Reader    port.PlatformReader
	Overviews port.OverviewReader
	Health    port.HealthProbe
	Requests  port.RequestMetrics
	Settings  port.Settings
	// The in-memory state of the running process, read through functions
	// so this package depends on ports only.
	Collector   func() port.SchedulerStats
	Docker      func() port.SchedulerStats
	Retention   func() *port.RetentionRun
	Deliveries  func() port.DeliveryActivity
	KeyOps      func() port.KeyOperationCounts
	Subscribers func() int
	// SSO is set when an SSO is configured; ProviderReady then reports
	// whether its discovery succeeded.
	SSO           bool
	ProviderReady func() bool
	Version       string
	StartedAt     time.Time
	Now           func() time.Time
	// CacheFor is how long a status is served again (defaults to 5s).
	CacheFor time.Duration

	mu     sync.Mutex
	cached *Status
}

// Status is the operational view at GeneratedAt.
type Status struct {
	GeneratedAt time.Time
	// Platform is the worst state of the platform's own components; the
	// monitored environment is judged apart, in Fleet.
	Platform domain.Verdict
	// Problems lists every component not in its normal state, worst first.
	Problems      []Problem
	Application   Application
	Requests      Requests
	Database      Database
	Collectors    []Collector
	Notifications Notifications
	Retention     Retention
	Auth          Auth
	KeyOperations port.KeyOperationCounts
	Fleet         Fleet
	AuditFailures AuditFailures
}

// Problem is a component out of its normal state.
type Problem struct {
	Component string
	State     domain.State
	Reasons   []string
}

// Application is the API process.
type Application struct {
	domain.Verdict
	Version          string
	StartedAt        time.Time
	Runtime          port.RuntimeHealth
	EventSubscribers int
}

// Requests is the API traffic recorded since StartedAt.
type Requests struct {
	domain.Verdict
	Since   time.Time
	Window  port.RequestMinute
	Minutes []port.RequestMinute
}

// Database is a ping of PostgreSQL and its pool.
type Database struct {
	domain.Verdict
	port.DatabaseHealth
}

// Collector is one of the collector schedulers ("ssh", "docker").
type Collector struct {
	domain.Verdict
	ID string
	port.SchedulerStats
}

// Notifications is the notification pipeline and its channels.
type Notifications struct {
	domain.Verdict
	Workers port.DeliveryActivity
	// Queue is nil when it could not be read.
	Queue *port.NotificationQueue
	// ByStatus counts the deliveries created in RecentWindow; nil when
	// they could not be read.
	ByStatus map[string]int
	Channels []Channel
}

// Channel is a delivery channel ("webhook", "push") over RecentWindow.
type Channel struct {
	domain.Verdict
	ID     string
	Counts domain.Channel
}

// Retention is the retention job.
type Retention struct {
	domain.Verdict
	LastRun  *port.RetentionRun
	Interval time.Duration
}

// Auth is sign-in.
type Auth struct {
	domain.Verdict
	SSO           bool
	ProviderReady *bool // nil without SSO
	// Sessions is nil when they could not be read.
	Sessions *port.SessionCounts
}

// Fleet is the monitored environment.
type Fleet struct {
	domain.Verdict
	// Overview is nil when it could not be read.
	Overview *port.Overview
}

// AuditFailures are the failed audited operations of RecentWindow; Known
// is false when they could not be read.
type AuditFailures struct {
	Total      int
	Operations []port.OperationCount
	Known      bool
}
