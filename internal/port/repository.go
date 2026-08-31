package port

import (
	"context"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// TransactionRunner runs fn in one database transaction carried by ctx;
// repositories called with that ctx join the transaction. Never call SSH
// or other slow I/O inside fn.
type TransactionRunner interface {
	RunInTransaction(ctx context.Context, fn func(ctx context.Context) error) error
}

// ServerFilter narrows a server search.
type ServerFilter struct {
	Query           string // matches name, host, description
	States          []vo.Availability
	Tags            []string // servers having all tags
	CredentialID    *uint
	IncludeArchived bool
	ArchivedOnly    bool
	ProblemsOnly    bool // not up, or with open alerts
	// Severity keeps servers with at least one open alert of it.
	Severity vo.Severity
}

// Sort keys accepted by ServerRepository.Search.
const (
	ServerSortName           = "name"
	ServerSortState          = "state"
	ServerSortCPU            = "cpu"
	ServerSortMemory         = "memory"
	ServerSortDisk           = "disk"
	ServerSortLastCollection = "last_collection"
	ServerSortCreated        = "created_at"
)

// ServerListItem is a server with its current status and open alerts.
type ServerListItem struct {
	Server        entity.Server
	Status        *entity.ServerStatus
	OpenWarnings  int
	OpenCriticals int
	// Docker is the container summary (nil when never collected).
	Docker *entity.DockerStatus
}

// ServerRepository persists servers.
type ServerRepository interface {
	Create(ctx context.Context, s *entity.Server) error
	Update(ctx context.Context, s *entity.Server) error
	// GetByID loads a server with its credential.
	GetByID(ctx context.Context, id uint) (*entity.Server, error)
	Search(ctx context.Context, f ServerFilter, page pagination.Page, sorts []pagination.Sort) (pagination.Result[ServerListItem], error)
	// ListMonitored returns the servers the scheduler must collect from.
	ListMonitored(ctx context.Context) ([]entity.Server, error)
	// ListDockerMonitored returns the servers the Docker scheduler must
	// collect from.
	ListDockerMonitored(ctx context.Context) ([]entity.Server, error)
	ListByCredential(ctx context.Context, credentialID uint) ([]entity.Server, error)
	ListTags(ctx context.Context) ([]string, error)
}

// StatusRepository persists the current monitoring state per server.
type StatusRepository interface {
	// Get returns the status, or a new pending status when none exists.
	Get(ctx context.Context, serverID uint) (*entity.ServerStatus, error)
	Save(ctx context.Context, st *entity.ServerStatus) error
}

// CredentialFilter narrows a credential search.
type CredentialFilter struct {
	Query  string
	Status vo.CredentialStatus
}

// CredentialListItem is a credential with the number of servers using it.
type CredentialListItem struct {
	Credential  entity.Credential
	ServerCount int
}

// CredentialRepository persists credentials.
type CredentialRepository interface {
	Create(ctx context.Context, c *entity.Credential) error
	Update(ctx context.Context, c *entity.Credential) error
	GetByID(ctx context.Context, id uint) (*entity.Credential, error)
	Search(ctx context.Context, f CredentialFilter, page pagination.Page) (pagination.Result[CredentialListItem], error)
	Delete(ctx context.Context, id uint) error
}

// MetricBucket aggregates collections in one time bucket. Nil means no
// valid sample in the bucket (a gap, never filled with a fake value).
type MetricBucket struct {
	Start    time.Time `json:"start"`
	Attempts int       `json:"attempts"`
	Failures int       `json:"failures"`
	CPUAvg   *float64  `json:"cpu_avg"`
	CPUMax   *float64  `json:"cpu_max"`
	MemAvg   *float64  `json:"mem_avg"`
	MemMax   *float64  `json:"mem_max"`
	SwapAvg  *float64  `json:"swap_avg"`
	SwapMax  *float64  `json:"swap_max"`
	Load1Avg *float64  `json:"load1_avg"`
	Load1Max *float64  `json:"load1_max"`
	// IowaitAvg is the CPU share waiting for I/O.
	IowaitAvg *float64 `json:"iowait_avg"`
	IowaitMax *float64 `json:"iowait_max"`
}

// TrendPoint is one bucket of a server's sparkline (percentages).
type TrendPoint struct {
	ServerID uint      `json:"-"`
	Start    time.Time `json:"start"`
	CPU      *float64  `json:"cpu"`
	Mem      *float64  `json:"mem"`
}

// DiskIOBucket aggregates one physical disk in one time bucket (bytes/s).
type DiskIOBucket struct {
	Device   string    `json:"device"`
	Start    time.Time `json:"start"`
	ReadAvg  *float64  `json:"read_avg"`
	ReadMax  *float64  `json:"read_max"`
	WriteAvg *float64  `json:"write_avg"`
	WriteMax *float64  `json:"write_max"`
}

// NetBucket aggregates one interface in one time bucket: rates in bytes/s,
// errors and drops as counts in the bucket.
type NetBucket struct {
	Interface string    `json:"interface"`
	Start     time.Time `json:"start"`
	RxAvg     *float64  `json:"rx_avg"`
	RxMax     *float64  `json:"rx_max"`
	TxAvg     *float64  `json:"tx_avg"`
	TxMax     *float64  `json:"tx_max"`
	Errors    *int64    `json:"errors"`
	Drops     *int64    `json:"drops"`
}

// FilesystemBucket aggregates one mount point in one time bucket.
type FilesystemBucket struct {
	MountPoint string    `json:"mount_point"`
	Start      time.Time `json:"start"`
	UsedAvg    *float64  `json:"used_avg"`
	UsedMax    *float64  `json:"used_max"`
	InodesMax  *float64  `json:"inodes_max"`
}

// MetricStats summarizes a whole period.
type MetricStats struct {
	Samples   int      `json:"samples"`
	CPUAvg    *float64 `json:"cpu_avg"`
	CPUMax    *float64 `json:"cpu_max"`
	MemAvg    *float64 `json:"mem_avg"`
	MemMax    *float64 `json:"mem_max"`
	SwapAvg   *float64 `json:"swap_avg"`
	SwapMax   *float64 `json:"swap_max"`
	Load1Avg  *float64 `json:"load1_avg"`
	Load1Max  *float64 `json:"load1_max"`
	IowaitAvg *float64 `json:"iowait_avg"`
	IowaitMax *float64 `json:"iowait_max"`
}

// CollectionRepository persists the time series.
type CollectionRepository interface {
	Insert(ctx context.Context, c *entity.Collection) error
	Recent(ctx context.Context, serverID uint, limit int) ([]entity.Collection, error)
	// LatestFilesystems returns the filesystems of the latest collection
	// that reported any.
	LatestFilesystems(ctx context.Context, serverID uint) ([]entity.FilesystemSample, error)
	History(ctx context.Context, serverID uint, from, to time.Time, bucket time.Duration) ([]MetricBucket, error)
	Stats(ctx context.Context, serverID uint, from, to time.Time) (MetricStats, error)
	FilesystemHistory(ctx context.Context, serverID uint, from, to time.Time, bucket time.Duration) ([]FilesystemBucket, error)
	AttemptTimes(ctx context.Context, serverID uint, from, to time.Time) ([]time.Time, error)
	// LatestIO returns the disk and interface samples of the latest
	// collection that reported each.
	LatestIO(ctx context.Context, serverID uint) ([]entity.DiskIOSample, []entity.NetSample, error)
	DiskIOHistory(ctx context.Context, serverID uint, from, to time.Time, bucket time.Duration) ([]DiskIOBucket, error)
	NetHistory(ctx context.Context, serverID uint, from, to time.Time, bucket time.Duration) ([]NetBucket, error)
	// Trends averages CPU and memory of every server in fixed buckets.
	Trends(ctx context.Context, from, to time.Time, bucket time.Duration) ([]TrendPoint, error)
	// Reboots returns the boot times that fall inside [from, to).
	Reboots(ctx context.Context, serverID uint, from, to time.Time) ([]time.Time, error)
	// DeleteBefore removes collections and their samples older than
	// cutoff, in batches, returning the number of collections removed.
	DeleteBefore(ctx context.Context, cutoff time.Time) (int64, error)
}

// IncidentFilter narrows an incident search.
type IncidentFilter struct {
	ServerID *uint
	Status   string
	Cause    vo.ErrorCategory
	From, To *time.Time // overlap with [From, To)
}

// IncidentRepository persists incidents.
type IncidentRepository interface {
	Create(ctx context.Context, i *entity.Incident) error
	Update(ctx context.Context, i *entity.Incident) error
	GetByID(ctx context.Context, id uint) (*entity.Incident, error)
	GetOpen(ctx context.Context, serverID uint) (*entity.Incident, error)
	Search(ctx context.Context, f IncidentFilter, page pagination.Page) (pagination.Result[entity.Incident], error)
	Overlapping(ctx context.Context, serverID uint, from, to time.Time) ([]entity.Incident, error)
	DeleteResolvedBefore(ctx context.Context, cutoff time.Time) (int64, error)
}

// AlertFilter narrows an alert search.
type AlertFilter struct {
	ServerID *uint
	Status   string
	Severity vo.Severity
	Kind     vo.AlertKind
	Resource *string
	Query    string // server name
}

// AlertCounts is the number of open alerts per severity.
type AlertCounts struct {
	Warning  int `json:"warning"`
	Critical int `json:"critical"`
}

// AlertRepository persists alerts and their change history.
type AlertRepository interface {
	ListOpen(ctx context.Context, serverID uint) ([]entity.Alert, error)
	Create(ctx context.Context, a *entity.Alert) error
	Update(ctx context.Context, a *entity.Alert) error
	// AddEvent records a transition and queues it for notification rules
	// (transactional outbox), in the caller's transaction.
	AddEvent(ctx context.Context, e *entity.AlertEvent) error
	GetEvent(ctx context.Context, id uint64) (*entity.AlertEvent, error)
	GetByID(ctx context.Context, id uint) (*entity.Alert, error)
	Events(ctx context.Context, alertID uint) ([]entity.AlertEvent, error)
	Search(ctx context.Context, f AlertFilter, page pagination.Page) (pagination.Result[entity.Alert], error)
	CountOpen(ctx context.Context) (AlertCounts, error)
	DeleteResolvedBefore(ctx context.Context, cutoff time.Time) (int64, error)
}

// AuditRepository persists administrative events.
type AuditRepository interface {
	Insert(ctx context.Context, e *entity.AuditEvent) error
	Search(ctx context.Context, query string, page pagination.Page) (pagination.Result[entity.AuditEvent], error)
	DeleteBefore(ctx context.Context, cutoff time.Time) (int64, error)
}

// KeyInstallationRepository persists key installation states.
type KeyInstallationRepository interface {
	// Upsert creates or updates the row of (server, credential, user).
	Upsert(ctx context.Context, k *entity.KeyInstallation) error
	ListByServer(ctx context.Context, serverID uint) ([]entity.KeyInstallation, error)
	ListByCredential(ctx context.Context, credentialID uint) ([]entity.KeyInstallation, error)
}

// Overview summarizes the whole fleet.
type Overview struct {
	Servers          int            `json:"servers"`
	ByState          map[string]int `json:"by_state"`
	Alerts           AlertCounts    `json:"alerts"`
	OpenIncidents    int            `json:"open_incidents"`
	CPUAvg           *float64       `json:"cpu_avg"`
	CPUMax           *float64       `json:"cpu_max"`
	MemoryAvg        *float64       `json:"memory_avg"`
	MemoryMax        *float64       `json:"memory_max"`
	DiskAvg          *float64       `json:"disk_avg"`
	DiskMax          *float64       `json:"disk_max"`
	LastCollectionAt *time.Time     `json:"last_collection_at"`
	// OldestIncidentAt is the start of the oldest open incident.
	OldestIncidentAt *time.Time            `json:"oldest_incident_at"`
	Containers       ContainerCounts       `json:"containers"`
	Pressure         map[string][]Pressure `json:"pressure"` // cpu, memory, disk: top servers
}

// ContainerCounts summarizes the present containers of Docker-monitored
// servers. Stopped counts every non-running state.
type ContainerCounts struct {
	Total     int `json:"total"`
	Running   int `json:"running"`
	Stopped   int `json:"stopped"`
	Unhealthy int `json:"unhealthy"`
}

// Pressure is one of the most loaded servers for a resource, from its
// latest valid sample.
type Pressure struct {
	ServerID uint    `json:"server_id"`
	Name     string  `json:"name"`
	Value    float64 `json:"value"`
	Mount    string  `json:"mount,omitempty"` // disk only
}

// OverviewReader computes the fleet summary.
type OverviewReader interface {
	Overview(ctx context.Context) (Overview, error)
}
