package port

import (
	"context"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/docker"
	"github.com/raykavin/infra-lens/internal/domain/entity"
)

// DockerCollector reads the Docker inventory and the stats of running
// containers through the server's SSH access, in one SSH connection.
// Failures in Docker itself are SSHError with a Docker category
// (ErrorCategory.IsDocker); the others mean the host was not reached.
type DockerCollector interface {
	CollectDocker(ctx context.Context, target SSHTarget, auth SSHAuth) (docker.Snapshot, error)
}

// DockerStatusRepository persists the Docker collection state per server.
type DockerStatusRepository interface {
	// Get returns the status, or a new pending status when none exists.
	Get(ctx context.Context, serverID uint) (*entity.DockerStatus, error)
	Save(ctx context.Context, st *entity.DockerStatus) error
}

// ContainerFilter narrows a container search.
type ContainerFilter struct {
	ServerID       *uint
	Query          string // container, image, Compose project/service or server name
	States         []string
	Health         string
	IncludeRemoved bool
	ProblemsOnly   bool // unhealthy, restarting, dead, or expected to run and not running
}

// Sort keys accepted by ContainerRepository.Search.
const (
	ContainerSortName     = "name"
	ContainerSortServer   = "server"
	ContainerSortState    = "state"
	ContainerSortCPU      = "cpu"
	ContainerSortMemory   = "memory"
	ContainerSortRestarts = "restarts"
	ContainerSortLastSeen = "last_seen"
)

// ContainerListItem is a container with its server, preferences and the
// Docker collection state of its server (for staleness).
type ContainerListItem struct {
	Container           entity.Container
	ExpectRunning       bool
	IgnoreAlerts        bool
	UnhealthyAlerts     *bool // nil follows the global setting
	DockerState         string
	DockerLastSuccessAt *time.Time
}

// ContainerBucket aggregates the samples of one container in one time
// bucket. Nil means no sample (a gap, never zero-filled).
type ContainerBucket struct {
	Start        time.Time `json:"start"`
	Samples      int       `json:"samples"`
	CPUAvg       *float64  `json:"cpu_avg"`
	CPUMax       *float64  `json:"cpu_max"`
	MemAvg       *float64  `json:"mem_avg"` // bytes
	MemMax       *float64  `json:"mem_max"`
	MemPctMax    *float64  `json:"mem_percent_max"`
	NetRxRate    *float64  `json:"net_rx_rate"` // average bytes/s
	NetTxRate    *float64  `json:"net_tx_rate"`
	BlkReadRate  *float64  `json:"blk_read_rate"`
	BlkWriteRate *float64  `json:"blk_write_rate"`
	PIDsMax      *float64  `json:"pids_max" gorm:"column:pids_max"`
}

// ContainerTrendPoint is one bucket of a container's sparkline: CPU per
// CPU (may exceed 100) and memory used in bytes.
type ContainerTrendPoint struct {
	ContainerID uint      `json:"-"`
	Start       time.Time `json:"start"`
	CPU         *float64  `json:"cpu"`
	Mem         *float64  `json:"mem"`
}

// IdentityRef names a container identity on a server.
type IdentityRef struct {
	ServerID uint
	Key      string
}

// ContainerRepository persists the inventory, metrics, lifecycle events
// and preferences of containers.
type ContainerRepository interface {
	// LatestByIdentity returns the newest container instance ID for each
	// server ID and identity key pair, keyed by IdentityRef.
	LatestByIdentity(ctx context.Context, refs []IdentityRef) (map[IdentityRef]uint, error)
	// Trends averages CPU and memory of the given containers in buckets.
	Trends(ctx context.Context, ids []uint, from, to time.Time, bucket time.Duration) ([]ContainerTrendPoint, error)
	// ListForReconcile returns the containers of a server that are still
	// present, plus those removed after since (candidates for a
	// recreation link).
	ListForReconcile(ctx context.Context, serverID uint, since time.Time) ([]entity.Container, error)
	// Save creates or updates a container.
	Save(ctx context.Context, c *entity.Container) error
	InsertSamples(ctx context.Context, s []entity.ContainerSample) error
	InsertEvents(ctx context.Context, e []entity.ContainerEvent) error
	// RestartsSince sums the restarts observed per identity key.
	RestartsSince(ctx context.Context, serverID uint, since time.Time) (map[string]int, error)
	Policies(ctx context.Context, serverID uint) ([]entity.ContainerPolicy, error)
	// SavePolicy upserts the policy of (server, identity key).
	SavePolicy(ctx context.Context, p *entity.ContainerPolicy) error
	// GetByID loads a container with its server.
	GetByID(ctx context.Context, id uint) (*entity.Container, error)
	Search(ctx context.Context, f ContainerFilter, page pagination.Page, sorts []pagination.Sort) (pagination.Result[ContainerListItem], error)
	Events(ctx context.Context, containerID uint, limit int) ([]entity.ContainerEvent, error)
	History(ctx context.Context, containerID uint, from, to time.Time, bucket time.Duration) ([]ContainerBucket, error)
	// DeleteSamplesBefore prunes metric samples older than cutoff.
	DeleteSamplesBefore(ctx context.Context, cutoff time.Time) (int64, error)
	// DeleteEventsBefore prunes lifecycle events older than cutoff and
	// containers removed before it.
	DeleteEventsBefore(ctx context.Context, cutoff time.Time) (int64, error)
}
