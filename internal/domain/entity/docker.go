package entity

import (
	"time"

	"github.com/raykavin/infra-lens/internal/domain/docker"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Docker collection states of a server (DockerStatus.State).
const (
	DockerPending         = "pending"          // enabled, no collection yet
	DockerOK              = "ok"               // last collection succeeded
	DockerPartial         = "partial"          // inventory read, some stats missing
	DockerFailing         = "failing"          // Docker itself failed (see the error category)
	DockerHostUnavailable = "host_unavailable" // the host could not be reached; Docker state unknown
	DockerDisabled        = "disabled"
)

// DockerStatus is the current Docker collection state of a server, kept
// apart from ServerStatus: Docker failures never change host availability.
type DockerStatus struct {
	ServerID            uint `gorm:"primaryKey"`
	State               string
	EngineVersion       string
	APIVersion          string
	HostCPUs            *int
	HostMemoryBytes     *int64
	LastCollectionAt    *time.Time
	LastSuccessAt       *time.Time
	LastErrorCategory   vo.ErrorCategory
	LastErrorMessage    string
	ConsecutiveFailures int
	DurationMS          int64
	ContainersTotal     int
	ContainersRunning   int
	ContainersUnhealthy int
	StatsMissing        int
	UpdatedAt           time.Time
}

// TableName pins the table name.
func (DockerStatus) TableName() string { return "docker_statuses" }

// Container is one container instance (server + full Docker ID) with its
// latest inspection and metrics. Removed instances are kept with
// RemovedAt; a recreated instance points to the one it replaced.
type Container struct {
	ID              uint `gorm:"primaryKey"`
	ServerID        uint
	Server          *Server `gorm:"foreignKey:ServerID"`
	ContainerID     string
	Name            string
	IdentityKey     string
	Image           string
	ImageTag        string
	ImageID         string
	ComposeProject  string
	ComposeService  string
	State           string
	Health          string
	DockerCreatedAt *time.Time `gorm:"column:created_at;autoCreateTime:false"`
	StartedAt       *time.Time
	FinishedAt      *time.Time
	ExitCode        *int
	RestartCount    int
	RestartPolicy   string
	Ports           []docker.Port    `gorm:"serializer:json;type:jsonb"`
	Networks        []docker.Network `gorm:"serializer:json;type:jsonb"`
	Mounts          []docker.Mount   `gorm:"serializer:json;type:jsonb"`
	CPULimit        *float64
	MemoryLimit     *int64 `gorm:"column:memory_limit_bytes"`
	ReplacesID      *uint
	FirstSeenAt     time.Time
	LastSeenAt      time.Time
	RemovedAt       *time.Time

	// Latest metrics; nil when not running or not measured.
	LastSampleAt *time.Time
	CPUPercent   *float64
	CPUCapacity  *float64
	MemUsedBytes *int64
	MemLimit     *int64 `gorm:"column:mem_limit_bytes"`
	MemPercent   *float64
	NetRxRate    *float64
	NetTxRate    *float64
	BlkReadRate  *float64
	BlkWriteRate *float64
	PIDs         *int64 `gorm:"column:pids"`

	// Raw counters of the latest stats read (baseline for rates).
	StatsReadAt    *time.Time
	StatsStartedAt *time.Time
	CPUTotalNS     *int64 `gorm:"column:cpu_total_ns"`
	NetRxBytes     *int64
	NetTxBytes     *int64
	BlkReadBytes   *int64
	BlkWriteBytes  *int64

	UpdatedAt time.Time
}

// ContainerSample is one metrics row of a running container.
type ContainerSample struct {
	ID           uint64 `gorm:"primaryKey"`
	ContainerID  uint
	ServerID     uint
	CollectedAt  time.Time
	CPUPercent   *float64
	MemUsedBytes *int64
	MemPercent   *float64
	NetRxRate    *float64
	NetTxRate    *float64
	BlkReadRate  *float64
	BlkWriteRate *float64
	PIDs         *int64 `gorm:"column:pids"`
}

// ContainerEvent is one lifecycle change (see docker.Event).
type ContainerEvent struct {
	ID            uint64 `gorm:"primaryKey"`
	ContainerID   uint
	ServerID      uint
	IdentityKey   string
	ContainerName string
	Kind          string
	Source        string
	OccurredAt    time.Time
	NotBefore     *time.Time
	FromValue     string
	ToValue       string
	Count         int
}

// ContainerPolicy holds operator preferences for one container identity,
// so they survive recreations.
type ContainerPolicy struct {
	ID            uint `gorm:"primaryKey"`
	ServerID      uint
	IdentityKey   string
	ExpectRunning bool
	IgnoreAlerts  bool
	// UnhealthyAlerts decides whether a failing health check raises an
	// alert for this container; nil follows docker.alerts.unhealthy.
	UnhealthyAlerts *bool
	UpdatedAt       time.Time
}
