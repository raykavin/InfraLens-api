package entity

import (
	"time"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// ServerStatus is the current monitoring state of a server: availability,
// streak counters that survive restarts, the latest sample summary and the
// previous CPU counters needed to compute CPU usage between samples.
type ServerStatus struct {
	ServerID             uint `gorm:"primaryKey"`
	State                vo.Availability
	ConsecutiveFailures  int
	ConsecutiveSuccesses int
	ConsecutivePartials  int
	FirstFailureAt       *time.Time // first failure of the current failure streak
	LastSuccessAt        *time.Time // last success or partial collection
	LastFailureAt        *time.Time
	LastCollectionAt     *time.Time
	LastResult           vo.CollectionResult
	LastErrorCategory    vo.ErrorCategory
	LastErrorMessage     string
	OpenIncidentID       *uint

	// Latest valid sample (kept when a later collection fails).
	LastSampleAt   *time.Time
	CPUPercent     *float64
	MemoryPercent  *float64
	SwapPercent    *float64
	DiskMaxPercent *float64
	Load1          *float64
	CPUCount       *int
	IowaitPercent  *float64
	Load5          *float64
	Load15         *float64
	MemTotalBytes  *int64
	MemAvailBytes  *int64
	SwapTotalBytes *int64
	SwapUsedBytes  *int64
	// The fullest filesystem: mount point and free space.
	DiskMaxMount      string
	DiskMaxAvailBytes *int64
	BootTime          *time.Time
	LastDurationMS    *int64

	// System information from the latest valid sample.
	Hostname      string
	OSName        string
	KernelVersion string
	Architecture  string
	UptimeSeconds *int64

	// Raw CPU counters of the previous sample (see monitoring.CPUPercent).
	PrevCPUTotal  *uint64
	PrevCPUIdle   *uint64
	PrevBootTime  *int64
	PrevCPUIowait *uint64
	// Previous disk/network counters (monitoring.IOBaseline as JSON; the
	// monitoring package imports entity, so it is kept raw here).
	PrevIO []byte `gorm:"type:jsonb"`

	UpdatedAt time.Time
}

// TableName pins the table name.
func (ServerStatus) TableName() string { return "server_statuses" }
