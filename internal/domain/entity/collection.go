package entity

import (
	"time"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Collection is one collection attempt and its metrics: a row of the
// time series. Nil metric fields mean "unavailable" in that attempt.
// Append-only history: no soft delete, pruned by retention.
type Collection struct {
	ID            uint64 `gorm:"primaryKey"`
	ServerID      uint
	StartedAt     time.Time
	FinishedAt    time.Time
	DurationMS    int64
	Result        vo.CollectionResult
	ErrorCategory vo.ErrorCategory
	ErrorMessage  string
	// Missing lists metric groups that were unavailable in a partial result.
	Missing vo.Tags `gorm:"type:jsonb"`

	CPUPercent     *float64
	CPUIowait      *float64 `gorm:"column:cpu_iowait_percent"`
	CPUCount       *int
	Load1          *float64
	Load5          *float64
	Load15         *float64
	MemTotalBytes  *int64
	MemUsedBytes   *int64
	MemAvailBytes  *int64
	MemPercent     *float64
	SwapTotalBytes *int64
	SwapUsedBytes  *int64
	SwapPercent    *float64
	UptimeSeconds  *int64

	Filesystems []FilesystemSample `gorm:"foreignKey:CollectionID"`
	Disks       []DiskIOSample     `gorm:"foreignKey:CollectionID"`
	Interfaces  []NetSample        `gorm:"foreignKey:CollectionID"`
}

// FilesystemSample is one filesystem in a collection.
type FilesystemSample struct {
	ID            uint64 `gorm:"primaryKey"`
	CollectionID  uint64
	ServerID      uint
	CollectedAt   time.Time
	Device        string
	MountPoint    string
	FSType        string `gorm:"column:fs_type"`
	SizeBytes     int64
	UsedBytes     int64
	AvailBytes    int64
	UsedPercent   float64
	InodesTotal   *int64
	InodesUsed    *int64
	InodesFree    *int64
	InodesPercent *float64
}

// DiskIOSample is the I/O of one whole physical disk in a collection.
// Nil rates are unavailable (first reading, reboot, counter reset).
type DiskIOSample struct {
	ID           uint64 `gorm:"primaryKey"`
	CollectionID uint64
	ServerID     uint
	CollectedAt  time.Time
	Device       string
	ReadRate     *float64
	WriteRate    *float64
	ReadOpsRate  *float64
	WriteOpsRate *float64
}

// NetSample is the traffic of one network interface in a collection.
// Errors and drops are counts since the previous reading.
type NetSample struct {
	ID           uint64 `gorm:"primaryKey"`
	CollectionID uint64
	ServerID     uint
	CollectedAt  time.Time
	Interface    string
	RxRate       *float64
	TxRate       *float64
	RxErrors     *int64
	TxErrors     *int64
	RxDrops      *int64
	TxDrops      *int64
}
