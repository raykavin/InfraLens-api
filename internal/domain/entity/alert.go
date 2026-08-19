package entity

import (
	"time"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Alert is one condition (server + kind + resource) that crossed a
// threshold. A partial unique index keeps a single open alert per
// condition. Append-only history: pruned by retention once resolved.
type Alert struct {
	ID         uint `gorm:"primaryKey"`
	ServerID   uint
	Server     *Server `gorm:"foreignKey:ServerID"`
	Kind       vo.AlertKind
	Resource   string // mount point for disk/inodes, empty otherwise
	Severity   vo.Severity
	Status     string // open | resolved
	Value      float64
	Threshold  float64
	Message    string
	OpenedAt   time.Time
	LastSeenAt time.Time
	ResolvedAt *time.Time
	Resolution string // recovered | monitoring_stopped
	CreatedAt  time.Time
	UpdatedAt  time.Time
	// ContainerID is the latest container instance of a Docker alert's
	// identity, filled by queries for navigation; never persisted.
	ContainerID *uint `gorm:"-"`
}

// Alert statuses.
const (
	AlertOpen     = "open"
	AlertResolved = "resolved"
)

// AlertEvent records a change of an alert: opened, escalated, lowered,
// resolved.
type AlertEvent struct {
	ID         uint64 `gorm:"primaryKey"`
	AlertID    uint
	Event      string
	Severity   vo.Severity
	Value      float64
	Threshold  float64
	OccurredAt time.Time
}

// Alert event names.
const (
	AlertEventOpened    = "opened"
	AlertEventEscalated = "escalated"
	AlertEventLowered   = "lowered"
	AlertEventResolved  = "resolved"
)
