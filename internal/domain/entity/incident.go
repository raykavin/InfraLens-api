package entity

import (
	"time"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// Incident is a confirmed period of observed unavailability.
// Append-only history: no soft delete, pruned by retention once closed.
type Incident struct {
	ID             uint `gorm:"primaryKey"`
	ServerID       uint
	Server         *Server `gorm:"foreignKey:ServerID"`
	Status         string  // open | resolved
	Cause          vo.ErrorCategory
	LastSuccessAt  *time.Time
	FirstFailureAt time.Time
	ConfirmedAt    time.Time
	EndedAt        *time.Time
	// Resolution tells how the incident ended: recovered (successful
	// collections) or monitoring_stopped (disabled or archived).
	Resolution   string
	FailureCount int
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Incident statuses and resolutions.
const (
	IncidentOpen     = "open"
	IncidentResolved = "resolved"

	ResolutionRecovered         = "recovered"
	ResolutionMonitoringStopped = "monitoring_stopped"
)

// Duration returns the observed duration, up to now for open incidents.
func (i Incident) Duration(now time.Time) time.Duration {
	end := now
	if i.EndedAt != nil {
		end = *i.EndedAt
	}
	return end.Sub(i.FirstFailureAt)
}
