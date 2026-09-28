package query

import (
	"time"

	"github.com/raykavin/infra-lens/internal/port"
)

// Service answers read-only queries.
type Service struct {
	Overviews   port.OverviewReader
	Servers     port.ServerRepository
	Collections port.CollectionRepository
	Incidents   port.IncidentRepository
	Alerts      port.AlertRepository
	Containers  port.ContainerRepository
	// DockerStatuses holds the Docker collection state per server.
	DockerStatuses port.DockerStatusRepository
	// Settings gives the collection intervals: the smallest useful bucket
	// and the base of the availability methodology.
	Settings port.Settings
	Now      func() time.Time
}

func (s *Service) interval() time.Duration { return s.Settings.Current().Monitoring.CollectInterval }

func (s *Service) dockerInterval() time.Duration { return s.Settings.Current().Docker.CollectInterval }

// Point limits for history queries.
const (
	DefaultMaxPoints = 300
	MaxPointsCap     = 1000
	MaxRange         = 366 * 24 * time.Hour
)
