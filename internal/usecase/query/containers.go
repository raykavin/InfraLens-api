package query

import (
	"context"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
)

// ContainerEventsLimit caps the lifecycle events returned with a container.
const ContainerEventsLimit = 200

// ContainerDetail is one container instance with its preferences, the
// Docker state of its server and its latest lifecycle events.
type ContainerDetail struct {
	Container     *entity.Container
	ExpectRunning bool
	IgnoreAlerts  bool
	// UnhealthyAlerts is the container's own choice (nil follows the
	// global setting, UnhealthyAlertsGlobal).
	UnhealthyAlerts       *bool
	UnhealthyAlertsGlobal bool
	Docker                *entity.DockerStatus
	Events                []entity.ContainerEvent
}

// ContainerHistory is the bucketed metrics of one container instance.
type ContainerHistory struct {
	From          time.Time              `json:"from"`
	To            time.Time              `json:"to"`
	BucketSeconds int64                  `json:"bucket_seconds"`
	Points        []port.ContainerBucket `json:"points"`
}

// DockerOverview is the Docker state of one server.
type DockerOverview struct {
	Server *entity.Server
	Status *entity.DockerStatus
}

// SearchContainers lists containers across servers.
func (s *Service) SearchContainers(ctx context.Context, f port.ContainerFilter, page pagination.Page,
	sorts []pagination.Sort) (pagination.Result[port.ContainerListItem], error) {
	return s.Containers.Search(ctx, f, page, sorts)
}

// GetContainer returns a container with its preferences and events.
func (s *Service) GetContainer(ctx context.Context, id uint) (*ContainerDetail, error) {
	c, err := s.Containers.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	d := &ContainerDetail{Container: c}
	policies, err := s.Containers.Policies(ctx, c.ServerID)
	if err != nil {
		return nil, err
	}
	for _, p := range policies {
		if p.IdentityKey == c.IdentityKey {
			d.ExpectRunning, d.IgnoreAlerts, d.UnhealthyAlerts = p.ExpectRunning, p.IgnoreAlerts, p.UnhealthyAlerts
		}
	}
	d.UnhealthyAlertsGlobal = s.Settings.Current().Docker.Alerts.Unhealthy
	if d.Docker, err = s.DockerStatuses.Get(ctx, c.ServerID); err != nil {
		return nil, err
	}
	if d.Events, err = s.Containers.Events(ctx, id, ContainerEventsLimit); err != nil {
		return nil, err
	}
	return d, nil
}

// ContainerHistory returns the metrics of one container in a period
// (req.ServerID holds the container ID).
func (s *Service) ContainerHistory(ctx context.Context, req HistoryRequest) (*ContainerHistory, error) {
	from, to, bucket, err := s.period(req)
	if err != nil {
		return nil, err
	}
	bucket = max(bucket, s.dockerInterval())
	if _, err := s.Containers.GetByID(ctx, req.ServerID); err != nil {
		return nil, err
	}
	rows, err := s.Containers.History(ctx, req.ServerID, from, to, bucket)
	if err != nil {
		return nil, err
	}
	byStart := make(map[int64]port.ContainerBucket, len(rows))
	for _, r := range rows {
		byStart[r.Start.Unix()] = r
	}
	starts := bucketStarts(from, to, bucket)
	points := make([]port.ContainerBucket, 0, len(starts))
	for _, t := range starts {
		b := byStart[t.Unix()]
		b.Start = t
		points = append(points, b)
	}
	return &ContainerHistory{
		From:          from,
		To:            to,
		BucketSeconds: int64(bucket / time.Second),
		Points:        points,
	}, nil
}

// Docker returns the Docker state of a server.
func (s *Service) Docker(ctx context.Context, serverID uint) (*DockerOverview, error) {
	srv, err := s.Servers.GetByID(ctx, serverID)
	if err != nil {
		return nil, err
	}
	st, err := s.DockerStatuses.Get(ctx, serverID)
	if err != nil {
		return nil, err
	}
	return &DockerOverview{
		Server: srv,
		Status: st,
	}, nil
}
