package presentation

import (
	"time"

	"github.com/raykavin/infra-lens/internal/domain/docker"
	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/query"
)

// dockerStale reports whether the inventory is outdated: the last Docker
// collection did not succeed, or none succeeded for 2.5 intervals.
func dockerStale(state string, lastSuccess *time.Time, now time.Time, interval time.Duration) bool {
	if lastSuccess == nil {
		return false // nothing collected yet: nothing to call stale
	}
	return (state != entity.DockerOK && state != entity.DockerPartial) || now.Sub(*lastSuccess) > interval*5/2
}

// DockerStatus maps the Docker state of a server; disabled overrides the
// stored state when Docker monitoring is off.
func DockerStatus(st *entity.DockerStatus, srv *entity.Server, now time.Time, interval time.Duration) dto.DockerStatus {
	state := st.State
	if srv != nil && !srv.IsDockerMonitored() {
		state = entity.DockerDisabled
	}
	return dto.DockerStatus{
		State:               state,
		Stale:               dockerStale(state, st.LastSuccessAt, now, interval),
		EngineVersion:       st.EngineVersion,
		APIVersion:          st.APIVersion,
		HostCPUs:            st.HostCPUs,
		HostMemoryBytes:     st.HostMemoryBytes,
		LastCollectionAt:    st.LastCollectionAt,
		LastSuccessAt:       st.LastSuccessAt,
		LastErrorCategory:   string(st.LastErrorCategory),
		LastErrorMessage:    st.LastErrorMessage,
		ConsecutiveFailures: st.ConsecutiveFailures,
		DurationMS:          st.DurationMS,
		ContainersTotal:     st.ContainersTotal,
		ContainersRunning:   st.ContainersRunning,
		ContainersUnhealthy: st.ContainersUnhealthy,
		StatsMissing:        st.StatsMissing,
	}
}

// ServerDocker maps the Docker overview of a server.
func ServerDocker(d *query.DockerOverview, now time.Time, interval time.Duration) dto.ServerDocker {
	return dto.ServerDocker{
		ServerID: d.Server.ID,
		Enabled:  d.Server.DockerEnabled,
		Status:   DockerStatus(d.Status, d.Server, now, interval),
	}
}

func container(c entity.Container) dto.Container {
	src := ""
	switch {
	case c.MemLimit == nil:
	case c.MemoryLimit != nil:
		src = "explicit"
	default:
		src = "host"
	}
	return dto.Container{
		ID:               c.ID,
		ServerID:         c.ServerID,
		Server:           ServerRef(c.Server),
		ContainerID:      c.ContainerID,
		Name:             c.Name,
		IdentityKey:      c.IdentityKey,
		Image:            c.Image,
		ImageTag:         c.ImageTag,
		ImageID:          c.ImageID,
		ComposeProject:   c.ComposeProject,
		ComposeService:   c.ComposeService,
		State:            c.State,
		Health:           c.Health,
		CreatedAt:        c.DockerCreatedAt,
		StartedAt:        c.StartedAt,
		FinishedAt:       c.FinishedAt,
		ExitCode:         c.ExitCode,
		RestartCount:     c.RestartCount,
		RestartPolicy:    c.RestartPolicy,
		CPULimit:         c.CPULimit,
		MemoryLimitBytes: c.MemoryLimit,
		ReplacesID:       c.ReplacesID,
		FirstSeenAt:      c.FirstSeenAt,
		LastSeenAt:       c.LastSeenAt,
		RemovedAt:        c.RemovedAt,
		LastSampleAt:     c.LastSampleAt,
		CPUPercent:       c.CPUPercent,
		CPUCapacity:      c.CPUCapacity,
		MemUsedBytes:     c.MemUsedBytes,
		MemLimitBytes:    c.MemLimit,
		MemLimitSource:   src,
		MemPercent:       c.MemPercent,
		NetRxRate:        c.NetRxRate,
		NetTxRate:        c.NetTxRate,
		BlkReadRate:      c.BlkReadRate,
		BlkWriteRate:     c.BlkWriteRate,
		PIDs:             c.PIDs,
	}
}

// ContainerListItem maps a list row; stale is computed from now and the
// Docker interval.
func ContainerListItem(now time.Time, interval time.Duration) func(port.ContainerListItem) dto.Container {
	return func(it port.ContainerListItem) dto.Container {
		out := container(it.Container)
		out.ExpectRunning, out.IgnoreAlerts, out.DockerState = it.ExpectRunning, it.IgnoreAlerts, it.DockerState
		out.UnhealthyAlerts = it.UnhealthyAlerts
		out.Stale = it.Container.RemovedAt == nil && dockerStale(it.DockerState, it.DockerLastSuccessAt, now, interval)
		return out
	}
}

// ContainerDetail maps a container with its configuration and events.
func ContainerDetail(
	d *query.ContainerDetail,
	now time.Time,
	interval time.Duration,
) dto.ContainerDetail {
	st := DockerStatus(d.Docker, d.Container.Server, now, interval)

	c := container(*d.Container)
	c.ExpectRunning = d.ExpectRunning
	c.IgnoreAlerts = d.IgnoreAlerts
	c.DockerState = st.State
	c.UnhealthyAlerts = d.UnhealthyAlerts
	c.Stale = d.Container.RemovedAt == nil && st.Stale

	return dto.ContainerDetail{
		Container:             c,
		Ports:                 orEmpty(d.Container.Ports),
		Networks:              orEmpty(d.Container.Networks),
		Mounts:                orEmpty(d.Container.Mounts),
		Docker:                st,
		UnhealthyAlertsGlobal: d.UnhealthyAlertsGlobal,
		Events: Map(d.Events, func(e entity.ContainerEvent) dto.ContainerEvent {
			return dto.ContainerEvent{
				Kind:       e.Kind,
				Source:     e.Source,
				OccurredAt: e.OccurredAt,
				NotBefore:  e.NotBefore,
				From:       e.FromValue,
				To:         e.ToValue,
				Count:      e.Count,
			}
		}),
	}
}
func orEmpty[T docker.Port | docker.Network | docker.Mount](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}
