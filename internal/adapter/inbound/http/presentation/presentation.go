package presentation

import (
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/dto"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
	"github.com/raykavin/infra-lens/internal/usecase/keyinstall"
	"github.com/raykavin/infra-lens/internal/usecase/query"
	"github.com/raykavin/infra-lens/internal/usecase/server"
)

// Map converts a slice.
func Map[T, U any](in []T, fn func(T) U) []U {
	out := make([]U, len(in))
	for i, v := range in {
		out[i] = fn(v)
	}
	return out
}

// PageOf converts a page of results.
func PageOf[T, U any](r pagination.Result[T], fn func(T) U) dto.Page[U] {
	return dto.Page[U]{
		Data:       Map(r.Data, fn),
		Total:      r.Total,
		Page:       r.Page,
		PerPage:    r.PerPage,
		TotalPages: r.TotalPages,
		HasNext:    r.HasNext,
		HasPrev:    r.HasPrev,
	}
}

// CredentialRef identifies a credential.
func CredentialRef(c *entity.Credential) *dto.CredentialRef {
	if c == nil {
		return nil
	}
	return &dto.CredentialRef{
		ID:          c.ID,
		Name:        c.Name,
		Fingerprint: c.Fingerprint,
		Status:      string(c.Status),
	}
}

// ServerRef identifies a server.
func ServerRef(s *entity.Server) *dto.ServerRef {
	if s == nil {
		return nil
	}
	return &dto.ServerRef{
		ID:   s.ID,
		Name: s.Name,
		Host: s.Host,
	}
}

// Server maps a server.
func Server(s entity.Server) dto.Server {
	tags := []string(s.Tags)
	if tags == nil {
		tags = []string{}
	}
	return dto.Server{
		ID:                        s.ID,
		Name:                      s.Name,
		Description:               s.Description,
		Host:                      s.Host,
		Port:                      s.Port,
		Username:                  s.Username,
		CredentialID:              s.CredentialID,
		Credential:                CredentialRef(s.Credential),
		Tags:                      tags,
		MonitoringEnabled:         s.MonitoringEnabled,
		DockerEnabled:             s.DockerEnabled,
		ArchivedAt:                s.ArchivedAt,
		HostKeyStatus:             string(s.HostKeyStatus),
		HostKeyFingerprint:        s.HostKeyFingerprint,
		PendingHostKeyFingerprint: s.PendingHostKeyFingerprint,
		HostKeyVerifiedAt:         s.HostKeyVerifiedAt,
		CreatedAt:                 s.CreatedAt,
		UpdatedAt:                 s.UpdatedAt,
	}
}

// Status maps a server status.
func Status(st *entity.ServerStatus, stale bool) dto.Status {
	if st == nil {
		return dto.Status{State: "pending"}
	}
	return dto.Status{
		State:               string(st.State),
		ConsecutiveFailures: st.ConsecutiveFailures,
		FirstFailureAt:      st.FirstFailureAt,
		LastSuccessAt:       st.LastSuccessAt,
		LastFailureAt:       st.LastFailureAt,
		LastCollectionAt:    st.LastCollectionAt,
		LastResult:          string(st.LastResult),
		LastErrorCategory:   string(st.LastErrorCategory),
		LastErrorMessage:    st.LastErrorMessage,
		OpenIncidentID:      st.OpenIncidentID,
		LastSampleAt:        st.LastSampleAt,
		Stale:               stale,
		CPUPercent:          st.CPUPercent,
		MemoryPercent:       st.MemoryPercent,
		SwapPercent:         st.SwapPercent,
		DiskMaxPercent:      st.DiskMaxPercent,
		Load1:               st.Load1,
		CPUCount:            st.CPUCount,
		Hostname:            st.Hostname,
		OSName:              st.OSName,
		KernelVersion:       st.KernelVersion,
		Architecture:        st.Architecture,
		UptimeSeconds:       st.UptimeSeconds,
		IowaitPercent:       st.IowaitPercent,
		Load5:               st.Load5,
		Load15:              st.Load15,
		MemTotalBytes:       st.MemTotalBytes,
		MemAvailBytes:       st.MemAvailBytes,
		SwapTotalBytes:      st.SwapTotalBytes,
		SwapUsedBytes:       st.SwapUsedBytes,
		DiskMaxMount:        st.DiskMaxMount,
		DiskMaxAvailBytes:   st.DiskMaxAvailBytes,
		BootTime:            st.BootTime,
		LastDurationMS:      st.LastDurationMS,
	}
}

// ServerListItem maps a list row; stale is computed from now and interval.
func ServerListItem(now time.Time, interval, dockerInterval time.Duration) func(port.ServerListItem) dto.ServerListItem {
	return func(it port.ServerListItem) dto.ServerListItem {
		out := dto.ServerListItem{
			Server:        Server(it.Server),
			Status:        Status(it.Status, server.IsStale(it.Status, now, interval)),
			OpenWarnings:  it.OpenWarnings,
			OpenCriticals: it.OpenCriticals,
		}
		if it.Server.IsDockerMonitored() && it.Docker != nil {
			d := DockerStatus(it.Docker, &it.Server, now, dockerInterval)
			out.Docker = &dto.DockerSummary{
				State:     d.State,
				Stale:     d.Stale,
				Total:     d.ContainersTotal,
				Running:   d.ContainersRunning,
				Unhealthy: d.ContainersUnhealthy,
			}
		}
		return out
	}
}

// Filesystem maps a filesystem sample.
func Filesystem(f entity.FilesystemSample) dto.Filesystem {
	return dto.Filesystem{
		MountPoint:    f.MountPoint,
		Device:        f.Device,
		FSType:        f.FSType,
		SizeBytes:     f.SizeBytes,
		UsedBytes:     f.UsedBytes,
		AvailBytes:    f.AvailBytes,
		UsedPercent:   f.UsedPercent,
		InodesTotal:   f.InodesTotal,
		InodesUsed:    f.InodesUsed,
		InodesPercent: f.InodesPercent,
		CollectedAt:   f.CollectedAt,
	}
}

// Collection maps a collection attempt.
func Collection(c entity.Collection) dto.Collection {
	missing := []string(c.Missing)
	if missing == nil {
		missing = []string{}
	}
	return dto.Collection{
		ID:            c.ID,
		StartedAt:     c.StartedAt,
		FinishedAt:    c.FinishedAt,
		DurationMS:    c.DurationMS,
		Result:        string(c.Result),
		ErrorCategory: string(c.ErrorCategory),
		ErrorMessage:  c.ErrorMessage,
		Missing:       missing,
		CPUPercent:    c.CPUPercent,
		MemPercent:    c.MemPercent,
		SwapPercent:   c.SwapPercent,
		Load1:         c.Load1,
		Load5:         c.Load5,
		Load15:        c.Load15,
		MemTotalBytes: c.MemTotalBytes,
		MemUsedBytes:  c.MemUsedBytes,
		SwapTotal:     c.SwapTotalBytes,
		SwapUsed:      c.SwapUsedBytes,
		UptimeSeconds: c.UptimeSeconds,
	}
}

// KeyInstallation maps a key installation state.
func KeyInstallation(k entity.KeyInstallation) dto.KeyInstallation {
	return dto.KeyInstallation{
		ServerID:     k.ServerID,
		CredentialID: k.CredentialID,
		RemoteUser:   k.RemoteUser,
		Status:       k.Status,
		LastError:    k.LastError,
		InstalledAt:  k.InstalledAt,
		VerifiedAt:   k.VerifiedAt,
		RemovedAt:    k.RemovedAt,
		UpdatedAt:    k.UpdatedAt,
	}
}

// ServerDetail maps the server page.
func ServerDetail(d *server.Detail) dto.ServerDetail {
	return dto.ServerDetail{
		Server:        Server(d.Server),
		Status:        Status(d.Status, d.Stale),
		Filesystems:   Map(d.Filesystems, Filesystem),
		Installations: Map(d.Installations, KeyInstallation),
		Disks: Map(d.Disks, func(x entity.DiskIOSample) dto.DiskIO {
			return dto.DiskIO{
				Device:       x.Device,
				ReadRate:     x.ReadRate,
				WriteRate:    x.WriteRate,
				ReadOpsRate:  x.ReadOpsRate,
				WriteOpsRate: x.WriteOpsRate,
				CollectedAt:  x.CollectedAt,
			}
		}),
		Interfaces: Map(d.Interfaces, func(x entity.NetSample) dto.NetInterface {
			return dto.NetInterface{
				Interface:   x.Interface,
				RxRate:      x.RxRate,
				TxRate:      x.TxRate,
				RxErrors:    x.RxErrors,
				TxErrors:    x.TxErrors,
				RxDrops:     x.RxDrops,
				TxDrops:     x.TxDrops,
				CollectedAt: x.CollectedAt,
			}
		}),
		Recent: Map(d.Recent, Collection),
	}
}

// HostKeyCheck maps a host key check.
func HostKeyCheck(c *server.HostKeyCheck) dto.HostKeyCheck {
	return dto.HostKeyCheck{
		Status:               string(c.Status),
		PresentedFingerprint: c.Presented.Fingerprint,
		PresentedAlgorithm:   c.Presented.Algorithm,
		TrustedFingerprint:   c.TrustedFingerprint,
	}
}

// ConnectionResult maps a connection test.
func ConnectionResult(r *server.ConnectionResult) dto.ConnectionResult {
	return dto.ConnectionResult{
		OK:                   r.OK,
		Category:             string(r.Category),
		Message:              r.Message,
		HostKeyStatus:        string(r.HostKeyStatus),
		PresentedFingerprint: r.PresentedFingerprint,
		DurationMS:           r.DurationMS,
	}
}

// Credential maps a credential without key material.
func Credential(c entity.Credential) dto.Credential {
	return dto.Credential{
		ID:            c.ID,
		Name:          c.Name,
		Description:   c.Description,
		Algorithm:     c.Algorithm,
		PublicKey:     c.PublicKey,
		Fingerprint:   c.Fingerprint,
		Origin:        c.Origin,
		Status:        string(c.Status),
		RotatedFromID: c.RotatedFromID,
		DisabledAt:    c.DisabledAt,
		CreatedAt:     c.CreatedAt,
		UpdatedAt:     c.UpdatedAt,
	}
}

// CredentialListItem maps a credential row with its usage count.
func CredentialListItem(it port.CredentialListItem) dto.Credential {
	c := Credential(it.Credential)
	n := it.ServerCount
	c.ServerCount = &n
	return c
}

// CredentialDetail maps a credential with its usage.
func CredentialDetail(d *credential.Detail) dto.CredentialDetail {
	return dto.CredentialDetail{
		Credential:    Credential(d.Credential),
		Servers:       Map(d.Servers, func(s entity.Server) dto.ServerRef { return *ServerRef(&s) }),
		Installations: Map(d.Installations, KeyInstallation),
	}
}

// Alert maps an alert.
func Alert(a entity.Alert) dto.Alert {
	return dto.Alert{
		ID:          a.ID,
		Server:      ServerRef(a.Server),
		ServerID:    a.ServerID,
		Kind:        string(a.Kind),
		Resource:    a.Resource,
		Severity:    string(a.Severity),
		Status:      a.Status,
		Value:       a.Value,
		Threshold:   a.Threshold,
		Message:     a.Message,
		OpenedAt:    a.OpenedAt,
		LastSeenAt:  a.LastSeenAt,
		ResolvedAt:  a.ResolvedAt,
		Resolution:  a.Resolution,
		ContainerID: a.ContainerID,
	}
}

// AlertDetail maps an alert with its history.
func AlertDetail(d *query.AlertDetail) dto.AlertDetail {
	return dto.AlertDetail{
		Alert: Alert(*d.Alert),
		Events: Map(d.Events, func(e entity.AlertEvent) dto.AlertEvent {
			return dto.AlertEvent{
				Event:      e.Event,
				Severity:   string(e.Severity),
				Value:      e.Value,
				Threshold:  e.Threshold,
				OccurredAt: e.OccurredAt,
			}
		}),
	}
}

// Incident maps an incident; open incidents last until now.
func Incident(now time.Time) func(entity.Incident) dto.Incident {
	return func(i entity.Incident) dto.Incident {
		return dto.Incident{
			ID:              i.ID,
			Server:          ServerRef(i.Server),
			ServerID:        i.ServerID,
			Status:          i.Status,
			Cause:           string(i.Cause),
			CauseMessage:    i.Cause.Message(),
			LastSuccessAt:   i.LastSuccessAt,
			FirstFailureAt:  i.FirstFailureAt,
			ConfirmedAt:     i.ConfirmedAt,
			EndedAt:         i.EndedAt,
			Resolution:      i.Resolution,
			FailureCount:    i.FailureCount,
			DurationSeconds: int64(i.Duration(now) / time.Second),
		}
	}
}

// AuditEvent maps an audit event.
func AuditEvent(e entity.AuditEvent) dto.AuditEvent {
	return dto.AuditEvent{
		ID:          e.ID,
		OccurredAt:  e.OccurredAt,
		Operation:   e.Operation,
		TargetType:  e.TargetType,
		TargetID:    e.TargetID,
		TargetLabel: e.TargetLabel,
		Result:      e.Result,
		Detail:      e.Detail,
		Actor:       e.Actor,
	}
}

// BulkInstall maps the start of a bulk key install.
func BulkInstall(r *keyinstall.BulkResult) dto.BulkInstall {
	return dto.BulkInstall{
		Operations: append([]*keyinstall.Operation{}, r.Operations...),
		Skipped: Map(r.Skipped, func(s keyinstall.SkippedServer) dto.RotationSkip {
			return dto.RotationSkip{
				ServerID: s.ServerID,
				Name:     s.Name,
				Reason:   s.Reason,
			}
		}),
	}
}

// Rotation maps the start of a rotation.
func Rotation(r *keyinstall.RotationResult) dto.Rotation {
	return dto.Rotation{
		Credential: Credential(*r.Credential),
		Operations: append([]*keyinstall.Operation{}, r.Operations...),
		Skipped: Map(r.Skipped, func(s keyinstall.SkippedServer) dto.RotationSkip {
			return dto.RotationSkip{
				ServerID: s.ServerID,
				Name:     s.Name,
				Reason:   s.Reason,
			}
		}),
	}
}
