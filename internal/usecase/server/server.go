package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/domain/monitoring"
	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/usecase/audit"
	"github.com/raykavin/infra-lens/internal/usecase/credential"
)

// Service holds the server use cases.
type Service struct {
	Servers     port.ServerRepository
	Statuses    port.StatusRepository
	Credentials port.CredentialRepository
	Incidents   port.IncidentRepository
	Alerts      port.AlertRepository
	Collections port.CollectionRepository
	Installs    port.KeyInstallationRepository
	Docker      port.DockerStatusRepository
	Containers  port.ContainerRepository
	Scanner     port.HostKeyScanner
	SSH         port.KeyInstaller
	Creds       *credential.Service
	Evaluator   *monitoring.Evaluator
	Tx          port.TransactionRunner
	Audit       *audit.Recorder
	Events      port.EventPublisher
	Log         port.Logger
	Now         func() time.Time
	// Settings gives the collection interval, used to flag stale samples.
	Settings port.Settings
}

// Input is the editable registration of a server.
type Input struct {
	Name              string
	Description       string
	Host              string
	Port              int
	Username          string
	CredentialID      *uint
	Tags              []string
	MonitoringEnabled bool
}

var (
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	usernameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)
	tagRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:/-]{0,39}$`)
)

// ErrHostKeyPending is returned when trusting a fingerprint that is not
// the one the server presented in the last check.
var ErrHostKeyPending = errors.New("fingerprint does not match the key presented by the server; check the host key again")

func (s *Service) validate(ctx context.Context, in *Input) error {
	v := &errs.ValidationError{}
	in.Name, in.Description = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description)
	in.Host, in.Username = strings.TrimSpace(in.Host), strings.TrimSpace(in.Username)
	switch {
	case in.Name == "":
		v.Add("name", "is required")
	case utf8.RuneCountInString(in.Name) > 100:
		v.Add("name", "is too long")
	}
	if utf8.RuneCountInString(in.Description) > 1000 {
		v.Add("description", "is too long")
	}
	if net.ParseIP(in.Host) == nil && (len(in.Host) > 253 || !hostnameRe.MatchString(in.Host)) {
		v.Add("host", "must be a valid hostname or IP address")
	}
	if in.Port == 0 {
		in.Port = entity.DefaultSSHPort
	}
	if in.Port < 1 || in.Port > 65535 {
		v.Add("port", "must be between 1 and 65535")
	}
	if !usernameRe.MatchString(in.Username) {
		v.Add("username", "must be a valid Linux user name")
	}
	tags := vo.NormalizeTags(in.Tags)
	if len(tags) > 20 {
		v.Add("tags", "at most 20 tags")
	}
	for _, t := range tags {
		if !tagRe.MatchString(t) {
			v.Add("tags", fmt.Sprintf("invalid tag %q (letters, digits and _ . : / -, up to 40 characters)", t))
			break
		}
	}
	in.Tags = tags
	if in.CredentialID != nil {
		if _, err := s.Credentials.GetByID(ctx, *in.CredentialID); errors.Is(err, errs.ErrNotFound) {
			v.Add("credential_id", "credential not found")
		} else if err != nil {
			return err
		}
	}
	return v.OrNil()
}

func (s *Service) changed(id uint) {
	s.Events.Publish(port.Event{
		Type:     port.EventServerChanged,
		ServerID: id,
		At:       s.Now(),
	})
}

// stopMonitoring puts the status in "disabled" and closes what was open:
// the incident and the alerts end with resolution "monitoring_stopped".
// History is kept.
func (s *Service) stopMonitoring(ctx context.Context, serverID uint) error {
	now := s.Now()
	err := s.Tx.RunInTransaction(ctx, func(ctx context.Context) error {
		st, err := s.Statuses.Get(ctx, serverID)
		if err != nil {
			return err
		}
		if inc, err := s.Incidents.GetOpen(ctx, serverID); err == nil {
			inc.Status, inc.EndedAt, inc.Resolution = entity.IncidentResolved, &now, entity.ResolutionMonitoringStopped
			if err := s.Incidents.Update(ctx, inc); err != nil {
				return err
			}
		} else if !errors.Is(err, errs.ErrNotFound) {
			return err
		}
		if err := s.resolveAlerts(ctx, serverID, func(entity.Alert) bool { return true }); err != nil {
			return err
		}
		monitoring.ResetForDisabled(st)
		return s.Statuses.Save(ctx, st)
	})
	if err != nil {
		return err
	}
	s.Evaluator.Forget(serverID)
	s.Events.Publish(port.Event{
		Type:     port.EventAlertChanged,
		ServerID: serverID,
		At:       now,
	})
	s.Events.Publish(port.Event{
		Type:     port.EventIncidentChanged,
		ServerID: serverID,
		At:       now,
	})
	return nil
}

// startMonitoring resets the status to "pending" until the next collection.
func (s *Service) startMonitoring(ctx context.Context, serverID uint) error {
	st, err := s.Statuses.Get(ctx, serverID)
	if err != nil {
		return err
	}
	st.State = vo.AvailabilityPending
	return s.Statuses.Save(ctx, st)
}

// resolveAlerts closes the open alerts of a server selected by match with
// resolution "monitoring_stopped".
func (s *Service) resolveAlerts(ctx context.Context, serverID uint, match func(entity.Alert) bool) error {
	now := s.Now()
	open, err := s.Alerts.ListOpen(ctx, serverID)
	if err != nil {
		return err
	}
	for i := range open {
		a := &open[i]
		if !match(*a) {
			continue
		}
		a.Status, a.ResolvedAt, a.Resolution = entity.AlertResolved, &now, entity.ResolutionMonitoringStopped
		if err := s.Alerts.Update(ctx, a); err != nil {
			return err
		}
		if err := s.Alerts.AddEvent(ctx, &entity.AlertEvent{
			AlertID:    a.ID,
			Event:      entity.AlertEventResolved,
			Severity:   a.Severity,
			Value:      a.Value,
			Threshold:  a.Threshold,
			OccurredAt: now,
		}); err != nil {
			return err
		}
	}
	return nil
}

// IsStale reports whether the latest valid sample is outdated: the last
// attempt failed or no valid sample arrived for 2.5 intervals.
func IsStale(st *entity.ServerStatus, now time.Time, interval time.Duration) bool {
	if st == nil || st.LastSampleAt == nil {
		return false
	}
	return st.LastResult == vo.ResultFailure || now.Sub(*st.LastSampleAt) > interval*5/2
}

func label(srv *entity.Server) string {
	return srv.Name + " (" + net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port)) + ")"
}
