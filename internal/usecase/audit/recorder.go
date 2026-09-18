package audit

import (
	"context"
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/entity"
	"github.com/raykavin/infra-lens/internal/port"
	"github.com/raykavin/infra-lens/internal/userctx"
)

// Recorder writes audit events. A failure to record never fails the
// administrative operation itself; it is logged instead.
type Recorder struct {
	Repo port.AuditRepository
	Log  port.Logger
	Now  func() time.Time
}

// Record stores one event. detail must already be free of secrets.
func (r *Recorder) Record(ctx context.Context, operation, targetType string, targetID *uint, label string, opErr error, detail string) {
	ev := &entity.AuditEvent{
		OccurredAt:  r.Now(),
		Operation:   operation,
		TargetType:  targetType,
		TargetID:    targetID,
		TargetLabel: label,
		Result:      entity.AuditSuccess,
		Detail:      detail,
	}
	if opErr != nil {
		ev.Result = entity.AuditFailure
	}
	if a, ok := userctx.ActorFrom(ctx); ok {
		ev.ActorUserID, ev.Actor = &a.UserID, a.Name
	}
	// Detached from the request so a cancelled request still leaves a trace.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := r.Repo.Insert(ctx, ev); err != nil {
		r.Log.WithError(err).WithField("operation", operation).Error("audit event not recorded")
	}
}

// Search lists audit events, newest first.
func (r *Recorder) Search(ctx context.Context, query string, page pagination.Page) (pagination.Result[entity.AuditEvent], error) {
	return r.Repo.Search(ctx, query, page)
}
