package entity

import "time"

// AuditEvent records an administrative operation. There is no user
// identity in this version, so none is recorded or invented.
type AuditEvent struct {
	ID          uint64 `gorm:"primaryKey"`
	OccurredAt  time.Time
	Operation   string // e.g. server.create, credential.generate, key.install
	TargetType  string // server | credential
	TargetID    *uint
	TargetLabel string
	Result      string // success | failure
	Detail      string // sanitized, never secrets
	// ActorUserID and Actor name who acted; empty for system work (collector, retention).
	ActorUserID *uint
	Actor       string
}

// Audit results.
const (
	AuditSuccess = "success"
	AuditFailure = "failure"
)
