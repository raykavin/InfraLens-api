package entity

import "time"

// KeyInstallation is the state of a managed public key on one remote
// account (server + credential + remote user).
type KeyInstallation struct {
	ID           uint `gorm:"primaryKey"`
	ServerID     uint
	CredentialID uint
	RemoteUser   string
	Status       string // installed | failed | removed
	LastError    string
	InstalledAt  *time.Time
	VerifiedAt   *time.Time
	RemovedAt    *time.Time
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Key installation statuses.
const (
	KeyInstalled = "installed"
	KeyFailed    = "failed"
	KeyRemoved   = "removed"
)
