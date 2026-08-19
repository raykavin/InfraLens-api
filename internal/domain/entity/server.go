package entity

import (
	"time"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
)

// DefaultSSHPort is the SSH port suggested for new servers.
const DefaultSSHPort = 4412

// Server is a monitored Linux host.
type Server struct {
	BaseModel
	Name              string
	Description       string
	Host              string // hostname or IP address
	Port              int
	Username          string // remote user used by the collector
	CredentialID      *uint
	Credential        *Credential `gorm:"foreignKey:CredentialID"`
	Tags              vo.Tags     `gorm:"type:jsonb"`
	MonitoringEnabled bool
	// DockerEnabled turns on container monitoring through the same SSH
	// access (observation only).
	DockerEnabled bool
	ArchivedAt    *time.Time

	// HostKey is the trusted host public key in authorized_keys format.
	HostKey            string
	HostKeyFingerprint string
	HostKeyStatus      vo.HostKeyStatus
	// PendingHostKey is the last key presented by the server that is not
	// trusted yet (first contact or mismatch). It waits for an explicit
	// confirmation in the UI.
	PendingHostKey            string
	PendingHostKeyFingerprint string
	HostKeyVerifiedAt         *time.Time
}

// IsMonitored reports whether the scheduler must collect from the server.
func (s Server) IsMonitored() bool { return s.MonitoringEnabled && s.ArchivedAt == nil }

// IsDockerMonitored reports whether the Docker scheduler must collect from
// the server.
func (s Server) IsDockerMonitored() bool { return s.IsMonitored() && s.DockerEnabled }
