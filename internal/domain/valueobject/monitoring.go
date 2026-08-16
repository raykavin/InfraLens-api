package valueobject

// Availability is the observed reachability of a server. It is independent
// from resource severity: a reachable server can have a critical disk.
type Availability string

const (
	AvailabilityPending     Availability = "pending"     // waiting for the first collection
	AvailabilityUp          Availability = "up"          // last collection fully succeeded
	AvailabilityDegraded    Availability = "degraded"    // reachable, but the collection was partial
	AvailabilityUnreachable Availability = "unreachable" // connection failed (timeout, refused, DNS, ...)
	AvailabilityAuthError   Availability = "auth_error"  // authentication, host key or configuration problem
	AvailabilityDisabled    Availability = "disabled"    // monitoring disabled or server archived
)

// CollectionResult is the outcome of one collection attempt.
type CollectionResult string

const (
	ResultSuccess CollectionResult = "success"
	ResultPartial CollectionResult = "partial"
	ResultFailure CollectionResult = "failure"
)

// ErrorCategory classifies why an SSH operation failed. It describes what
// was observed; a failure never proves that the server is powered off.
type ErrorCategory string

const (
	ErrNone               ErrorCategory = ""
	ErrTimeout            ErrorCategory = "timeout"
	ErrConnectionRefused  ErrorCategory = "connection_refused"
	ErrDNS                ErrorCategory = "dns_error"
	ErrNetworkUnreachable ErrorCategory = "network_unreachable"
	ErrHandshake          ErrorCategory = "handshake_failed"
	ErrAuthFailed         ErrorCategory = "auth_failed"
	ErrHostKeyUnknown     ErrorCategory = "host_key_unknown"
	ErrHostKeyMismatch    ErrorCategory = "host_key_mismatch"
	ErrNoCredential       ErrorCategory = "no_credential"
	ErrCredentialDisabled ErrorCategory = "credential_disabled"
	ErrCommandFailed      ErrorCategory = "command_failed"
	ErrParse              ErrorCategory = "parse_error"
	ErrCanceled           ErrorCategory = "canceled"
	ErrUnknown            ErrorCategory = "unknown"

	// Docker collection failures (the SSH connection itself worked).
	ErrDockerNotInstalled ErrorCategory = "docker_not_installed"
	ErrDockerPermission   ErrorCategory = "docker_permission_denied"
	ErrDockerUnavailable  ErrorCategory = "docker_daemon_unavailable"
	ErrDockerAPI          ErrorCategory = "docker_api_error"
)

// IsDocker reports whether the failure happened after the SSH connection
// succeeded, in Docker itself (so the host is reachable).
func (c ErrorCategory) IsDocker() bool {
	switch c {
	case ErrDockerNotInstalled, ErrDockerPermission, ErrDockerUnavailable, ErrDockerAPI, ErrParse:
		return true
	}
	return false
}

// IsConfiguration reports whether the failure needs an operator action
// (credentials, host key, setup) rather than a network recovery.
func (c ErrorCategory) IsConfiguration() bool {
	switch c {
	case ErrAuthFailed, ErrHostKeyUnknown, ErrHostKeyMismatch, ErrNoCredential, ErrCredentialDisabled:
		return true
	}
	return false
}

// Message returns a fixed, sanitized description safe to store and show.
func (c ErrorCategory) Message() string {
	switch c {
	case ErrNone:
		return ""
	case ErrTimeout:
		return "Connection or command timed out"
	case ErrConnectionRefused:
		return "Connection refused by the remote host"
	case ErrDNS:
		return "Hostname could not be resolved"
	case ErrNetworkUnreachable:
		return "Network or host unreachable"
	case ErrHandshake:
		return "SSH handshake failed"
	case ErrAuthFailed:
		return "SSH authentication failed"
	case ErrHostKeyUnknown:
		return "Host key not verified yet; confirm it in the server page"
	case ErrHostKeyMismatch:
		return "Host key differs from the registered one; review it before reconnecting"
	case ErrNoCredential:
		return "No SSH credential associated with the server"
	case ErrCredentialDisabled:
		return "The associated SSH credential is disabled"
	case ErrCommandFailed:
		return "Remote collection command failed"
	case ErrParse:
		return "Collected output could not be interpreted"
	case ErrCanceled:
		return "Operation canceled"
	case ErrDockerNotInstalled:
		return "The docker command was not found on the server"
	case ErrDockerPermission:
		return "The monitoring user has no permission to access the Docker daemon"
	case ErrDockerUnavailable:
		return "The Docker daemon is not running or not responding"
	case ErrDockerAPI:
		return "The Docker daemon returned an unexpected response"
	}
	return "Unexpected error"
}

// Severity is the level of an alert.
type Severity string

const (
	SeverityNone     Severity = ""
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// Rank orders severities so they can be compared.
func (s Severity) Rank() int {
	switch s {
	case SeverityWarning:
		return 1
	case SeverityCritical:
		return 2
	}
	return 0
}

// AlertKind is the resource or condition an alert is about.
type AlertKind string

const (
	AlertCPU               AlertKind = "cpu"
	AlertMemory            AlertKind = "memory"
	AlertSwap              AlertKind = "swap"
	AlertDisk              AlertKind = "disk"
	AlertInodes            AlertKind = "inodes"
	AlertUnavailable       AlertKind = "unavailable"
	AlertCollectionFailure AlertKind = "collection_failure"

	// Docker alerts. Container alerts use the container identity key as
	// resource, so they follow a service across recreations.
	AlertContainerCPU       AlertKind = "container_cpu"
	AlertContainerMemory    AlertKind = "container_memory"
	AlertContainerUnhealthy AlertKind = "container_unhealthy"
	AlertContainerRestarts  AlertKind = "container_restarts"
	AlertContainerStopped   AlertKind = "container_stopped"
	AlertDockerCollection   AlertKind = "docker_collection"
)

// IsDocker reports whether the alert belongs to Docker monitoring.
func (k AlertKind) IsDocker() bool {
	switch k {
	case AlertContainerCPU, AlertContainerMemory, AlertContainerUnhealthy, AlertContainerRestarts,
		AlertContainerStopped, AlertDockerCollection:
		return true
	}
	return false
}

// CredentialStatus tells whether the platform may use a credential.
type CredentialStatus string

const (
	CredentialActive   CredentialStatus = "active"
	CredentialDisabled CredentialStatus = "disabled"
)

// HostKeyStatus tells whether a server identity is verified.
type HostKeyStatus string

const (
	HostKeyUnknown  HostKeyStatus = "unknown"  // nothing trusted yet
	HostKeyTrusted  HostKeyStatus = "trusted"  // trusted key matches what the server presented
	HostKeyMismatch HostKeyStatus = "mismatch" // the server presented a different key; blocked
)
