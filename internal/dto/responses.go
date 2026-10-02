package dto

import (
	"time"

	"github.com/raykavin/infra-lens/internal/usecase/keyinstall"
)

// Page is a page of results in the gobox pagination format.
type Page[T any] struct {
	Data       []T  `json:"data"`
	Total      int  `json:"total"`
	Page       int  `json:"page"`
	PerPage    int  `json:"per_page"`
	TotalPages int  `json:"total_pages"`
	HasNext    bool `json:"has_next"`
	HasPrev    bool `json:"has_prev"`
}

// CredentialRef identifies a credential without its key material.
type CredentialRef struct {
	ID          uint   `json:"id"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Status      string `json:"status"`
} // @name CredentialRef

// ServerRef identifies a server.
type ServerRef struct {
	ID   uint   `json:"id"`
	Name string `json:"name"`
	Host string `json:"host"`
} // @name ServerRef

// Server is a registered server. Host keys appear only as fingerprints.
type Server struct {
	ID                        uint           `json:"id"`
	Name                      string         `json:"name"`
	Description               string         `json:"description"`
	Host                      string         `json:"host"`
	Port                      int            `json:"port"`
	Username                  string         `json:"username"`
	CredentialID              *uint          `json:"credential_id"`
	Credential                *CredentialRef `json:"credential"`
	Tags                      []string       `json:"tags"`
	MonitoringEnabled         bool           `json:"monitoring_enabled"`
	DockerEnabled             bool           `json:"docker_enabled"`
	ArchivedAt                *time.Time     `json:"archived_at"`
	HostKeyStatus             string         `json:"host_key_status"`
	HostKeyFingerprint        string         `json:"host_key_fingerprint"`
	PendingHostKeyFingerprint string         `json:"pending_host_key_fingerprint"`
	HostKeyVerifiedAt         *time.Time     `json:"host_key_verified_at"`
	CreatedAt                 time.Time      `json:"created_at"`
	UpdatedAt                 time.Time      `json:"updated_at"`
} // @name Server

// Status is the current monitoring state of a server. Resource values are
// from the last valid sample (last_sample_at); null means unavailable.
type Status struct {
	State               string     `json:"state"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	FirstFailureAt      *time.Time `json:"first_failure_at"`
	LastSuccessAt       *time.Time `json:"last_success_at"`
	LastFailureAt       *time.Time `json:"last_failure_at"`
	LastCollectionAt    *time.Time `json:"last_collection_at"`
	LastResult          string     `json:"last_result"`
	LastErrorCategory   string     `json:"last_error_category"`
	LastErrorMessage    string     `json:"last_error_message"`
	OpenIncidentID      *uint      `json:"open_incident_id"`
	LastSampleAt        *time.Time `json:"last_sample_at"`
	Stale               bool       `json:"stale"`
	CPUPercent          *float64   `json:"cpu_percent"`
	MemoryPercent       *float64   `json:"memory_percent"`
	SwapPercent         *float64   `json:"swap_percent"`
	DiskMaxPercent      *float64   `json:"disk_max_percent"`
	Load1               *float64   `json:"load1"`
	CPUCount            *int       `json:"cpu_count"`
	Hostname            string     `json:"hostname"`
	OSName              string     `json:"os_name"`
	KernelVersion       string     `json:"kernel_version"`
	Architecture        string     `json:"architecture"`
	UptimeSeconds       *int64     `json:"uptime_seconds"`
	IowaitPercent       *float64   `json:"iowait_percent"`
	Load5               *float64   `json:"load5"`
	Load15              *float64   `json:"load15"`
	MemTotalBytes       *int64     `json:"mem_total_bytes"`
	MemAvailBytes       *int64     `json:"mem_avail_bytes"`
	SwapTotalBytes      *int64     `json:"swap_total_bytes"`
	SwapUsedBytes       *int64     `json:"swap_used_bytes"`
	DiskMaxMount        string     `json:"disk_max_mount"`
	DiskMaxAvailBytes   *int64     `json:"disk_max_avail_bytes"`
	BootTime            *time.Time `json:"boot_time"`
	LastDurationMS      *int64     `json:"last_duration_ms"`
} // @name Status

// ServerListItem is a row of the server list.
type ServerListItem struct {
	Server
	Status        Status `json:"status"`
	OpenWarnings  int    `json:"open_warnings"`
	OpenCriticals int    `json:"open_criticals"`
	// Docker is null when Docker monitoring is off for the server.
	Docker *DockerSummary `json:"docker"`
} // @name ServerListItem

// DockerSummary counts the containers of a server at the last Docker
// collection; stale means that inventory is outdated.
type DockerSummary struct {
	State     string `json:"state"`
	Stale     bool   `json:"stale"`
	Total     int    `json:"total"`
	Running   int    `json:"running"`
	Unhealthy int    `json:"unhealthy"`
} // @name DockerSummary

// Filesystem is one mount point of a sample.
type Filesystem struct {
	MountPoint    string    `json:"mount_point"`
	Device        string    `json:"device"`
	FSType        string    `json:"fs_type"`
	SizeBytes     int64     `json:"size_bytes"`
	UsedBytes     int64     `json:"used_bytes"`
	AvailBytes    int64     `json:"avail_bytes"`
	UsedPercent   float64   `json:"used_percent"`
	InodesTotal   *int64    `json:"inodes_total"`
	InodesUsed    *int64    `json:"inodes_used"`
	InodesPercent *float64  `json:"inodes_percent"`
	CollectedAt   time.Time `json:"collected_at"`
} // @name Filesystem

// DiskIO is the latest I/O of one whole physical disk (bytes/s and
// operations/s); null rates are unavailable.
type DiskIO struct {
	Device       string    `json:"device"`
	ReadRate     *float64  `json:"read_rate"`
	WriteRate    *float64  `json:"write_rate"`
	ReadOpsRate  *float64  `json:"read_ops_rate"`
	WriteOpsRate *float64  `json:"write_ops_rate"`
	CollectedAt  time.Time `json:"collected_at"`
} // @name DiskIO

// NetInterface is the latest traffic of one interface: rates in bytes/s,
// errors and drops counted since the previous collection.
type NetInterface struct {
	Interface   string    `json:"interface"`
	RxRate      *float64  `json:"rx_rate"`
	TxRate      *float64  `json:"tx_rate"`
	RxErrors    *int64    `json:"rx_errors"`
	TxErrors    *int64    `json:"tx_errors"`
	RxDrops     *int64    `json:"rx_drops"`
	TxDrops     *int64    `json:"tx_drops"`
	CollectedAt time.Time `json:"collected_at"`
} // @name NetInterface

// Collection is one collection attempt.
type Collection struct {
	ID            uint64    `json:"id"`
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
	DurationMS    int64     `json:"duration_ms"`
	Result        string    `json:"result"`
	ErrorCategory string    `json:"error_category"`
	ErrorMessage  string    `json:"error_message"`
	Missing       []string  `json:"missing"`
	CPUPercent    *float64  `json:"cpu_percent"`
	MemPercent    *float64  `json:"mem_percent"`
	SwapPercent   *float64  `json:"swap_percent"`
	Load1         *float64  `json:"load1"`
	Load5         *float64  `json:"load5"`
	Load15        *float64  `json:"load15"`
	MemTotalBytes *int64    `json:"mem_total_bytes"`
	MemUsedBytes  *int64    `json:"mem_used_bytes"`
	SwapTotal     *int64    `json:"swap_total_bytes"`
	SwapUsed      *int64    `json:"swap_used_bytes"`
	UptimeSeconds *int64    `json:"uptime_seconds"`
} // @name Collection

// KeyInstallation is the state of a public key on a server account.
type KeyInstallation struct {
	ServerID     uint       `json:"server_id"`
	CredentialID uint       `json:"credential_id"`
	RemoteUser   string     `json:"remote_user"`
	Status       string     `json:"status"`
	LastError    string     `json:"last_error"`
	InstalledAt  *time.Time `json:"installed_at"`
	VerifiedAt   *time.Time `json:"verified_at"`
	RemovedAt    *time.Time `json:"removed_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
} // @name KeyInstallation

// ServerDetail is everything the server page shows.
type ServerDetail struct {
	Server        Server            `json:"server"`
	Status        Status            `json:"status"`
	Filesystems   []Filesystem      `json:"filesystems"`
	Disks         []DiskIO          `json:"disks"`
	Interfaces    []NetInterface    `json:"interfaces"`
	Installations []KeyInstallation `json:"installations"`
	Recent        []Collection      `json:"recent_collections"`
} // @name ServerDetail

// HostKeyCheck compares the presented host key with the trusted one.
type HostKeyCheck struct {
	Status               string `json:"status"`
	PresentedFingerprint string `json:"presented_fingerprint"`
	PresentedAlgorithm   string `json:"presented_algorithm"`
	TrustedFingerprint   string `json:"trusted_fingerprint"`
} // @name HostKeyCheck

// ConnectionResult is the outcome of a connection test.
type ConnectionResult struct {
	OK                   bool   `json:"ok"`
	Category             string `json:"category"`
	Message              string `json:"message"`
	HostKeyStatus        string `json:"host_key_status"`
	PresentedFingerprint string `json:"presented_fingerprint"`
	DurationMS           int64  `json:"duration_ms"`
} // @name ConnectionResult

// Credential is a managed key pair. The private key is never returned.
type Credential struct {
	ID            uint       `json:"id"`
	Name          string     `json:"name"`
	Description   string     `json:"description"`
	Algorithm     string     `json:"algorithm"`
	PublicKey     string     `json:"public_key"`
	Fingerprint   string     `json:"fingerprint"`
	Origin        string     `json:"origin"`
	Status        string     `json:"status"`
	RotatedFromID *uint      `json:"rotated_from_id"`
	DisabledAt    *time.Time `json:"disabled_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	ServerCount   *int       `json:"server_count,omitempty"`
} // @name Credential

// CredentialDetail is a credential with its usage.
type CredentialDetail struct {
	Credential    Credential        `json:"credential"`
	Servers       []ServerRef       `json:"servers"`
	Installations []KeyInstallation `json:"installations"`
} // @name CredentialDetail

// Alert is an alert with its server.
type Alert struct {
	ID         uint       `json:"id"`
	Server     *ServerRef `json:"server"`
	ServerID   uint       `json:"server_id"`
	Kind       string     `json:"kind"`
	Resource   string     `json:"resource"`
	Severity   string     `json:"severity"`
	Status     string     `json:"status"`
	Value      float64    `json:"value"`
	Threshold  float64    `json:"threshold"`
	Message    string     `json:"message"`
	OpenedAt   time.Time  `json:"opened_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
	Resolution string     `json:"resolution"`
	// ContainerID links a Docker alert to its newest container instance.
	ContainerID *uint `json:"container_id"`
} // @name Alert

// AlertEvent is a change in an alert's life.
type AlertEvent struct {
	Event      string    `json:"event"`
	Severity   string    `json:"severity"`
	Value      float64   `json:"value"`
	Threshold  float64   `json:"threshold"`
	OccurredAt time.Time `json:"occurred_at"`
} // @name AlertEvent

// AlertDetail is an alert with its history.
type AlertDetail struct {
	Alert  Alert        `json:"alert"`
	Events []AlertEvent `json:"events"`
} // @name AlertDetail

// Incident is an unavailability period.
type Incident struct {
	ID              uint       `json:"id"`
	Server          *ServerRef `json:"server"`
	ServerID        uint       `json:"server_id"`
	Status          string     `json:"status"`
	Cause           string     `json:"cause"`
	CauseMessage    string     `json:"cause_message"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	FirstFailureAt  time.Time  `json:"first_failure_at"`
	ConfirmedAt     time.Time  `json:"confirmed_at"`
	EndedAt         *time.Time `json:"ended_at"`
	Resolution      string     `json:"resolution"`
	FailureCount    int        `json:"failure_count"`
	DurationSeconds int64      `json:"duration_seconds"`
} // @name Incident

// AuditEvent is an administrative operation.
type AuditEvent struct {
	ID          uint64    `json:"id"`
	OccurredAt  time.Time `json:"occurred_at"`
	Operation   string    `json:"operation"`
	TargetType  string    `json:"target_type"`
	TargetID    *uint     `json:"target_id"`
	TargetLabel string    `json:"target_label"`
	Result      string    `json:"result"`
	Detail      string    `json:"detail"`
	// Actor is the signed-in user who ran the operation; empty for events
	// recorded before authentication existed.
	Actor string `json:"actor"`
} // @name AuditEvent

// Rotation is the result of starting a credential rotation.
type Rotation struct {
	Credential Credential              `json:"credential"`
	Operations []*keyinstall.Operation `json:"operations"`
	Skipped    []RotationSkip          `json:"skipped"`
} // @name Rotation

// BulkInstall is the result of starting a bulk key install. Skip reasons
// are codes: server_not_found, server_archived, host_key_not_trusted,
// invalid_remote_user.
type BulkInstall struct {
	Operations []*keyinstall.Operation `json:"operations"`
	Skipped    []RotationSkip          `json:"skipped"`
} // @name BulkInstall

// RotationSkip is a server the rotation did not handle.
type RotationSkip struct {
	ServerID uint   `json:"server_id"`
	Name     string `json:"name"`
	Reason   string `json:"reason"`
} // @name RotationSkip
