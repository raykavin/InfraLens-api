package dto

import (
	"time"

	"github.com/raykavin/gobox/pagination"

	"github.com/raykavin/infra-lens/internal/domain/docker"
)

// ContainerSearchRequest filters, sorts and pages containers.
type ContainerSearchRequest struct {
	ServerID       *uint           `json:"server_id"`
	Query          string          `json:"query" binding:"max=200"`
	States         []string        `json:"states" binding:"max=6,dive,oneof=running exited restarting paused created dead"`
	Health         string          `json:"health" binding:"omitempty,oneof=healthy unhealthy starting none"`
	IncludeRemoved bool            `json:"include_removed"`
	ProblemsOnly   bool            `json:"problems_only"`
	Sort           string          `json:"sort" binding:"omitempty,oneof=name server state cpu memory restarts last_seen"`
	Order          string          `json:"order" binding:"omitempty,oneof=asc desc"`
	Page           pagination.Page `json:"page"`
} // @name ContainerSearchRequest

// ContainerPolicyRequest sets the preferences of a container identity.
type ContainerPolicyRequest struct {
	ExpectRunning *bool `json:"expect_running" binding:"required"`
	IgnoreAlerts  *bool `json:"ignore_alerts" binding:"required"`
	// UnhealthyAlerts decides whether a failing health check raises an
	// alert; null (or left out) follows the global setting
	// docker.alerts.unhealthy.
	UnhealthyAlerts *bool `json:"unhealthy_alerts"`
} // @name ContainerPolicyRequest

// DockerStatus is the Docker collection state of a server. Stale means
// the inventory below is older than expected (failure or delay).
type DockerStatus struct {
	State               string     `json:"state"`
	Stale               bool       `json:"stale"`
	EngineVersion       string     `json:"engine_version"`
	APIVersion          string     `json:"api_version"`
	HostCPUs            *int       `json:"host_cpus"`
	HostMemoryBytes     *int64     `json:"host_memory_bytes"`
	LastCollectionAt    *time.Time `json:"last_collection_at"`
	LastSuccessAt       *time.Time `json:"last_success_at"`
	LastErrorCategory   string     `json:"last_error_category"`
	LastErrorMessage    string     `json:"last_error_message"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	DurationMS          int64      `json:"duration_ms"`
	ContainersTotal     int        `json:"containers_total"`
	ContainersRunning   int        `json:"containers_running"`
	ContainersUnhealthy int        `json:"containers_unhealthy"`
	StatsMissing        int        `json:"stats_missing"`
} // @name DockerStatus

// ServerDocker is the Docker monitoring state of one server.
type ServerDocker struct {
	ServerID uint         `json:"server_id"`
	Enabled  bool         `json:"enabled"`
	Status   DockerStatus `json:"status"`
} // @name ServerDocker

// Container is one container instance. Metrics are null when the
// container is not running or was not measured; cpu_percent is per CPU
// (may exceed 100). mem_limit_source tells whether the memory limit is
// the container's own ("explicit") or the host memory ("host").
type Container struct {
	ID               uint       `json:"id"`
	ServerID         uint       `json:"server_id"`
	Server           *ServerRef `json:"server"`
	ContainerID      string     `json:"container_id"`
	Name             string     `json:"name"`
	IdentityKey      string     `json:"identity_key"`
	Image            string     `json:"image"`
	ImageTag         string     `json:"image_tag"`
	ImageID          string     `json:"image_id"`
	ComposeProject   string     `json:"compose_project"`
	ComposeService   string     `json:"compose_service"`
	State            string     `json:"state"`
	Health           string     `json:"health"`
	CreatedAt        *time.Time `json:"created_at"`
	StartedAt        *time.Time `json:"started_at"`
	FinishedAt       *time.Time `json:"finished_at"`
	ExitCode         *int       `json:"exit_code"`
	RestartCount     int        `json:"restart_count"`
	RestartPolicy    string     `json:"restart_policy"`
	CPULimit         *float64   `json:"cpu_limit"`
	MemoryLimitBytes *int64     `json:"memory_limit_bytes"`
	ReplacesID       *uint      `json:"replaces_id"`
	FirstSeenAt      time.Time  `json:"first_seen_at"`
	LastSeenAt       time.Time  `json:"last_seen_at"`
	RemovedAt        *time.Time `json:"removed_at"`
	LastSampleAt     *time.Time `json:"last_sample_at"`
	CPUPercent       *float64   `json:"cpu_percent"`
	CPUCapacity      *float64   `json:"cpu_capacity"`
	MemUsedBytes     *int64     `json:"mem_used_bytes"`
	MemLimitBytes    *int64     `json:"mem_limit_bytes"`
	MemLimitSource   string     `json:"mem_limit_source"`
	MemPercent       *float64   `json:"mem_percent"`
	NetRxRate        *float64   `json:"net_rx_rate"`
	NetTxRate        *float64   `json:"net_tx_rate"`
	BlkReadRate      *float64   `json:"blk_read_rate"`
	BlkWriteRate     *float64   `json:"blk_write_rate"`
	PIDs             *int64     `json:"pids"`
	ExpectRunning    bool       `json:"expect_running"`
	IgnoreAlerts     bool       `json:"ignore_alerts"`
	// UnhealthyAlerts is the container's own choice; null follows the
	// global setting docker.alerts.unhealthy.
	UnhealthyAlerts *bool  `json:"unhealthy_alerts"`
	DockerState     string `json:"docker_state"`
	Stale           bool   `json:"stale"`
} // @name Container

// ContainerEvent is one lifecycle change. source "docker" carries Docker's
// own timestamp; "poll" means it happened in (not_before, occurred_at].
type ContainerEvent struct {
	Kind       string     `json:"kind"`
	Source     string     `json:"source"`
	OccurredAt time.Time  `json:"occurred_at"`
	NotBefore  *time.Time `json:"not_before"`
	From       string     `json:"from"`
	To         string     `json:"to"`
	Count      int        `json:"count"`
} // @name ContainerEvent

// ContainerDetail is a container with its configuration and events.
type ContainerDetail struct {
	Container
	Ports    []docker.Port    `json:"ports"`
	Networks []docker.Network `json:"networks"`
	Mounts   []docker.Mount   `json:"mounts"`
	Docker   DockerStatus     `json:"docker"`
	Events   []ContainerEvent `json:"events"`
	// UnhealthyAlertsGlobal is the global setting docker.alerts.unhealthy,
	// what a null unhealthy_alerts follows.
	UnhealthyAlertsGlobal bool `json:"unhealthy_alerts_global"`
} // @name ContainerDetail
