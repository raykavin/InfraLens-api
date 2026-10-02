package dto

import (
	"time"

	"github.com/raykavin/gobox/pagination"
)

// ServerRequest creates or replaces the editable fields of a server.
type ServerRequest struct {
	Name              string   `json:"name" binding:"required,max=100"`
	Description       string   `json:"description" binding:"max=500"`
	Host              string   `json:"host" binding:"required,max=253"`
	Port              int      `json:"port" binding:"omitempty,min=1,max=65535"`
	Username          string   `json:"username" binding:"required,max=32"`
	CredentialID      *uint    `json:"credential_id"`
	Tags              []string `json:"tags" binding:"max=20"`
	MonitoringEnabled bool     `json:"monitoring_enabled"`
} // @name ServerRequest

// ServerSearchRequest filters and pages the server list.
type ServerSearchRequest struct {
	Query           string          `json:"query" binding:"max=200"`
	States          []string        `json:"states" binding:"max=10,dive,oneof=pending up degraded unreachable auth_error disabled"`
	Tags            []string        `json:"tags" binding:"max=20"`
	CredentialID    *uint           `json:"credential_id"`
	IncludeArchived bool            `json:"include_archived"`
	ArchivedOnly    bool            `json:"archived_only"`
	ProblemsOnly    bool            `json:"problems_only"`
	Severity        string          `json:"severity" binding:"omitempty,oneof=warning critical"`
	Sort            string          `json:"sort" binding:"omitempty,oneof=name state cpu memory disk last_collection created_at"`
	Order           string          `json:"order" binding:"omitempty,oneof=asc desc"`
	Page            pagination.Page `json:"page"`
} // @name ServerSearchRequest

// ToggleRequest sets a boolean state (monitoring, archive, credential status).
type ToggleRequest struct {
	Enabled *bool `json:"enabled" binding:"required"`
} // @name ToggleRequest

// TrustHostKeyRequest confirms the fingerprint the operator checked.
type TrustHostKeyRequest struct {
	Fingerprint string `json:"fingerprint" binding:"required,max=100"`
} // @name TrustHostKeyRequest

// CredentialItem names one key pair to generate.
type CredentialItem struct {
	Name        string `json:"name" binding:"required,max=100"`
	Description string `json:"description" binding:"max=500"`
} // @name CredentialItem

// GenerateCredentialsRequest generates one or several Ed25519 key pairs.
type GenerateCredentialsRequest struct {
	Items []CredentialItem `json:"items" binding:"required,min=1,max=20,dive"`
} // @name GenerateCredentialsRequest

// ImportCredentialRequest imports an existing private key. The key and
// passphrase are encrypted at rest and never returned.
type ImportCredentialRequest struct {
	Name        string `json:"name" binding:"required,max=100"`
	Description string `json:"description" binding:"max=500"`
	PrivateKey  string `json:"private_key" binding:"required,max=16384"`
	Passphrase  string `json:"passphrase" binding:"max=1024"`
} // @name ImportCredentialRequest

// UpdateCredentialRequest changes the name and description.
type UpdateCredentialRequest struct {
	Name        string `json:"name" binding:"required,max=100"`
	Description string `json:"description" binding:"max=500"`
} // @name UpdateCredentialRequest

// CredentialSearchRequest filters and pages credentials.
type CredentialSearchRequest struct {
	Query  string          `json:"query" binding:"max=200"`
	Status string          `json:"status" binding:"omitempty,oneof=active disabled"`
	Page   pagination.Page `json:"page"`
} // @name CredentialSearchRequest

// AccessRequest is a temporary credential used only during one key
// operation; it is kept in memory and discarded afterwards.
type AccessRequest struct {
	Password   string `json:"password" binding:"max=1024"`
	PrivateKey string `json:"private_key" binding:"max=16384"`
	Passphrase string `json:"passphrase" binding:"max=1024"`
} // @name AccessRequest

// InstallKeyRequest installs a managed public key on a server.
type InstallKeyRequest struct {
	ServerID         uint          `json:"server_id" binding:"required"`
	CredentialID     uint          `json:"credential_id" binding:"required"`
	RemoteUser       string        `json:"remote_user" binding:"required,max=32"`
	Access           AccessRequest `json:"access"`
	UseForMonitoring bool          `json:"use_for_monitoring"`
} // @name InstallKeyRequest

// BulkInstallKeyRequest installs a managed public key on several servers
// with one temporary access. An empty remote_user uses each server's own
// monitoring user.
type BulkInstallKeyRequest struct {
	ServerIDs        []uint        `json:"server_ids" binding:"required,min=1,max=100"`
	CredentialID     uint          `json:"credential_id" binding:"required"`
	RemoteUser       string        `json:"remote_user" binding:"max=32"`
	Access           AccessRequest `json:"access"`
	UseForMonitoring bool          `json:"use_for_monitoring"`
} // @name BulkInstallKeyRequest

// RemoveKeyRequest removes a managed public key from a server. Without
// access, the server's current credential is used.
type RemoveKeyRequest struct {
	ServerID     uint           `json:"server_id" binding:"required"`
	CredentialID uint           `json:"credential_id" binding:"required"`
	RemoteUser   string         `json:"remote_user" binding:"required,max=32"`
	Access       *AccessRequest `json:"access"`
} // @name RemoveKeyRequest

// HistoryRequest selects a period of metrics.
type HistoryRequest struct {
	From      time.Time `form:"from" json:"from" binding:"required" time_format:"2006-01-02T15:04:05Z07:00"`
	To        time.Time `form:"to" json:"to" binding:"required" time_format:"2006-01-02T15:04:05Z07:00"`
	MaxPoints int       `form:"max_points" json:"max_points" binding:"omitempty,min=1,max=1000"`
} // @name HistoryRequest

// TrendRequest selects the sparkline window, in minutes (default 60).
type TrendRequest struct {
	Minutes int `form:"minutes" json:"minutes" binding:"omitempty,min=15,max=1440"`
} // @name TrendRequest

// ContainerTrendRequest selects containers (at most 100) and the window.
type ContainerTrendRequest struct {
	IDs     []uint `json:"ids" binding:"required,max=100"`
	Minutes int    `json:"minutes" binding:"omitempty,min=15,max=1440"`
} // @name ContainerTrendRequest

// AlertSearchRequest filters and pages alerts.
type AlertSearchRequest struct {
	ServerID *uint           `json:"server_id"`
	Status   string          `json:"status" binding:"omitempty,oneof=open resolved"`
	Severity string          `json:"severity" binding:"omitempty,oneof=warning critical"`
	Kind     string          `json:"kind" binding:"omitempty,max=40"`
	Resource *string         `json:"resource" binding:"omitempty,max=300"`
	Query    string          `json:"query" binding:"max=200"`
	Page     pagination.Page `json:"page"`
} // @name AlertSearchRequest

// IncidentSearchRequest filters and pages incidents.
type IncidentSearchRequest struct {
	ServerID *uint           `json:"server_id"`
	Status   string          `json:"status" binding:"omitempty,oneof=open resolved"`
	Cause    string          `json:"cause" binding:"omitempty,max=40"`
	From     *time.Time      `json:"from"`
	To       *time.Time      `json:"to"`
	Page     pagination.Page `json:"page"`
} // @name IncidentSearchRequest

// AuditSearchRequest filters and pages audit events.
type AuditSearchRequest struct {
	Query string          `json:"query" binding:"max=200"`
	Page  pagination.Page `json:"page"`
} // @name AuditSearchRequest
