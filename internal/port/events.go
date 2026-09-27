package port

import "time"

// Event is a lightweight notification pushed to browsers (SSE). It tells
// clients what changed; they re-read the data through the REST API.
type Event struct {
	Type     string    `json:"type"`
	ServerID uint      `json:"server_id,omitempty"`
	ID       string    `json:"id,omitempty"`
	Data     any       `json:"data,omitempty"`
	At       time.Time `json:"at"`
}

// Event types.
const (
	EventServerChanged     = "server.changed"      // registration or monitoring status changed
	EventCollection        = "collection.recorded" // a collection was stored
	EventAlertChanged      = "alert.changed"
	EventIncidentChanged   = "incident.changed"
	EventCredentialChanged = "credential.changed"
	EventKeyOperation      = "key_operation.progress"
	EventCollector         = "collector.heartbeat"
	EventDockerChanged     = "docker.changed" // Docker inventory, status or preferences changed
	EventDockerCollector   = "docker_collector.heartbeat"
	EventSettingsChanged   = "settings.changed" // operational settings or a server's exceptions changed
	// EventNotificationChanged: notification deliveries were created or
	// attempted (Notificações → Entregas).
	EventNotificationChanged = "notification.changed"
)

// EventPublisher fans events out to subscribers. Publish never blocks:
// slow subscribers are dropped and recover by reloading.
type EventPublisher interface {
	Publish(e Event)
}
