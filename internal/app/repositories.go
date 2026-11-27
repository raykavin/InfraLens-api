package app

import (
	"gorm.io/gorm"

	"github.com/raykavin/infra-lens/internal/adapter/outbound/postgres"
)

// repositories holds the PostgreSQL adapters.
type repositories struct {
	db          *postgres.DB
	servers     postgres.ServerRepository
	statuses    postgres.StatusRepository
	credentials postgres.CredentialRepository
	collections postgres.CollectionRepository
	incidents   postgres.IncidentRepository
	alerts      postgres.AlertRepository
	audit       postgres.AuditRepository
	installs    postgres.KeyInstallationRepository
	overview    postgres.OverviewReader
	docker      postgres.DockerStatusRepository
	containers  postgres.ContainerRepository
	users       postgres.UserRepository
	sessions    postgres.SessionRepository
	logins      postgres.LoginRequestRepository
	settings    postgres.SettingsRepository
	preferences postgres.PreferenceRepository
	webhooks    postgres.WebhookRepository
	push        postgres.PushRepository
	rules       postgres.NotificationRuleRepository
	deliveries  postgres.DeliveryRepository
	platform    postgres.PlatformReader
}

func newRepositories(g *gorm.DB) *repositories {
	db := postgres.New(g)
	return &repositories{
		db:          db,
		servers:     postgres.ServerRepository{DB: db},
		statuses:    postgres.StatusRepository{DB: db},
		credentials: postgres.CredentialRepository{DB: db},
		collections: postgres.CollectionRepository{DB: db},
		incidents:   postgres.IncidentRepository{DB: db},
		alerts:      postgres.AlertRepository{DB: db},
		audit:       postgres.AuditRepository{DB: db},
		installs:    postgres.KeyInstallationRepository{DB: db},
		overview:    postgres.OverviewReader{DB: db},
		docker:      postgres.DockerStatusRepository{DB: db},
		containers:  postgres.ContainerRepository{DB: db},
		users:       postgres.UserRepository{DB: db},
		sessions:    postgres.SessionRepository{DB: db},
		logins:      postgres.LoginRequestRepository{DB: db},
		settings:    postgres.SettingsRepository{DB: db},
		preferences: postgres.PreferenceRepository{DB: db},
		webhooks:    postgres.WebhookRepository{DB: db},
		push:        postgres.PushRepository{DB: db},
		rules:       postgres.NotificationRuleRepository{DB: db},
		deliveries:  postgres.DeliveryRepository{DB: db},
		platform:    postgres.PlatformReader{DB: db},
	}
}
