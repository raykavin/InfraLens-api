package postgres

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/domain/settings"
	"github.com/raykavin/infra-lens/internal/port"
)

type globalSettingsRow struct {
	ID        int16              `gorm:"primaryKey"`
	Overrides settings.Overrides `gorm:"serializer:json"`
	UpdatedAt time.Time          `gorm:"autoUpdateTime:false"` // the use case sets it; an upsert would overwrite it with now
	UpdatedBy string
}

func (globalSettingsRow) TableName() string { return "settings_global" }

type serverSettingsRow struct {
	ServerID  uint               `gorm:"primaryKey"`
	Overrides settings.Overrides `gorm:"serializer:json"`
	UpdatedAt time.Time          `gorm:"autoUpdateTime:false"`
	UpdatedBy string
}

func (serverSettingsRow) TableName() string { return "server_settings" }

// SettingsRepository implements port.SettingsRepository.
type SettingsRepository struct{ *DB }

var _ port.SettingsRepository = SettingsRepository{}

func (r SettingsRepository) Global(ctx context.Context) (port.SettingsRecord, error) {
	var row globalSettingsRow
	err := mapErr(r.conn(ctx).Take(&row, 1).Error)
	if errors.Is(err, errs.ErrNotFound) {
		return port.SettingsRecord{Overrides: settings.Overrides{}}, nil
	}
	return port.SettingsRecord{
		Overrides: row.Overrides,
		UpdatedAt: row.UpdatedAt,
		UpdatedBy: row.UpdatedBy,
	}, err
}

func (r SettingsRepository) SaveGlobal(ctx context.Context, rec port.SettingsRecord) error {
	row := globalSettingsRow{
		ID:        1,
		Overrides: rec.Overrides,
		UpdatedAt: rec.UpdatedAt,
		UpdatedBy: rec.UpdatedBy,
	}
	return mapErr(r.conn(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(&row).Error)
}

func (r SettingsRepository) Servers(ctx context.Context) (map[uint]port.SettingsRecord, error) {
	var rows []serverSettingsRow
	if err := r.conn(ctx).Find(&rows).Error; err != nil {
		return nil, mapErr(err)
	}
	out := make(map[uint]port.SettingsRecord, len(rows))
	for _, row := range rows {
		out[row.ServerID] = port.SettingsRecord{
			Overrides: row.Overrides,
			UpdatedAt: row.UpdatedAt,
			UpdatedBy: row.UpdatedBy,
		}
	}
	return out, nil
}

func (r SettingsRepository) SaveServer(ctx context.Context, serverID uint, rec port.SettingsRecord) error {
	if len(rec.Overrides) == 0 {
		return mapErr(r.conn(ctx).Delete(&serverSettingsRow{}, serverID).Error)
	}
	row := serverSettingsRow{
		ServerID:  serverID,
		Overrides: rec.Overrides,
		UpdatedAt: rec.UpdatedAt,
		UpdatedBy: rec.UpdatedBy,
	}
	return mapErr(r.conn(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(&row).Error)
}

type preferencesRow struct {
	UserID    uint             `gorm:"primaryKey"`
	Data      port.Preferences `gorm:"serializer:json"`
	UpdatedAt time.Time        `gorm:"autoUpdateTime:false"`
}

func (preferencesRow) TableName() string { return "user_preferences" }

// PreferenceRepository implements port.PreferenceRepository.
type PreferenceRepository struct{ *DB }

var _ port.PreferenceRepository = PreferenceRepository{}

func (r PreferenceRepository) Get(ctx context.Context, userID uint) (port.Preferences, time.Time, error) {
	return getPreferences(r.conn(ctx), userID)
}

func (r PreferenceRepository) GetForUpdate(ctx context.Context, userID uint) (port.Preferences, time.Time, error) {
	db := r.conn(ctx)
	// FOR UPDATE locks nothing without a row, and two first saves would
	// both start from {}: create it (rolled back with the transaction).
	empty := preferencesRow{
		UserID: userID,
		Data:   port.Preferences{},
	}
	if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&empty).Error; err != nil {
		return nil, time.Time{}, mapErr(err)
	}
	return getPreferences(db.Clauses(clause.Locking{Strength: "UPDATE"}), userID)
}

func getPreferences(db *gorm.DB, userID uint) (port.Preferences, time.Time, error) {
	var row preferencesRow
	err := mapErr(db.Take(&row, userID).Error)
	switch {
	case errors.Is(err, errs.ErrNotFound):
		return port.Preferences{}, time.Time{}, nil
	case err != nil:
		return nil, time.Time{}, err
	case row.Data == nil:
		row.Data = port.Preferences{}
	}
	return row.Data, row.UpdatedAt, nil
}

func (r PreferenceRepository) Save(ctx context.Context, userID uint, p port.Preferences, at time.Time) error {
	row := preferencesRow{
		UserID:    userID,
		Data:      p,
		UpdatedAt: at,
	}
	return mapErr(r.conn(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(&row).Error)
}
