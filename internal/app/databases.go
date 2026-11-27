package app

import (
	"context"
	"fmt"

	"gorm.io/gorm"

	"github.com/raykavin/infra-lens/internal/config"
	"github.com/raykavin/infra-lens/internal/infra/database"
)

// openDatabase applies the versioned migrations, then opens the pool.
func openDatabase(ctx context.Context, cfg *config.Config) (*gorm.DB, error) {
	db := cfg.Databases.Local
	if err := database.MigrateSQL(ctx, db.DSN, db.Dialector, db.MigrationsPath); err != nil {
		return nil, err
	}
	g, err := database.Open(db.DSN, db.Dialector, db.LogLevel)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	return g, nil
}
