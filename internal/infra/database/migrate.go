package database

import (
	"context"
	"fmt"

	"github.com/raykavin/gobox/database/migrate"
)

// MigrateSQL applies the versioned SQL migrations found in path
// (golang-migrate format). Already applied versions are skipped.
func MigrateSQL(ctx context.Context, dsn, dialector, path string) error {
	m, err := migrate.New(migrate.MigrateConfig{
		DSN:            dsn,
		Dialector:      dialector,
		MigrationsPath: path,
	})
	if err != nil {
		return fmt.Errorf("prepare migrations: %w", err)
	}
	if err := m.Migrate(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	return nil
}
