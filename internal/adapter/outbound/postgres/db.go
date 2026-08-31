package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/raykavin/gobox/pagination"
	"gorm.io/gorm"

	"github.com/raykavin/infra-lens/internal/domain/errs"
	"github.com/raykavin/infra-lens/internal/port"
)

// DB wraps the connection and resolves the ambient transaction.
type DB struct {
	db *gorm.DB
}

// New wraps an open GORM connection.
func New(db *gorm.DB) *DB { return &DB{db: db} }

type txKey struct{}

var _ port.TransactionRunner = (*DB)(nil)

// RunInTransaction runs fn in a transaction propagated through ctx.
// Nested calls join the outer transaction.
func (d *DB) RunInTransaction(ctx context.Context, fn func(ctx context.Context) error) error {
	if _, ok := ctx.Value(txKey{}).(*gorm.DB); ok {
		return fn(ctx)
	}
	return d.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(context.WithValue(ctx, txKey{}, tx))
	})
}

func (d *DB) conn(ctx context.Context) *gorm.DB {
	if tx, ok := ctx.Value(txKey{}).(*gorm.DB); ok {
		return tx
	}
	return d.db.WithContext(ctx)
}

// mapErr translates driver errors into domain sentinels.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return errs.ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return fmt.Errorf("%w: %s", errs.ErrConflict, pg.ConstraintName)
	}
	return err
}

func likeTerm(q string) string {
	return "%" + pagination.EscapeLike(strings.TrimSpace(q)) + "%"
}

const likeEscape = " " + pagination.LikeEscapeClause

func normalize(p pagination.Page) pagination.Page {
	p.Normalize()
	return p
}
