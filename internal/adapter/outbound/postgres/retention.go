package postgres

import (
	"context"
	"time"
)

const deleteBatchSize = 5000

// deleteInBatches removes the rows of table matching where (with a single
// cutoff argument) in short batches, so retention never holds long locks
// on the time-series tables. table and where are package constants, never
// user input.
func deleteInBatches(ctx context.Context, d *DB, table, where string, cutoff time.Time) (int64, error) {
	var total int64
	sql := "DELETE FROM " + table + " WHERE id IN (SELECT id FROM " + table + " WHERE " + where + " LIMIT ?)"
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res := d.conn(ctx).Exec(sql, cutoff, deleteBatchSize)
		if res.Error != nil {
			return total, mapErr(res.Error)
		}
		total += res.RowsAffected
		if res.RowsAffected < deleteBatchSize {
			return total, nil
		}
	}
}
