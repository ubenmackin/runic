// Package logcleanup provides a background worker for cleaning up old logs.
package logcleanup

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	runiccommon "runic/internal/common"
	"runic/internal/common/log"
)

type Worker struct {
	mu       sync.Mutex
	db       *sql.DB
	logsDB   *sql.DB
	interval time.Duration
	cancel   context.CancelFunc
}

func NewWorker(db *sql.DB, logsDB *sql.DB) *Worker {
	return &Worker{
		db:       db,
		logsDB:   logsDB,
		interval: 24 * time.Hour, // Run once per day
	}
}

// Stop signals the worker to stop. It cancels the context passed to Start(),
// which causes the periodic loop to exit.
func (w *Worker) Stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cancel != nil {
		w.cancel()
		w.cancel = nil
	}
}

func (w *Worker) Start(ctx context.Context) {
	ctx, w.cancel = context.WithCancel(ctx)
	// Run once immediately on startup (protected by recover so goroutine still starts)
	func() {
		defer func() {
			if r := recover(); r != nil {
				log.Error("panic in initial log cleanup", "recover", r)
			}
		}()
		w.runCleanup(ctx)
	}()

	// Then run periodically
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Error("panic in log cleanup worker", "recover", r)
			}
		}()

		ticker := time.NewTicker(w.interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				w.runCleanup(ctx)
			}
		}
	}()
}

func (w *Worker) runCleanup(ctx context.Context) {
	w.mu.Lock()
	defer w.mu.Unlock()

	var retentionDays int
	err := w.db.QueryRowContext(ctx, "SELECT value FROM system_config WHERE key = 'log_retention_days'").Scan(&retentionDays)
	if errors.Is(err, sql.ErrNoRows) {
		retentionDays = 30 // default
	} else if err != nil {
		log.ErrorContext(ctx, "Failed to get log_retention_days for cleanup", "error", err)
		return
	}

	// -1 = unlimited, 0 = disabled (don't store logs)
	if retentionDays == -1 || retentionDays == 0 {
		log.DebugContext(ctx, "Log cleanup skipped", "retention_days", retentionDays)
		return
	}

	if w.logsDB == nil {
		log.ErrorContext(ctx, "LogsDB not initialized for cleanup")
		return
	}

	// The cutoff must share the canonical UTC layout of stored timestamps so
	// SQLite's TEXT comparison deletes only rows older than the retention
	// window. Future rows beyond the ingestion skew are deleted as well:
	// they could never age past the cutoff, and datetime() classifies legacy
	// RFC3339 values by instant so a recent unnormalized row is not mistaken
	// for a future one.
	now := time.Now()
	cutoff := runiccommon.FirewallTimestampCutoff(now.AddDate(0, 0, -retentionDays))
	futureLimit := runiccommon.FirewallTimestampCutoff(now.Add(runiccommon.FirewallTimestampMaxFutureSkew))

	totalDeleted := 0
	batchSize := 1000

	for {
		result, err := w.logsDB.ExecContext(ctx,
			"DELETE FROM firewall_logs WHERE id IN (SELECT id FROM firewall_logs WHERE timestamp < ? OR datetime(timestamp) > datetime(?) LIMIT ?)",
			cutoff, futureLimit, batchSize,
		)
		if err != nil {
			log.ErrorContext(ctx, "Failed to delete old logs", "error", err)
			break
		}

		rowsAffected, err := result.RowsAffected()
		if err != nil {
			log.ErrorContext(ctx, "Failed to get rows affected", "error", err)
			break
		}
		if rowsAffected == 0 {
			break
		}

		totalDeleted += int(rowsAffected)
		log.DebugContext(ctx, "Deleted batch of old logs", "count", rowsAffected, "total", totalDeleted)

		// Small pause between batches to reduce database load
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	if totalDeleted > 0 {
		log.InfoContext(ctx, "Log cleanup completed", "deleted", totalDeleted, "retention_days", retentionDays)
	}
}
