package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"coursework/internal/domain"

	"github.com/jackc/pgx/v5/pgconn"
)

const QueryTimeout = 5 * time.Second

type transaction struct {
	*sql.Tx
	ctx    context.Context
	cancel context.CancelFunc
}

func begin(ctx context.Context, db *sql.DB) (transaction, error) {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		cancel()
		return transaction{}, classify(err)
	}
	return transaction{Tx: tx, ctx: ctx, cancel: cancel}, nil
}

func (tx transaction) Commit() error {
	defer tx.cancel()
	err := tx.Tx.Commit()
	if errors.Is(err, sql.ErrTxDone) && tx.ctx.Err() != nil {
		return tx.ctx.Err()
	}
	return classify(err)
}

func (tx transaction) Rollback() error {
	defer tx.cancel()
	return tx.Tx.Rollback()
}

func (tx transaction) exec(query string, args ...any) error {
	_, err := tx.ExecContext(tx.ctx, query, args...)
	return classify(err)
}

func (tx transaction) scan(query string, args []any, dest ...any) error {
	return classify(tx.QueryRowContext(tx.ctx, query, args...).Scan(dest...))
}

func classify(err error) error {
	if err == nil {
		return nil
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "40001", "40P01":
			return errors.Join(domain.ErrTransactionRetry, err)
		case "57014":
			return errors.Join(context.DeadlineExceeded, err)
		case "23505", "23503", "23514":
			// Expected conflicts are handled by the statement or its caller.
			return err
		}
		if strings.HasPrefix(pg.Code, "08") || pg.Code == "57P01" || pg.Code == "57P03" {
			return errors.Join(domain.ErrDatabaseUnavailable, err)
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if pgconn.Timeout(err) {
		return errors.Join(context.DeadlineExceeded, err)
	}
	var network net.Error
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.As(err, &network) || pgconn.SafeToRetry(err) {
		return errors.Join(domain.ErrDatabaseUnavailable, err)
	}
	return err
}

func requireChange(result sql.Result, err error) error {
	if err != nil {
		return classify(err)
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return domain.ErrConflict
	}
	return classify(err)
}
