package postgres

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
)

type Accounts struct{ DB *sql.DB }

func (r Accounts) Insert(ctx context.Context, login string, record []byte) error {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	return requireChange(r.DB.ExecContext(ctx, `INSERT INTO users(login,record)
        VALUES($1,$2) ON CONFLICT(login) DO NOTHING`, login, record))
}

func (r Accounts) Record(ctx context.Context, login string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	var record []byte
	err := r.DB.QueryRowContext(ctx, "SELECT record FROM users WHERE login=$1", login).Scan(&record)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fs.ErrNotExist
	}
	return record, classify(err)
}

// Both key initialization and quota decisions serialize on the account row.
func (tx keySyncTx) AccountRecord(login string) ([]byte, error) {
	var record []byte
	err := tx.scan("SELECT record FROM users WHERE login=$1 FOR NO KEY UPDATE", []any{login}, &record)
	return record, err
}

func (tx keySyncTx) LockAccount(login string) error {
	var locked string
	return tx.scan("SELECT login FROM users WHERE login=$1 FOR NO KEY UPDATE", []any{login}, &locked)
}

func (tx keySyncTx) SetAccountRecord(login string, record []byte) error {
	return tx.exec("UPDATE users SET record=$1 WHERE login=$2", record, login)
}
