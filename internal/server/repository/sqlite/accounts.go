package sqlite

import (
	"database/sql"
	"errors"
	"io/fs"

	"coursework/internal/domain"
)

type Accounts struct{ DB *sql.DB }

func (r Accounts) Insert(login string, record []byte) error {
	result, err := r.DB.Exec("INSERT INTO users VALUES(?,?) ON CONFLICT(login) DO NOTHING", login, record)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return domain.ErrConflict
	}
	return err
}

func (r Accounts) Record(login string) ([]byte, error) {
	var record []byte
	err := r.DB.QueryRow("SELECT record FROM users WHERE login=?", login).Scan(&record)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fs.ErrNotExist
	}
	return record, err
}

// The enclosing transaction serializes account-key initialization.
func (tx KeySyncTx) AccountRecord(login string) ([]byte, error) {
	var record []byte
	err := tx.QueryRow("SELECT record FROM users WHERE login=?", login).Scan(&record)
	return record, err
}

func (tx KeySyncTx) SetAccountRecord(login string, record []byte) error {
	_, err := tx.Exec("UPDATE users SET record=? WHERE login=?", record, login)
	return err
}
