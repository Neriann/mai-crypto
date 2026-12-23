package sqlite

import (
	"database/sql"
	"errors"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
)

// Operations stores the journal using the store's existing connection pool.
type Operations struct {
	DB *sql.DB
}

func (r Operations) Lookup(user, id string) (fileapi.Operation, string, error) {
	o := fileapi.Operation{ID: id}
	var claim string
	err := r.DB.QueryRow(`SELECT kind,name,digest,status,size,created_at,updated_at,claim
		FROM operations WHERE login=? AND id=?`, user, id).
		Scan(&o.Type, &o.Name, &o.Digest, &o.Status, &o.Size, &o.CreatedAt, &o.UpdatedAt, &claim)
	if errors.Is(err, sql.ErrNoRows) {
		err = domain.ErrNotFound
	}
	return o, claim, err
}

func (r Operations) List(user string) ([]fileapi.Operation, error) {
	return r.list(`WHERE login=? ORDER BY rowid DESC`, user)
}

func (r Operations) PendingUploads(user, name string) ([]fileapi.Operation, error) {
	const pending = `WHERE login=? AND status='pending' AND kind='upload'`
	if name != "" {
		return r.list(pending+` AND name=? ORDER BY rowid DESC`, user, name)
	}
	return r.list(pending+` ORDER BY rowid DESC`, user)
}

func (r Operations) list(filter string, args ...any) ([]fileapi.Operation, error) {
	rows, err := r.DB.Query(`SELECT id,kind,name,digest,status,size,created_at,updated_at
		FROM operations `+filter, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []fileapi.Operation{}
	for rows.Next() {
		var o fileapi.Operation
		if err := rows.Scan(&o.ID, &o.Type, &o.Name, &o.Digest, &o.Status, &o.Size, &o.CreatedAt, &o.UpdatedAt); err != nil {
			return nil, err
		}
		list = append(list, o)
	}
	return list, rows.Err()
}
