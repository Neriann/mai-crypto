package sqlite

import "database/sql"

type Sessions struct{ DB *sql.DB }
type SessionTx struct{ *sql.Tx }

func (r Sessions) Begin() (SessionTx, error) {
	tx, err := r.DB.Begin()
	return SessionTx{tx}, err
}

func (r Sessions) Login(access []byte, now int64) (string, error) {
	var user string
	err := r.DB.QueryRow("SELECT login FROM sessions WHERE access=? AND revoked=0 AND expires>? AND deadline>?", access, now, now).Scan(&user)
	return user, err
}

func (r Sessions) Purge(now int64) error {
	_, err := r.DB.Exec("UPDATE refresh_tokens SET pair=NULL WHERE pair IS NOT NULL AND until_ns<=?", now)
	return err
}

func (tx SessionTx) ActiveID(access []byte, now int64) (int64, error) {
	var id int64
	err := tx.QueryRow("SELECT id FROM sessions WHERE access=? AND revoked=0 AND expires>?", access, now).Scan(&id)
	return id, err
}

func (tx SessionTx) Revoke(id int64) error {
	if _, err := tx.Exec("UPDATE sessions SET revoked=1 WHERE id=?", id); err != nil {
		return err
	}
	return tx.ClearReplay(id)
}

func (tx SessionTx) ClearReplay(id int64) error {
	_, err := tx.Exec("UPDATE refresh_tokens SET pair=NULL WHERE sid=? AND pair IS NOT NULL", id)
	return err
}

type Refresh struct {
	SessionID, Generation, Deadline int64
	Until                           sql.NullInt64
	Pair                            []byte
	Revoked                         bool
}

func (tx SessionTx) Refresh(hash []byte) (Refresh, error) {
	var r Refresh
	err := tx.QueryRow(`SELECT sid,generation,until_ns,pair,revoked,deadline
		FROM refresh_tokens JOIN sessions ON sid=id WHERE hash=?`, hash).
		Scan(&r.SessionID, &r.Generation, &r.Until, &r.Pair, &r.Revoked, &r.Deadline)
	return r, err
}

func (tx SessionTx) Insert(user string, access []byte, expires, deadline int64) (int64, error) {
	result, err := tx.Exec("INSERT INTO sessions(login,access,expires,deadline) VALUES(?,?,?,?)", user, access, expires, deadline)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

func (tx SessionTx) RotateAccess(id int64, access []byte, expires int64) error {
	_, err := tx.Exec("UPDATE sessions SET access=?,expires=? WHERE id=?", access, expires, id)
	return err
}

func (tx SessionTx) SaveReplay(hash, sealed []byte, until int64) error {
	_, err := tx.Exec("UPDATE refresh_tokens SET pair=?,until_ns=? WHERE hash=?", sealed, until, hash)
	return err
}

func (tx SessionTx) InsertRefresh(hash []byte, id, generation int64) error {
	_, err := tx.Exec("INSERT INTO refresh_tokens(hash,sid,generation) VALUES(?,?,?)", hash, id, generation)
	return err
}
