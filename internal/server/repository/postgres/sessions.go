package postgres

import (
	"context"
	"database/sql"

	"coursework/internal/server/repository"
)

type Sessions struct{ DB *sql.DB }
type sessionTx struct{ transaction }

func (r Sessions) Begin(ctx context.Context) (repository.SessionTx, error) {
	tx, err := begin(ctx, r.DB)
	return sessionTx{tx}, err
}

func (r Sessions) Login(ctx context.Context, access []byte, now int64) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	var user string
	err := r.DB.QueryRowContext(ctx, "SELECT login FROM sessions WHERE access=$1 AND NOT revoked AND expires>$2 AND deadline>$2", access, now).Scan(&user)
	return user, classify(err)
}

func (r Sessions) Purge(ctx context.Context, now int64) error {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	// One statement locks only replay rows. Keep lock order consistent with
	// refresh/logout when several rows need purging in the same statement.
	_, err := r.DB.ExecContext(ctx, `WITH due AS (
        SELECT hash FROM refresh_tokens WHERE pair IS NOT NULL AND until_ns<=$1 FOR UPDATE SKIP LOCKED
    )
    UPDATE refresh_tokens t SET pair=NULL FROM due WHERE t.hash=due.hash`, now)
	return classify(err)
}

func (tx sessionTx) ActiveID(access []byte, now int64) (int64, error) {
	var id int64
	err := tx.scan("SELECT id FROM sessions WHERE access=$1 AND NOT revoked AND expires>$2 AND deadline>$2 FOR UPDATE",
		[]any{access, now}, &id)
	return id, err
}

func (tx sessionTx) Revoke(id int64) error {
	if err := tx.exec("UPDATE sessions SET revoked=TRUE WHERE id=$1", id); err != nil {
		return err
	}
	return tx.ClearReplay(id)
}

func (tx sessionTx) ClearReplay(id int64) error {
	return tx.exec("UPDATE refresh_tokens SET pair=NULL WHERE sid=$1 AND pair IS NOT NULL", id)
}

func (tx sessionTx) Refresh(hash []byte) (repository.Refresh, error) {
	var r repository.Refresh
	// The first statement locks the session. A second READ COMMITTED snapshot
	// sees any refresh rotation committed while the lock was being acquired.
	err := tx.scan(`SELECT s.id,s.revoked,s.deadline FROM sessions s
        WHERE s.id=(SELECT sid FROM refresh_tokens WHERE hash=$1) FOR UPDATE`,
		[]any{hash}, &r.SessionID, &r.Revoked, &r.Deadline)
	if err != nil {
		return r, err
	}
	err = tx.scan(`SELECT generation,until_ns,pair FROM refresh_tokens WHERE hash=$1 AND sid=$2`,
		[]any{hash, r.SessionID}, &r.Generation, &r.Until, &r.Pair)
	return r, err
}

func (tx sessionTx) Insert(user string, access []byte, expires, deadline int64) (int64, error) {
	var id int64
	err := tx.scan("INSERT INTO sessions(login,access,expires,deadline) VALUES($1,$2,$3,$4) RETURNING id",
		[]any{user, access, expires, deadline}, &id)
	return id, err
}

func (tx sessionTx) RotateAccess(id int64, access []byte, expires int64) error {
	return tx.exec("UPDATE sessions SET access=$1,expires=$2 WHERE id=$3", access, expires, id)
}

func (tx sessionTx) SaveReplay(hash, sealed []byte, until int64) error {
	return tx.exec("UPDATE refresh_tokens SET pair=$1,until_ns=$2 WHERE hash=$3", sealed, until, hash)
}

func (tx sessionTx) InsertRefresh(hash []byte, id, generation int64) error {
	return tx.exec("INSERT INTO refresh_tokens(hash,sid,generation) VALUES($1,$2,$3)", hash, id, generation)
}
