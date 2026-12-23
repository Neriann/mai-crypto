package postgres

import (
	"context"
	"database/sql"

	"coursework/internal/fileapi"
	"coursework/internal/server/repository"
)

type KeySyncRepository struct{ DB *sql.DB }

const keyColumns = "id,state,expires_at,receiver_public,sender_public,nonce,payload,receiver,coalesce(sender,0),payload_hash"

func scanExchange(row *sql.Row) (x repository.KeyExchangeRow, err error) {
	err = row.Scan(&x.ID, &x.Status, &x.ExpiresAt, &x.ReceiverPublic, &x.SenderPublic, &x.Nonce, &x.Payload, &x.Receiver, &x.Sender, &x.PayloadHash)
	return x, classify(err)
}

type keySyncTx struct{ transaction }

func (r KeySyncRepository) Begin(ctx context.Context) (repository.KeySyncTx, error) {
	tx, err := begin(ctx, r.DB)
	return keySyncTx{tx}, err
}

func (tx keySyncTx) Authenticate(access []byte, now int64) (login string, sid int64, err error) {
	err = tx.scan(`SELECT login,id FROM sessions
        WHERE access=$1 AND NOT revoked AND expires>$2 AND deadline>$2 FOR SHARE`, []any{access, now}, &login, &sid)
	return
}

func (tx keySyncTx) Get(login, id string) (repository.KeyExchangeRow, error) {
	return scanExchange(tx.QueryRowContext(tx.ctx, "SELECT "+keyColumns+" FROM key_exchanges WHERE login=$1 AND id=$2 FOR UPDATE", login, id))
}

func (tx keySyncTx) ByRequest(sid int64, request string) (repository.KeyExchangeRow, error) {
	return scanExchange(tx.QueryRowContext(tx.ctx, "SELECT "+keyColumns+" FROM key_exchanges WHERE receiver=$1 AND request_id=$2", sid, request))
}

func (tx keySyncTx) ActiveCount(login string, sid, now int64) (count int, own int, err error) {
	err = tx.scan(`SELECT count(*), count(*) FILTER (WHERE receiver=$1) FROM key_exchanges
        WHERE login=$2 AND expires_at>$3 AND state IN ('pending','accepted','transferred')`,
		[]any{sid, login, now}, &count, &own)
	return
}

func (tx keySyncTx) Insert(login, id, request string, receiver int64, public []byte, created, expires int64) error {
	return tx.exec(`INSERT INTO key_exchanges(id,request_id,login,receiver,receiver_public,created_at,expires_at,state)
        VALUES($1,$2,$3,$4,$5,$6,$7,'pending')`, id, request, login, receiver, public, created, expires)
}

func (tx keySyncTx) Active(login string, sid, now int64) ([]fileapi.KeyExchange, error) {
	rows, err := tx.QueryContext(tx.ctx, `SELECT id,state,expires_at,CASE
        WHEN receiver=$1 THEN $2::text WHEN sender=$1 OR state='pending' THEN $3 ELSE $4 END
        FROM key_exchanges WHERE login=$5 AND state IN ('pending','accepted','transferred')
        AND expires_at>$6 ORDER BY created_at,id`, sid, fileapi.KeyOutgoing,
		fileapi.KeyIncoming, fileapi.KeyOtherSession, login, now)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	result := []fileapi.KeyExchange{}
	for rows.Next() {
		var x fileapi.KeyExchange
		if err := rows.Scan(&x.ID, &x.Status, &x.ExpiresAt, &x.Direction); err != nil {
			return nil, classify(err)
		}
		result = append(result, x)
	}
	return result, classify(rows.Err())
}

func (tx keySyncTx) Accept(id string, sid int64, public []byte) error {
	return tx.exec("UPDATE key_exchanges SET state='accepted',sender=$1,sender_public=$2 WHERE id=$3", sid, public, id)
}

func (tx keySyncTx) Transfer(id string, nonce, payload, hash []byte) error {
	return tx.exec("UPDATE key_exchanges SET state='transferred',nonce=$1,payload=$2,payload_hash=$3 WHERE id=$4", nonce, payload, hash, id)
}

func (tx keySyncTx) End(id, state string) error {
	return tx.exec("UPDATE key_exchanges SET state=$1,nonce=NULL,payload=NULL WHERE id=$2", state, id)
}

func (r KeySyncRepository) Expire(ctx context.Context, now int64) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	rows, err := r.DB.QueryContext(ctx, `WITH due AS (
        SELECT id FROM key_exchanges WHERE expires_at<=$1 AND state IN ('pending','accepted','transferred')
        FOR UPDATE SKIP LOCKED
    )
    UPDATE key_exchanges x SET state='expired',nonce=NULL,payload=NULL FROM due WHERE x.id=due.id RETURNING x.id`, now)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, classify(err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, classify(err)
	}
	return ids, nil
}
