package sqlite

import (
	"database/sql"

	"coursework/internal/fileapi"
)

type KeySyncRepository struct{ DB *sql.DB }

type KeyExchangeRow struct {
	fileapi.KeyExchange
	Receiver, Sender int64
	PayloadHash      []byte
}

const keyColumns = "id,state,expires_at,receiver_public,sender_public,nonce,payload,receiver,coalesce(sender,0),payload_hash"

func scanExchange(row interface{ Scan(...any) error }) (x KeyExchangeRow, err error) {
	err = row.Scan(&x.ID, &x.Status, &x.ExpiresAt, &x.ReceiverPublic, &x.SenderPublic, &x.Nonce, &x.Payload, &x.Receiver, &x.Sender, &x.PayloadHash)
	return
}

type KeySyncTx struct{ *sql.Tx }

func (r KeySyncRepository) Begin() (KeySyncTx, error) {
	tx, err := r.DB.Begin()
	return KeySyncTx{tx}, err
}

func (tx KeySyncTx) Authenticate(access []byte, now int64) (login string, sid int64, err error) {
	err = tx.QueryRow("SELECT login,id FROM sessions WHERE access=? AND revoked=0 AND expires>? AND deadline>?", access, now, now).Scan(&login, &sid)
	return
}

func (tx KeySyncTx) Get(login, id string) (KeyExchangeRow, error) {
	return scanExchange(tx.QueryRow("SELECT "+keyColumns+" FROM key_exchanges WHERE login=? AND id=?", login, id))
}

func (tx KeySyncTx) ByRequest(sid int64, request string) (KeyExchangeRow, error) {
	return scanExchange(tx.QueryRow("SELECT "+keyColumns+" FROM key_exchanges WHERE receiver=? AND request_id=?", sid, request))
}

func (tx KeySyncTx) ActiveCount(login string, sid, now int64) (count int, own int, err error) {
	err = tx.QueryRow(`SELECT count(*), coalesce(sum(receiver=?),0) FROM key_exchanges
		WHERE login=? AND expires_at>? AND state IN ('pending','accepted','transferred')`, sid, login, now).Scan(&count, &own)
	return
}

func (tx KeySyncTx) Insert(login, id, request string, receiver int64, public []byte, created, expires int64) error {
	_, err := tx.Exec(`INSERT INTO key_exchanges(id,request_id,login,receiver,receiver_public,created_at,expires_at,state)
		VALUES(?,?,?,?,?,?,?,'pending')`, id, request, login, receiver, public, created, expires)
	return err
}

func (tx KeySyncTx) Active(login string, sid, now int64) ([]fileapi.KeyExchange, error) {
	rows, err := tx.Query(`SELECT id,state,expires_at,CASE
		WHEN receiver=? THEN ? WHEN sender=? OR state='pending' THEN ? ELSE ? END
		FROM key_exchanges WHERE login=? AND state IN ('pending','accepted','transferred')
		AND expires_at>? ORDER BY created_at,id`, sid, fileapi.KeyOutgoing, sid,
		fileapi.KeyIncoming, fileapi.KeyOtherSession, login, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []fileapi.KeyExchange{}
	for rows.Next() {
		var x fileapi.KeyExchange
		if err := rows.Scan(&x.ID, &x.Status, &x.ExpiresAt, &x.Direction); err != nil {
			return nil, err
		}
		result = append(result, x)
	}
	return result, rows.Err()
}

func (tx KeySyncTx) Accept(id string, sid int64, public []byte) error {
	_, err := tx.Exec("UPDATE key_exchanges SET state='accepted',sender=?,sender_public=? WHERE id=?", sid, public, id)
	return err
}

func (tx KeySyncTx) Transfer(id string, nonce, payload, hash []byte) error {
	_, err := tx.Exec("UPDATE key_exchanges SET state='transferred',nonce=?,payload=?,payload_hash=? WHERE id=?", nonce, payload, hash, id)
	return err
}

func (tx KeySyncTx) End(id, state string) error {
	_, err := tx.Exec("UPDATE key_exchanges SET state=?,nonce=NULL,payload=NULL WHERE id=?", state, id)
	return err
}

func (r KeySyncRepository) Expire(now int64) ([]string, error) {
	rows, err := r.DB.Query(`UPDATE key_exchanges SET state='expired',nonce=NULL,payload=NULL
		WHERE expires_at<=? AND state IN ('pending','accepted','transferred') RETURNING id`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
