package filestore

import (
	"coursework/internal/fileapi"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

const grace = 8 * time.Second

var ErrUnauthorized = errors.New("invalid session")

func randomToken() string        { b := make([]byte, 32); rand.Read(b); return hex.EncodeToString(b) }
func digest(token string) []byte { h := sha256.Sum256([]byte(token)); return h[:] }
func (s *Store) Login(access string) (string, error) {
	var user string
	now := time.Now().UnixNano()
	err := s.db.QueryRow("SELECT login FROM sessions WHERE access=? AND revoked=0 AND expires>? AND deadline>?", digest(access), now, now).Scan(&user)
	return user, err
}
func revoke(tx *sql.Tx, id int64) error {
	if _, err := tx.Exec("UPDATE sessions SET revoked=1 WHERE id=?", id); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE refresh_tokens SET pair=NULL WHERE sid=?", id)
	return err
}
func (s *Store) Logout(access string) error {
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var id int64
	if e = tx.QueryRow("SELECT id FROM sessions WHERE access=? AND revoked=0 AND expires>?", digest(access), time.Now().UnixNano()).Scan(&id); e != nil {
		return e
	}
	if e = revoke(tx, id); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *Store) Issue(user, refresh string) (pair fileapi.Session, err error) {
	tx, e := s.db.Begin()
	if e != nil {
		return pair, e
	}
	defer tx.Rollback()
	var sid, generation int64
	now := time.Now()
	deadline := now.Add(30 * 24 * time.Hour).UnixNano()
	old := digest(refresh)
	if user == "" {
		var until sql.NullInt64
		var sealed []byte
		var revoked bool
		e = tx.QueryRow(`SELECT sid,generation,until_ns,pair,revoked,deadline FROM refresh_tokens JOIN sessions ON sid=id WHERE hash=?`, old).Scan(&sid, &generation, &until, &sealed, &revoked, &deadline)
		if e != nil {
			return pair, e
		}
		if revoked || deadline <= now.UnixNano() {
			return pair, ErrUnauthorized
		}
		if until.Valid {
			// Only the immediate predecessor retains ciphertext.
			if until.Int64 > now.UnixNano() && len(sealed) > 0 {
				data, e := s.box.Open(nil, nil, sealed, old)
				if e != nil {
					return pair, e
				}
				e = json.Unmarshal(data, &pair)
				return pair, e
			}
			if e = revoke(tx, sid); e != nil {
				return pair, e
			}
			if e = tx.Commit(); e != nil {
				return pair, e
			}
			return pair, ErrUnauthorized
		}
	}
	pair = fileapi.Session{Token: randomToken(), Refresh: randomToken()}
	expires := min(now.Add(10*time.Minute).UnixNano(), deadline)
	if user != "" {
		result, e := tx.Exec("INSERT INTO sessions(login,access,expires,deadline) VALUES(?,?,?,?)", user, digest(pair.Token), expires, deadline)
		if e != nil {
			return pair, e
		}
		sid, e = result.LastInsertId()
		if e != nil {
			return pair, e
		}
	} else {
		if _, e = tx.Exec("UPDATE sessions SET access=?,expires=? WHERE id=?", digest(pair.Token), expires, sid); e != nil {
			return pair, e
		}
		if _, e = tx.Exec("UPDATE refresh_tokens SET pair=NULL WHERE sid=? AND pair IS NOT NULL", sid); e != nil {
			return pair, e
		}
		data, _ := json.Marshal(pair)
		sealed := s.box.Seal(nil, nil, data, old)
		if _, e = tx.Exec("UPDATE refresh_tokens SET pair=?,until_ns=? WHERE hash=?", sealed, min(time.Now().Add(grace).UnixNano(), deadline), old); e != nil {
			return pair, e
		}
	}
	if _, e = tx.Exec("INSERT INTO refresh_tokens(hash,sid,generation) VALUES(?,?,?)", digest(pair.Refresh), sid, generation+1); e != nil {
		return pair, e
	}
	return pair, tx.Commit()
}
