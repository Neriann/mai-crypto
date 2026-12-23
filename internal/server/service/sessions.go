package service

import (
	"context"
	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/server/repository"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const grace = 8 * time.Second

type Sessions struct {
	Repository repository.Sessions
	ReplayBox  cipher.AEAD
}

func randomToken() string        { b := make([]byte, 32); rand.Read(b); return hex.EncodeToString(b) }
func digest(token string) []byte { h := sha256.Sum256([]byte(token)); return h[:] }
func (s Sessions) Login(ctx context.Context, access string) (string, error) {
	return s.Repository.Login(ctx, digest(access), time.Now().UnixNano())
}

func (s Sessions) Logout(ctx context.Context, access string) error {
	_, err := retryTransaction(ctx, func() (struct{}, error) {
		return struct{}{}, s.logout(ctx, access)
	})
	return err
}

func (s Sessions) logout(ctx context.Context, access string) error {
	tx, e := s.Repository.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	id, e := tx.ActiveID(digest(access), time.Now().UnixNano())
	if e != nil {
		return e
	}
	if e = tx.Revoke(id); e != nil {
		return e
	}
	return tx.Commit()
}
func (s Sessions) Issue(ctx context.Context, user, refresh string) (fileapi.Session, error) {
	return retryTransaction(ctx, func() (fileapi.Session, error) {
		return s.issue(ctx, user, refresh)
	})
}

func (s Sessions) issue(ctx context.Context, user, refresh string) (pair fileapi.Session, err error) {
	tx, e := s.Repository.Begin(ctx)
	if e != nil {
		return pair, e
	}
	defer tx.Rollback()
	var sid, generation int64
	now := time.Now()
	deadline := now.Add(30 * 24 * time.Hour).UnixNano()
	old := digest(refresh)
	if user == "" {
		record, e := tx.Refresh(old)
		if e != nil {
			return pair, e
		}
		now = time.Now()
		sid, generation, deadline = record.SessionID, record.Generation, record.Deadline
		if record.Revoked || deadline <= now.UnixNano() {
			return pair, domain.ErrUnauthorized
		}
		if record.Until.Valid {
			// Only the immediate predecessor retains ciphertext.
			if record.Until.Int64 > now.UnixNano() && len(record.Pair) > 0 {
				data, e := s.ReplayBox.Open(nil, nil, record.Pair, old)
				if e != nil {
					return pair, e
				}
				e = json.Unmarshal(data, &pair)
				return pair, e
			}
			if e = tx.Revoke(sid); e != nil {
				return pair, e
			}
			if e = tx.Commit(); e != nil {
				return pair, e
			}
			return pair, domain.ErrUnauthorized
		}
	}
	pair = fileapi.Session{Token: randomToken(), Refresh: randomToken()}
	expires := min(now.Add(10*time.Minute).UnixNano(), deadline)
	if user != "" {
		sid, e = tx.Insert(user, digest(pair.Token), expires, deadline)
		if e != nil {
			return pair, e
		}
	} else {
		if e = tx.RotateAccess(sid, digest(pair.Token), expires); e != nil {
			return pair, e
		}
		if e = tx.ClearReplay(sid); e != nil {
			return pair, e
		}
		data, _ := json.Marshal(pair)
		sealed := s.ReplayBox.Seal(nil, nil, data, old)
		if e = tx.SaveReplay(old, sealed, min(time.Now().Add(grace).UnixNano(), deadline)); e != nil {
			return pair, e
		}
	}
	if e = tx.InsertRefresh(digest(pair.Refresh), sid, generation+1); e != nil {
		return pair, e
	}
	return pair, tx.Commit()
}
