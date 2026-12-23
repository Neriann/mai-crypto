package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"log/slog"
	"time"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/server/repository"
	"coursework/internal/validation"
)

type KeySyncService struct{ Repository repository.KeySync }

var (
	ErrKeyMessage       = errors.New("invalid key exchange message")
	ErrLegacyAccountKey = errors.New("unknown initialization state for legacy account")
)

func (s KeySyncService) InitAccountKey(ctx context.Context, access, id string) error {
	_, err := retryTransaction(ctx, func() (struct{}, error) {
		return struct{}{}, s.initAccountKey(ctx, access, id)
	})
	return err
}

func (s KeySyncService) initAccountKey(ctx context.Context, access, id string) error {
	if !validation.ValidID(id) {
		return ErrKeyMessage
	}
	claim, err := hex.DecodeString(id)
	var empty [accountKeyIDSize]byte
	if err != nil || bytes.Equal(claim, empty[:]) {
		return ErrKeyMessage
	}

	tx, err := s.Repository.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	login, _, err := tx.Authenticate(digest(access), time.Now().UnixNano())
	if err != nil {
		return sessionError(err)
	}
	record, err := tx.AccountRecord(login)
	if err != nil {
		return err
	}
	if len(record) == passwordRecordSize {
		return ErrLegacyAccountKey
	}
	if len(record) != accountRecordSize {
		return errors.New("invalid account record")
	}

	stored := record[passwordRecordSize:]
	if bytes.Equal(stored, claim) {
		return nil
	}
	if !bytes.Equal(stored, empty[:]) {
		return domain.ErrConflict
	}
	copy(stored, claim)
	if err := tx.SetAccountRecord(login, record); err != nil {
		return err
	}
	return tx.Commit()
}

func (s KeySyncService) Expire(ctx context.Context) error {
	ids, err := s.Repository.Expire(ctx, time.Now().UnixNano())
	for _, id := range ids {
		slog.Info("key exchange state changed", "exchange_id", id, "state", fileapi.KeyExpired)
	}
	return err
}

func (s KeySyncService) Handle(ctx context.Context, access, action, id string, msg fileapi.KeyMessage) (any, error) {
	return retryTransaction(ctx, func() (any, error) {
		return s.handle(ctx, access, action, id, msg)
	})
}

func (s KeySyncService) handle(ctx context.Context, access, action, id string, msg fileapi.KeyMessage) (any, error) {
	if action != "create" && action != "list" && !validation.ValidID(id) {
		return nil, ErrKeyMessage
	}
	tx, err := s.Repository.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	now := time.Now()
	login, sid, err := tx.Authenticate(digest(access), now.UnixNano())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if action == "list" {
		return tx.Active(login, sid, now.UnixNano())
	}
	if action == "create" {
		return createKeyExchange(tx, login, sid, msg)
	}
	x, err := tx.Get(login, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if sid != x.Receiver && sid != x.Sender && action != "cancel" && !(action == "accept" && x.Status == fileapi.KeyPending) {
		return nil, domain.ErrNotFound
	}
	if x.ExpiresAt <= time.Now().UnixNano() && !keyExchangeEnded(x.Status) {
		if err := tx.End(id, fileapi.KeyExpired); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		slog.Info("key exchange state changed", "exchange_id", id, "state", fileapi.KeyExpired)
		x.Status, x.Nonce, x.Payload = fileapi.KeyExpired, nil, nil
		if action == "get" {
			return x.KeyExchange, nil
		}
		return nil, domain.ErrConflict
	}
	if action != "get" {
		state, err := advanceKeyExchange(tx, x, sid, action, msg)
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		if state != x.Status {
			slog.Info("key exchange state changed", "exchange_id", id, "state", state)
		}
		return nil, nil
	}
	if sid != x.Receiver {
		x.Nonce, x.Payload = nil, nil
	}
	return x.KeyExchange, nil
}

func createKeyExchange(tx repository.KeySyncTx, login string, sid int64, msg fileapi.KeyMessage) (fileapi.KeyExchange, error) {
	if !validation.ValidID(msg.RequestID) || len(msg.Public) != fileapi.DHPublicSize {
		return fileapi.KeyExchange{}, ErrKeyMessage
	}
	if err := tx.LockAccount(login); err != nil {
		return fileapi.KeyExchange{}, err
	}
	now := time.Now()
	x, err := tx.ByRequest(sid, msg.RequestID)
	if err == nil {
		if !bytes.Equal(x.ReceiverPublic, msg.Public) {
			return fileapi.KeyExchange{}, domain.ErrConflict
		}
		x.Nonce, x.Payload = nil, nil
		return x.KeyExchange, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fileapi.KeyExchange{}, err
	}
	count, own, err := tx.ActiveCount(login, sid, now.UnixNano())
	if err != nil {
		return fileapi.KeyExchange{}, err
	}
	if count >= 32 || own != 0 {
		return fileapi.KeyExchange{}, domain.ErrConflict
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return fileapi.KeyExchange{}, err
	}
	result := fileapi.KeyExchange{ID: hex.EncodeToString(id[:]), Status: fileapi.KeyPending,
		ReceiverPublic: msg.Public, ExpiresAt: now.Add(fileapi.KeyExchangeTTL * time.Second).UnixNano()}
	if err := tx.Insert(login, result.ID, msg.RequestID, sid, msg.Public, now.UnixNano(), result.ExpiresAt); err != nil {
		return fileapi.KeyExchange{}, err
	}
	if err := tx.Commit(); err != nil {
		return fileapi.KeyExchange{}, err
	}
	slog.Info("key exchange state changed", "exchange_id", result.ID, "state", result.Status)
	return result, nil
}

func keyExchangeEnded(state string) bool {
	return state == fileapi.KeyCompleted || state == fileapi.KeyExpired || state == fileapi.KeyCancelled
}

func advanceKeyExchange(tx repository.KeySyncTx, x repository.KeyExchangeRow, sid int64, action string, msg fileapi.KeyMessage) (string, error) {
	switch action {
	case "accept":
		if len(msg.Public) != fileapi.DHPublicSize {
			return "", ErrKeyMessage
		}
		if sid == x.Sender && bytes.Equal(msg.Public, x.SenderPublic) {
			return x.Status, nil
		}
		if x.Status == fileapi.KeyPending && sid != x.Receiver {
			return fileapi.KeyAccepted, tx.Accept(x.ID, sid, msg.Public)
		}
	case "payload":
		if len(msg.Nonce) != fileapi.KeyNonceSize || len(msg.Payload) != fileapi.KeyPayloadSize {
			return "", ErrKeyMessage
		}
		if sid == x.Sender {
			hash := sha256.Sum256(append(msg.Nonce, msg.Payload...))
			switch x.Status {
			case fileapi.KeyAccepted:
				return fileapi.KeyTransferred, tx.Transfer(x.ID, msg.Nonce, msg.Payload, hash[:])
			case fileapi.KeyTransferred, fileapi.KeyCompleted:
				if bytes.Equal(hash[:], x.PayloadHash) {
					return x.Status, nil
				}
			}
		}
	case "complete":
		if sid == x.Receiver {
			switch x.Status {
			case fileapi.KeyTransferred:
				return fileapi.KeyCompleted, tx.End(x.ID, fileapi.KeyCompleted)
			case fileapi.KeyCompleted:
				return x.Status, nil
			}
		}
	case "cancel":
		if x.Status == fileapi.KeyCancelled {
			return x.Status, nil
		}
		if !keyExchangeEnded(x.Status) {
			return fileapi.KeyCancelled, tx.End(x.ID, fileapi.KeyCancelled)
		}
	default:
		return "", ErrKeyMessage
	}
	return "", domain.ErrConflict
}
