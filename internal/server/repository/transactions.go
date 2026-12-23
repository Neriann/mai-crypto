package repository

import (
	"context"
	"database/sql"

	"coursework/internal/fileapi"
)

type Refresh struct {
	SessionID, Generation, Deadline int64
	Until                           sql.NullInt64
	Pair                            []byte
	Revoked                         bool
}

type Sessions interface {
	Begin(context.Context) (SessionTx, error)
	Login(context.Context, []byte, int64) (string, error)
}

type SessionTx interface {
	Commit() error
	Rollback() error
	ActiveID([]byte, int64) (int64, error)
	Revoke(int64) error
	ClearReplay(int64) error
	Refresh([]byte) (Refresh, error)
	Insert(string, []byte, int64, int64) (int64, error)
	RotateAccess(int64, []byte, int64) error
	SaveReplay([]byte, []byte, int64) error
	InsertRefresh([]byte, int64, int64) error
}

type KeyExchangeRow struct {
	fileapi.KeyExchange
	Receiver, Sender int64
	PayloadHash      []byte
}

type KeySync interface {
	Begin(context.Context) (KeySyncTx, error)
	Expire(context.Context, int64) ([]string, error)
}

type KeySyncTx interface {
	Commit() error
	Rollback() error
	Authenticate([]byte, int64) (string, int64, error)
	AccountRecord(string) ([]byte, error)
	SetAccountRecord(string, []byte) error
	LockAccount(string) error
	Get(string, string) (KeyExchangeRow, error)
	ByRequest(int64, string) (KeyExchangeRow, error)
	ActiveCount(string, int64, int64) (int, int, error)
	Insert(string, string, string, int64, []byte, int64, int64) error
	Active(string, int64, int64) ([]fileapi.KeyExchange, error)
	Accept(string, int64, []byte) error
	Transfer(string, []byte, []byte, []byte) error
	End(string, string) error
}
