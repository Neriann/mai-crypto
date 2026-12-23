package filestore

import (
	"crypto/rand"
	"encoding/hex"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/server/repository/sqlite"
	"coursework/internal/server/service"
)

var ErrUnauthorized = domain.ErrUnauthorized

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) sessions() sqlite.Sessions { return sqlite.Sessions{DB: s.db} }

func (s *Store) sessionService() service.Sessions {
	return service.Sessions{Repository: s.sessions(), ReplayBox: s.box}
}

func (s *Store) Login(access string) (string, error) {
	return s.sessionService().Login(access)
}

func (s *Store) Logout(access string) error {
	return s.sessionService().Logout(access)
}

func (s *Store) Issue(user, refresh string) (fileapi.Session, error) {
	return s.sessionService().Issue(user, refresh)
}

func (s *Store) KeySync() service.KeySyncService {
	return service.KeySyncService{Repository: sqlite.KeySyncRepository{DB: s.db}}
}
