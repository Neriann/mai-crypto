package filestore

import (
	"context"
	"crypto/rand"
	"encoding/hex"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/server/repository/postgres"
	"coursework/internal/server/service"
)

var ErrUnauthorized = domain.ErrUnauthorized

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) sessions() postgres.Sessions { return postgres.Sessions{DB: s.db} }

func (s *Store) sessionService() service.Sessions {
	return service.Sessions{Repository: s.sessions(), ReplayBox: s.box}
}

func (s *Store) Login(access string) (string, error) {
	return s.LoginContext(context.Background(), access)
}

func (s *Store) Logout(access string) error {
	return s.LogoutContext(context.Background(), access)
}

func (s *Store) Issue(user, refresh string) (fileapi.Session, error) {
	return s.IssueContext(context.Background(), user, refresh)
}

func (s *Store) LoginContext(ctx context.Context, access string) (string, error) {
	return s.sessionService().Login(ctx, access)
}

func (s *Store) LogoutContext(ctx context.Context, access string) error {
	return s.sessionService().Logout(ctx, access)
}

func (s *Store) IssueContext(ctx context.Context, user, refresh string) (fileapi.Session, error) {
	return s.sessionService().Issue(ctx, user, refresh)
}

func (s *Store) KeySync() service.KeySyncService {
	return service.KeySyncService{Repository: postgres.KeySyncRepository{DB: s.db}}
}
