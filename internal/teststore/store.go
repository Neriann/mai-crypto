// Package teststore opens the file store against an isolated test schema.
package teststore

import (
	"testing"
	"time"

	"coursework/internal/filestore"
	"coursework/internal/testpg"
)

type Database struct {
	testpg.Database
	t testing.TB
}

func New(t testing.TB) Database {
	return Database{Database: testpg.New(t), t: t}
}

func (d Database) Open(dir string) (*filestore.Store, error) {
	return d.OpenWithPublicationTimeout(dir, filestore.DefaultPublicationTimeout)
}

func (d Database) OpenWithPublicationTimeout(dir string, timeout time.Duration) (*filestore.Store, error) {
	store, err := filestore.Open(d.t.Context(), dir, timeout, filestore.DefaultDatabaseConfig(d.URL))
	if err == nil {
		d.t.Cleanup(func() { store.Close() })
	}
	return store, err
}
