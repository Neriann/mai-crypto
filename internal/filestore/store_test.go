package filestore

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestConcurrentCreate(t *testing.T) {
	cfg := newTestDatabase(t)
	root := t.TempDir()
	store, err := Open(t.Context(), root, DefaultPublicationTimeout, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	for _, tt := range []struct {
		name, directory string
		save            func([]byte) error
	}{
		{"account", "accounts", func(data []byte) error { return store.SaveAccount("same", data) }},
		{"file", filepath.Join("files", "alice"), func(data []byte) error { return store.Save("alice", "same", data) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const workers = 16
			start := make(chan struct{})
			results := make(chan error, workers)
			var group sync.WaitGroup
			for i := range workers {
				group.Go(func() {
					<-start
					results <- tt.save([]byte{byte(i)})
				})
			}
			close(start)
			group.Wait()
			close(results)
			success := 0
			for err := range results {
				switch {
				case err == nil:
					success++
				case !errors.Is(err, ErrConflict):
					t.Errorf("unexpected error: %v", err)
				}
			}
			if success != 1 {
				t.Fatalf("successful writes: %d", success)
			}
			if tt.name == "account" {
				record, err := store.Account("same")
				if err != nil || len(record) != 1 || record[0] >= workers {
					t.Fatal(record, err)
				}
				return
			}
			entries, err := os.ReadDir(filepath.Join(root, tt.directory))
			if err != nil || len(entries) != 1 || entries[0].Name() != "same" {
				t.Errorf("entries after concurrent writes: %v, %v", entries, err)
			}
		})
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(t.Context(), root, DefaultPublicationTimeout, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	in, err := reopened.OpenFile("alice", "same")
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	data, err := io.ReadAll(in)
	if err != nil || len(data) != 1 || data[0] >= 16 {
		t.Errorf("reopened file: %x, %v", data, err)
	}
}

func TestRejectUnsafeNames(t *testing.T) {
	store, err := Open(t.Context(), t.TempDir(), DefaultPublicationTimeout, newTestDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, name := range []string{"", ".", "..", "../alice", "/absolute", "a/b", "a\\b", "a\x00b", ".tmp-secret"} {
		if err := store.Save("alice", name, nil); !errors.Is(err, ErrName) {
			t.Errorf("Save %q: %v", name, err)
		}
		if err := store.Delete("alice", name); !errors.Is(err, ErrName) {
			t.Errorf("Delete %q: %v", name, err)
		}
	}
	if _, err := store.List("../accounts"); !errors.Is(err, ErrName) {
		t.Errorf("List: %v", err)
	}
}

func TestSaveReaderConflictBeforeAndDuringCopy(t *testing.T) {
	store, err := Open(t.Context(), t.TempDir(), DefaultPublicationTimeout, newTestDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Save("alice", "existing", []byte("original")); err != nil {
		t.Fatal(err)
	}
	err = store.SaveReader("alice", "existing", readerFunc(func(p []byte) (int, error) {
		t.Fatal("read body despite existing file")
		return 0, io.EOF
	}))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("want conflict, got %v", err)
	}
	err = store.SaveReader("alice", "racing", readerFunc(func(p []byte) (int, error) {
		if err := store.Save("alice", "racing", []byte("winner")); err != nil {
			t.Fatal(err)
		}
		return copy(p, "loser"), io.EOF
	}))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("want conflict at publication, got %v", err)
	}
	file, err := store.OpenFile("alice", "racing")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil || string(data) != "winner" {
		t.Fatalf("overwrote concurrent file: %q, %v", data, err)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
