package filestore

import (
	"bytes"
	"coursework/internal/fileapi"
	"coursework/internal/testpg"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func newTestDatabase(t *testing.T) DatabaseConfig {
	return DefaultDatabaseConfig(testpg.New(t).URL)
}
func openTest(t *testing.T, dir string, cfg DatabaseConfig) *Store {
	t.Helper()
	s, e := Open(t.Context(), dir, DefaultPublicationTimeout, cfg)
	must(t, e)
	t.Cleanup(func() { s.Close() })
	return s
}
func TestFreshSchemaAndReopen(t *testing.T) {
	cfg := newTestDatabase(t)
	dir := t.TempDir()
	s := openTest(t, dir, cfg)
	var version int
	must(t, s.db.QueryRow("SELECT version FROM schema_version").Scan(&version))
	if version != schemaVersion {
		t.Fatalf("schema revision = %d", version)
	}
	var tables, indexes int
	must(t, s.db.QueryRow("SELECT count(*) FROM pg_tables WHERE schemaname=current_schema()").Scan(&tables))
	must(t, s.db.QueryRow("SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname IN ('pending_names','pending_expiry','current_refresh')").Scan(&indexes))
	if tables != 7 || indexes != 3 {
		t.Fatalf("tables=%d indexes=%d", tables, indexes)
	}
	record := bytes.Repeat([]byte{7}, 48)
	must(t, s.SaveAccount("alice", record))
	key, e := os.ReadFile(dir + "/rotation.key")
	must(t, e)
	must(t, s.Close())
	s = openTest(t, dir, cfg)
	data, e := s.Account("alice")
	must(t, e)
	nextKey, e := os.ReadFile(dir + "/rotation.key")
	must(t, e)
	if !bytes.Equal(data, record) || !bytes.Equal(key, nextKey) {
		t.Fatal("restart changed account or key")
	}
	must(t, s.Close())
	key[0] ^= 1
	must(t, os.WriteFile(dir+"/rotation.key", key, 0600))
	refuseStartup(t, dir, cfg, "rotation.key mismatch")
}
func refuseStartup(t *testing.T, dir string, cfg DatabaseConfig, message string) {
	t.Helper()
	s, e := Open(t.Context(), dir, DefaultPublicationTimeout, cfg)
	if e == nil {
		s.Close()
		t.Fatal("unexpected successful startup")
	}
	if !strings.Contains(e.Error(), message) {
		t.Fatal(e)
	}
}
func TestRefusesLegacyWithoutReset(t *testing.T) {
	cfg := newTestDatabase(t)
	dir := t.TempDir()
	s := openTest(t, dir, cfg)
	must(t, s.SaveAccount("alice", make([]byte, 48)))
	_, e := s.db.Exec("UPDATE schema_version SET version=$1", schemaVersion+1)
	must(t, e)
	must(t, s.Close())
	db := (testpg.Database{URL: cfg.URL}).Connect(t)
	refuseStartup(t, dir, cfg, "unsupported database schema version")
	var version int
	var record []byte
	must(t, db.QueryRow("SELECT version FROM schema_version").Scan(&version))
	must(t, db.QueryRow("SELECT record FROM users WHERE login='alice'").Scan(&record))
	if version != schemaVersion+1 || !bytes.Equal(record, make([]byte, 48)) {
		t.Fatal("unsupported database changed")
	}

	dir = t.TempDir()
	cfg = newTestDatabase(t)
	db = (testpg.Database{URL: cfg.URL}).Connect(t)
	must(t, os.Mkdir(dir+"/accounts", 0700))
	must(t, os.WriteFile(dir+"/accounts/alice", make([]byte, 48), 0600))
	refuseStartup(t, dir, cfg, "fresh -data directory")
	var tables int
	must(t, db.QueryRow("SELECT count(*) FROM pg_tables WHERE schemaname=current_schema()").Scan(&tables))
	if tables != 0 {
		t.Fatal("legacy layout initialized")
	}
	_, e = os.Stat(dir + "/accounts/alice")
	must(t, e)
}
func TestRotationRestart(t *testing.T) {
	cfg := newTestDatabase(t)
	dir := t.TempDir()
	s := openTest(t, dir, cfg)
	must(t, s.SaveAccount("u", make([]byte, 48)))
	first, e := s.Issue("u", "")
	must(t, e)
	_, e = s.db.Exec("UPDATE sessions SET expires=0")
	must(t, e)
	if _, e = s.Login(first.Token); e == nil {
		t.Fatal("expired access")
	}
	var group sync.WaitGroup
	results := make([]fileapi.Session, 8)
	for i := range results {
		group.Go(func() {
			p, e := s.Issue("", first.Refresh)
			if e != nil {
				t.Error(e)
			}
			results[i] = p
		})
	}
	group.Wait()
	p := results[0]
	for _, v := range results {
		if p != v || v == first {
			t.Fatal("rotation diverged")
		}
	}
	snapshot := func() [4]int64 {
		var v [4]int64
		var ciphertext []byte
		must(t, s.db.QueryRow(`SELECT count(*),max(until_ns),max(expires),max(deadline),
            (array_agg(pair) FILTER (WHERE pair IS NOT NULL))[1]
            FROM refresh_tokens JOIN sessions ON sid=id`).Scan(&v[0], &v[1], &v[2], &v[3], &ciphertext))
		if v[0] != 2 || len(ciphertext) == 0 || bytes.Contains(ciphertext, []byte(p.Token)) {
			t.Fatal("invalid replay record")
		}
		return v
	}
	before := snapshot()
	must(t, s.Close())
	s = openTest(t, dir, cfg)
	got, e := s.Issue("", first.Refresh)
	must(t, e)
	if got != p || snapshot() != before {
		t.Fatal("grace changed")
	}
	if _, e = s.Issue("", randomToken()); e == nil {
		t.Fatal("unknown token")
	}
	_, e = s.Login(p.Token)
	must(t, e)
	must(t, s.Logout(p.Token))
	for _, r := range []string{first.Refresh, p.Refresh} {
		if _, e = s.Issue("", r); e == nil {
			t.Fatal("logout bypassed")
		}
	}
	var n int
	must(t, s.db.QueryRow("SELECT count(pair) FROM refresh_tokens").Scan(&n))
	if n != 0 {
		t.Fatal("ciphertext survived logout")
	}
}
func TestReplayRevokes(t *testing.T) {
	for _, old := range []bool{false, true} {
		s := openTest(t, t.TempDir(), newTestDatabase(t))
		must(t, s.SaveAccount("u", make([]byte, 48)))
		a, e := s.Issue("u", "")
		must(t, e)
		b, e := s.Issue("", a.Refresh)
		must(t, e)
		if old {
			b, e = s.Issue("", b.Refresh)
			must(t, e)
		} else {
			_, e = s.db.Exec("UPDATE refresh_tokens SET until_ns=0 WHERE pair IS NOT NULL")
			must(t, e)
			must(t, s.purge())
		}
		if _, e = s.Issue("", a.Refresh); !errors.Is(e, ErrUnauthorized) {
			t.Fatal(e)
		}
		if _, e = s.Login(b.Token); e == nil {
			t.Fatal("session survived replay")
		}
		var revoked bool
		var retained int
		must(t, s.db.QueryRow("SELECT revoked,count(pair) FROM sessions JOIN refresh_tokens ON sid=id GROUP BY revoked").Scan(&revoked, &retained))
		if !revoked || retained != 0 {
			t.Fatal(revoked, retained)
		}
	}
}
func TestPublicationRecovery(t *testing.T) {
	cfg := newTestDatabase(t)
	dir := t.TempDir()
	s := openTest(t, dir, cfg)
	must(t, s.SaveAccount("u", make([]byte, 48)))
	must(t, os.Mkdir(dir+"/files/u", 0700))
	data := []byte("body")
	sum := fmt.Sprintf("%x", sha256.Sum256(data))
	for i, name := range []string{"linked", "foreign", "partial", "absent"} {
		id := fmt.Sprintf("%032x", i)
		_, e := s.db.Exec("INSERT INTO operations(login,id,name,digest,status,created_at,updated_at) VALUES('u',$1,$2,$3,'pending',$4,$5)", id, name, sum, s.now().UnixNano(), s.now().UnixNano())
		must(t, e)
		stage := dir + "/" + witness("u", id)
		final := dir + "/files/u/" + name
		switch i {
		case 0:
			must(t, os.WriteFile(stage, data, 0600))
			must(t, os.Link(stage, final))
		case 1:
			must(t, os.WriteFile(stage, data, 0600))
			must(t, os.WriteFile(final, data, 0600))
		case 2:
			must(t, os.WriteFile(dir+"/files/u/.body-abc", data[:1], 0600))
		}
	}
	must(t, s.Close())
	s = openTest(t, dir, cfg)
	list, e := s.Operations("u")
	must(t, e)
	if len(list) != 4 {
		t.Fatal(list)
	}
	for _, o := range list {
		if o.Name == "linked" {
			if o.Status != "completed" || o.Size != 4 {
				t.Fatal(o)
			}
		} else if o.Status != "pending" {
			t.Fatal(o)
		}
	}
	entries, e := os.ReadDir(dir + "/files/u")
	must(t, e)
	if len(entries) != 2 {
		t.Fatal(entries)
	}
}
func TestParallelPublishAndCancel(t *testing.T) {
	cfg := newTestDatabase(t)
	dir := t.TempDir()
	s := openTest(t, dir, cfg)
	must(t, s.SaveAccount("u", make([]byte, 48)))
	id := strings.Repeat("a", 32)
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("body")))
	start := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error)
	blocked := func(id, name string) {
		r := strings.NewReader("body")
		var once sync.Once
		_, e := s.Upload("u", id, name, sum, readerFunc(func(p []byte) (int, error) { once.Do(func() { close(start); <-release }); return r.Read(p) }))
		done <- e
	}
	go blocked(id, "f")
	<-start
	o, e := s.Upload("u", id, "f", sum, strings.NewReader("body"))
	must(t, e)
	close(release)
	must(t, <-done)
	got, e := s.Operation("u", id, true)
	must(t, e)
	if got != o || o.Status != "completed" {
		t.Fatal(got)
	}
	for _, v := range [][2]string{{"other", "body"}, {"f", "fake"}} {
		if _, e = s.Upload("u", id, v[0], sum, strings.NewReader(v[1])); !errors.Is(e, ErrConflict) {
			t.Fatal(e)
		}
	}
	start = make(chan struct{})
	release = make(chan struct{})
	id = strings.Repeat("b", 32)
	go blocked(id, "g")
	<-start
	got, e = s.Operation("u", id, true)
	must(t, e)
	if got.Status != "cancelled" {
		t.Fatal(got)
	}
	close(release)
	if !errors.Is(<-done, ErrConflict) {
		t.Fatal("late publication")
	}
	list, e := s.Operations("u")
	must(t, e)
	if len(list) != 2 {
		t.Fatal(list)
	}
	entries, e := os.ReadDir(dir + "/files/u")
	must(t, e)
	if len(entries) != 1 || entries[0].Name() != "f" {
		t.Fatal(entries)
	}
	b, e := os.ReadFile(dir + "/files/u/f")
	must(t, e)
	if string(b) != "body" {
		t.Fatal("overwritten")
	}
}

func TestIntentBinding(t *testing.T) {
	s := openTest(t, t.TempDir(), newTestDatabase(t))
	must(t, s.SaveAccount("u", make([]byte, 48)))
	id := strings.Repeat("c", 32)
	for range 2 {
		must(t, s.RegisterUpload("u", id, "name"))
	}
	if e := s.RegisterUpload("u", id, "other"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	var n int
	must(t, s.db.QueryRow("SELECT count(*) FROM operations WHERE id=$1 AND status='pending' AND digest=''", id).Scan(&n))
	if n != 1 {
		t.Fatal(n)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("body")))
	if _, e := s.Upload("u", id, "other", sum, strings.NewReader("body")); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	_, e := s.Upload("u", id, "name", sum, strings.NewReader("partial"))
	if !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if _, e = s.Upload("u", id, "name", strings.Repeat("0", 64), strings.NewReader("body")); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	must(t, s.RegisterUpload("u", id, "name"))
	o, e := s.Upload("u", id, "name", sum, strings.NewReader("body"))
	must(t, e)
	if o.Status != "completed" || o.Digest != sum {
		t.Fatal(o)
	}
	must(t, s.RegisterUpload("u", id, "name"))
	o, e = s.Operation("u", id, false)
	must(t, e)
	if o.Status != "completed" || o.Digest != sum {
		t.Fatal(o)
	}
	id = strings.Repeat("d", 32)
	_, e = s.Operation("u", id, true)
	must(t, e)
	if e = s.RegisterUpload("u", id, "late"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
}

func TestRefusesOldSchemaWithMatchingVersion(t *testing.T) {
	cfg := newTestDatabase(t)
	dir := t.TempDir()
	store := openTest(t, dir, cfg)
	must(t, store.SaveAccount("alice", make([]byte, 48)))
	_, err := store.db.Exec("DROP TABLE key_exchanges")
	must(t, err)
	must(t, store.Close())
	refuseStartup(t, dir, cfg, "unsupported database layout")

	db := (testpg.Database{URL: cfg.URL}).Connect(t)
	var record []byte
	var missing sql.NullString
	must(t, db.QueryRow("SELECT record FROM users WHERE login='alice'").Scan(&record))
	must(t, db.QueryRow("SELECT to_regclass('key_exchanges')::text").Scan(&missing))
	if !bytes.Equal(record, make([]byte, 48)) || missing.Valid {
		t.Fatal("unsupported database changed")
	}
}
