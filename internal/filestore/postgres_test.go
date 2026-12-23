package filestore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/server/service"
	"coursework/internal/testpg"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPostgresOwnershipAndMissingKey(t *testing.T) {
	cfg := newTestDatabase(t)
	dir := t.TempDir()
	s := openTest(t, dir, cfg)
	must(t, s.SaveAccount("u", []byte("record")))

	clone := t.TempDir()
	key, err := os.ReadFile(dir + "/rotation.key")
	must(t, err)
	must(t, os.WriteFile(clone+"/rotation.key", key, 0600))
	must(t, os.Mkdir(clone+"/files", 0700))
	refuseStartup(t, clone, cfg, "already in use by another backend")

	must(t, s.Close())
	must(t, os.Remove(dir+"/rotation.key"))
	refuseStartup(t, dir, cfg, "cannot read rotation.key")
	if _, err := os.Stat(dir + "/rotation.key"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup wrote a new key: %v", err)
	}
	must(t, os.WriteFile(dir+"/rotation.key", key, 0600))
	s = openTest(t, dir, cfg)
	record, err := s.Account("u")
	must(t, err)
	if string(record) != "record" {
		t.Fatal("account state changed")
	}
}

func TestPostgresRejectsPopulatedFileDirectory(t *testing.T) {
	cfg := newTestDatabase(t)
	dir := t.TempDir()
	must(t, os.MkdirAll(dir+"/files/u", 0700))
	must(t, os.WriteFile(dir+"/files/u/original", []byte("existing"), 0600))
	// A previous engine's metadata file must survive even a failed startup.
	must(t, os.WriteFile(dir+"/state.db", []byte("legacy metadata"), 0600))
	refuseStartup(t, dir, cfg, "file storage already populated")
	for path, want := range map[string]string{"files/u/original": "existing", "state.db": "legacy metadata"} {
		data, err := os.ReadFile(dir + "/" + path)
		must(t, err)
		if string(data) != want {
			t.Fatalf("%s changed", path)
		}
	}
	db := (testpg.Database{URL: cfg.URL}).Connect(t)
	var tables int
	must(t, db.QueryRow("SELECT count(*) FROM pg_tables WHERE schemaname=current_schema()").Scan(&tables))
	if tables != 0 {
		t.Fatal("initialized schema for a populated directory")
	}
}

func concurrently(n int, operation func(int)) {
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := range n {
		group.Go(func() {
			<-start
			operation(i)
		})
	}
	close(start)
	group.Wait()
}

func TestConcurrentAccountRegistration(t *testing.T) {
	t.Parallel()
	s := openTest(t, t.TempDir(), newTestDatabase(t))
	records := [][]byte{[]byte("first"), []byte("second"), []byte("third")}
	errs := make([]error, len(records))
	concurrently(len(records), func(i int) { errs[i] = s.SaveAccount("alice", records[i]) })
	record, err := s.Account("alice")
	must(t, err)
	wins := 0
	for i, err := range errs {
		if err == nil && bytes.Equal(record, records[i]) {
			wins++
		} else if !errors.Is(err, ErrConflict) {
			t.Fatalf("registration %d: %v", i, err)
		}
	}
	if wins != 1 {
		t.Fatalf("successful registrations: %d", wins)
	}
}

func TestConcurrentRefreshAndLogout(t *testing.T) {
	t.Parallel()
	s := openTest(t, t.TempDir(), newTestDatabase(t))
	must(t, s.SaveAccount("u", make([]byte, 48)))
	auth := service.NewAuth(s)
	for range 8 {
		old, err := s.Issue("u", "")
		must(t, err)
		var newPair fileapi.Session
		errs := make([]error, 2)
		concurrently(2, func(i int) {
			if i == 0 {
				newPair, errs[i] = auth.Refresh(t.Context(), old.Refresh)
			} else {
				errs[i] = auth.Logout(t.Context(), old.Token)
			}
		})
		if errs[1] == nil {
			if !errors.Is(errs[0], ErrUnauthorized) {
				t.Fatalf("refresh followed successful logout: %v", errs[0])
			}
		} else {
			must(t, errs[0])
			if !errors.Is(errs[1], ErrUnauthorized) {
				t.Fatalf("logout with replaced access: %v", errs[1])
			}
			_, err := auth.Login(t.Context(), newPair.Token)
			must(t, err)
			must(t, auth.Logout(t.Context(), newPair.Token))
			if _, err = auth.Refresh(t.Context(), newPair.Refresh); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("refresh after logout: %v", err)
			}
		}
		if _, err = auth.Refresh(t.Context(), old.Refresh); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("replayed refresh after logout: %v", err)
		}
	}
}

func TestConcurrentExchangeQuotaAndAcceptance(t *testing.T) {
	t.Parallel()
	s := openTest(t, t.TempDir(), newTestDatabase(t))
	must(t, s.SaveAccount("u", make([]byte, 48)))
	keys := s.KeySync()
	const sessions = 36
	var access [sessions]string
	for i := range sessions {
		session, err := s.Issue("u", "")
		must(t, err)
		access[i] = session.Token
	}
	messages := make([]fileapi.KeyMessage, sessions)
	for i := range messages {
		messages[i] = fileapi.KeyMessage{RequestID: fmt.Sprintf("%032x", i+1), Public: make([]byte, fileapi.DHPublicSize)}
	}
	results := make([]any, sessions)
	errs := make([]error, sessions)
	concurrently(sessions, func(i int) {
		results[i], errs[i] = keys.Handle(t.Context(), access[i], "create", "", messages[i])
	})
	var pending []int
	for i, err := range errs {
		if err == nil {
			pending = append(pending, i)
		} else if !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
	}
	if len(pending) != 32 {
		t.Fatalf("active quota: got %d", len(pending))
	}
	receiver := pending[0]
	id := results[receiver].(fileapi.KeyExchange).ID
	senders := pending[1:3]
	accepted := []fileapi.KeyMessage{
		{Public: bytes.Repeat([]byte{1}, fileapi.DHPublicSize)},
		{Public: bytes.Repeat([]byte{2}, fileapi.DHPublicSize)},
	}
	attempts := make([]error, 3)
	concurrently(3, func(i int) {
		if i < 2 {
			_, attempts[i] = keys.Handle(t.Context(), access[senders[i]], "accept", id, accepted[i])
			return
		}
		result, err := keys.Handle(t.Context(), access[receiver], "create", "", messages[receiver])
		if err == nil && result.(fileapi.KeyExchange).ID != id {
			err = errors.New("duplicate request changed exchange ID")
		}
		attempts[i] = err
	})
	must(t, attempts[2])
	if (attempts[0] == nil) == (attempts[1] == nil) {
		t.Fatalf("expected a single sender: %v", attempts[:2])
	}
	winner := 0
	if attempts[0] != nil {
		winner = 1
	}
	if !errors.Is(attempts[1-winner], ErrNotFound) {
		t.Fatal(attempts[1-winner])
	}
	result, err := keys.Handle(t.Context(), access[receiver], "get", id, fileapi.KeyMessage{})
	must(t, err)
	state := result.(fileapi.KeyExchange)
	if state.Status != fileapi.KeyAccepted || !bytes.Equal(state.SenderPublic, accepted[winner].Public) {
		t.Fatal("sender binding changed")
	}
}

func TestConcurrentPublicationClaimAndCancel(t *testing.T) {
	t.Parallel()
	s := openTest(t, t.TempDir(), newTestDatabase(t))
	must(t, s.SaveAccount("u", []byte("record")))
	id := strings.Repeat("a", 32)
	digest := strings.Repeat("b", 64)
	tickets := []string{strings.Repeat("c", 32), strings.Repeat("d", 32)}
	must(t, s.Save("u", "source", []byte("file")))
	must(t, s.RegisterDownload("u", id, "source"))

	stream, err := s.OpenDownload("u", id, "source")
	must(t, err)
	defer stream.Close()
	claims := make([]error, len(tickets))
	concurrently(len(tickets), func(i int) {
		_, claims[i] = s.PublishDownload("u", id, "prepare", tickets[i], digest)
	})
	if (claims[0] == nil) == (claims[1] == nil) {
		t.Fatalf("expected one publication claim: %v", claims)
	}
	winner := 0
	if claims[0] != nil {
		winner = 1
	}
	if !errors.Is(claims[1-winner], ErrConflict) {
		t.Fatal(claims[1-winner])
	}
	concurrently(2, func(i int) {
		if i == 0 {
			_, claims[i] = s.PublishDownload("u", id, "complete", tickets[winner], digest)
		} else {
			_, claims[i] = s.Operation("u", id, true)
		}
	})
	must(t, claims[0])
	if claims[1] != nil && !errors.Is(claims[1], ErrConflict) {
		t.Fatal(claims[1])
	}
	got, err := s.Operation("u", id, false)
	must(t, err)
	if got.Status != fileapi.Completed || got.Digest != digest {
		t.Fatal(got)
	}
}

func TestPostgresPoolRunsIndependentRequests(t *testing.T) {
	t.Parallel()
	cfg := newTestDatabase(t)
	cfg.MaxOpenConns, cfg.MaxIdleConns = 2, 1
	s := openTest(t, t.TempDir(), cfg)
	must(t, s.SaveAccount("blocked", []byte("first")))
	tx, err := s.db.BeginTx(t.Context(), nil)
	must(t, err)
	defer tx.Rollback()
	var pid int
	var isolation string
	must(t, tx.QueryRow("SELECT pg_backend_pid(),current_setting('transaction_isolation') FROM users WHERE login='blocked' FOR UPDATE").Scan(&pid, &isolation))
	if isolation != "read committed" {
		t.Fatal(isolation)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	must(t, s.SaveAccountContext(ctx, "other", []byte("second")))
	var secondPID int
	must(t, s.db.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&secondPID))
	if pid == secondPID || s.db.Stats().MaxOpenConnections != 2 {
		t.Fatal("independent query did not use configured pool")
	}
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := s.AccountContext(cancelled, "blocked"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled database query: %v", err)
	}
}

func TestRefreshRetriesAbortedTransactions(t *testing.T) {
	t.Parallel()
	s := openTest(t, t.TempDir(), newTestDatabase(t))
	must(t, s.SaveAccount("u", make([]byte, 48)))
	pair, err := s.Issue("u", "")
	must(t, err)
	_, err = s.db.Exec(`
        CREATE SEQUENCE attempts;
        CREATE FUNCTION abort_rotation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            CASE nextval('attempts')
                WHEN 1 THEN RAISE SQLSTATE '40001';
                WHEN 2 THEN RAISE SQLSTATE '40P01';
                ELSE RETURN NEW;
            END CASE;
        END
        $$;
        CREATE TRIGGER abort_rotation BEFORE INSERT ON refresh_tokens
        FOR EACH ROW EXECUTE FUNCTION abort_rotation()`)
	must(t, err)

	next, err := s.Issue("", pair.Refresh)
	must(t, err)
	var attempts, generations int
	must(t, s.db.QueryRow("SELECT last_value FROM attempts").Scan(&attempts))
	must(t, s.db.QueryRow("SELECT count(*) FROM refresh_tokens").Scan(&generations))
	if attempts != 3 || generations != 2 {
		t.Fatalf("attempts=%d generations=%d", attempts, generations)
	}
	replay, err := s.Issue("", pair.Refresh)
	must(t, err)
	if replay != next {
		t.Fatal("retry changed replay result")
	}

	_, err = s.db.Exec(`CREATE OR REPLACE FUNCTION abort_rotation() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM nextval('attempts');
            RAISE SQLSTATE '23514';
        END $$`)
	must(t, err)
	_, err = s.Issue("", next.Refresh)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23514" {
		t.Fatalf("expected failed constraint: %v", err)
	}
	must(t, s.db.QueryRow("SELECT last_value FROM attempts").Scan(&attempts))
	must(t, s.db.QueryRow("SELECT count(*) FROM refresh_tokens").Scan(&generations))
	if attempts != 4 || generations != 2 {
		t.Fatalf("constraint error retried or committed: attempts=%d generations=%d", attempts, generations)
	}
	if _, err := s.Login(next.Token); err != nil {
		t.Fatalf("failed transaction invalidated access: %v", err)
	}
	replay, err = s.Issue("", pair.Refresh)
	must(t, err)
	if replay != next {
		t.Fatal("rollback lost replay")
	}
	_, err = s.Login(pair.Token)
	if !errors.Is(err, sql.ErrNoRows) || errors.Is(err, domain.ErrTransactionRetry) {
		t.Fatalf("old access after rotation: %v", err)
	}
}

func TestPostgresOwnershipSessionLoss(t *testing.T) {
	t.Parallel()
	s := openTest(t, t.TempDir(), newTestDatabase(t))
	var terminated bool
	must(t, s.db.QueryRow(`
        WITH ownership AS (SELECT hashtextextended('mai-file-store:' || current_schema(), 0) AS key)
        SELECT pg_terminate_backend(pid) FROM pg_locks, ownership
        WHERE locktype='advisory' AND objsubid=1 AND granted
          AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
          AND classid::bigint=(key >> 32) & 4294967295
          AND objid::bigint=key & 4294967295`).Scan(&terminated))
	if !terminated {
		t.Fatal("failed to terminate dedicated connection")
	}
	select {
	case <-s.DatabaseOwnershipLost():
	case <-time.After(5 * time.Second):
		t.Fatal("backend did not detect loss of database ownership")
	}
}

func TestLatestUploadMetadataUsesWinningRow(t *testing.T) {
	t.Parallel()
	s := openTest(t, t.TempDir(), newTestDatabase(t))
	must(t, s.SaveAccount("u", []byte("record")))
	journal := s.journal()
	for i, size := range []int64{12, 72, 81} {
		id := fmt.Sprintf("%032x", i)
		must(t, journal.InsertUpload("u", id, "report", "", 100))
		when := int64(200)
		if i == 2 {
			when = 199
		}
		must(t, journal.CompleteUpload("u", id, size, when))
	}
	metadata, err := journal.LatestUploads("u", map[string]struct{}{"report": {}})
	must(t, err)
	if got := metadata["report"]; got.Size != 72 || got.AddedAt != 200 {
		t.Fatal(got)
	}
}
