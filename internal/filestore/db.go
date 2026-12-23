package filestore

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"syscall"
	"time"

	"coursework/internal/server/repository/postgres"
	"coursework/internal/server/storage"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const schemaVersion = 1

//go:embed init.sql
var schema string

func (s *Store) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(s.stop)
	if s.stopDatabaseWatch != nil {
		s.stopDatabaseWatch()
	}
	s.wg.Wait()
	var err error
	if s.db != nil {
		err = s.db.Close()
	}
	if s.databaseLock != nil {
		err = errors.Join(err, s.databaseLock.Close())
	}
	if s.lockPool != nil {
		err = errors.Join(err, s.lockPool.Close())
	}
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
	}
	return errors.Join(err, s.root.Close())
}

func (s *Store) syncDir(dir string) error {
	return storage.SyncDirectory(s.root, dir)
}
func (s *Store) checkFreshLayout() error {
	if _, err := s.root.Lstat("accounts"); err == nil {
		return startupDetail("legacy accounts directory; start the server with a fresh -data directory")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	info, err := s.root.Lstat("files")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return startupDetail("files must be a local directory")
	}
	files, err := fs.ReadDir(s.root.FS(), "files")
	if err != nil {
		return err
	}
	if len(files) != 0 {
		return startupDetail("file storage already populated; start the server with a fresh -data directory")
	}
	return nil
}

func (s *Store) init(ctx context.Context, cfg DatabaseConfig) (err error) {
	stage := "open storage lock"
	defer func() {
		if err != nil {
			err = &startupError{stage: stage, cause: err}
		}
	}()
	s.lock, err = s.root.OpenFile(".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	stage = "acquire storage lock"
	if err = syscall.Flock(int(s.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	stage = "configure PostgreSQL"
	pg, err := cfg.parse()
	if err != nil {
		return err
	}
	s.db = stdlib.OpenDB(*pg)
	s.db.SetMaxOpenConns(cfg.MaxOpenConns)
	s.db.SetMaxIdleConns(cfg.MaxIdleConns)
	s.db.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	s.db.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stage = "connect to PostgreSQL"
	if err = s.db.PingContext(ctx); err != nil {
		return err
	}
	stage = "acquire database ownership"
	if err = s.acquireDatabaseLock(ctx, pg); err != nil {
		return err
	}
	stage = "validate database schema and rotation key"
	if err = s.initSchema(ctx); err != nil {
		return err
	}
	// The database and directory locks exclude another backend during startup.
	// Once serving, Store.mu orders registration against the start of Drain.
	stage = "read operation journal"
	if s.startupSequence, err = s.journal().LatestSequence(ctx); err != nil {
		return err
	}
	stage = "recover files"
	if err = s.recoverFiles(); err != nil {
		return err
	}
	slog.Info("file recovery finished")
	stage = "reconcile pending operations"
	if err = s.expirePending(); err != nil {
		return err
	}
	stage = "clean up sessions"
	if err = s.purge(); err != nil {
		return err
	}
	s.watchDatabaseLock()
	s.wg.Go(s.expiryLoop)
	s.wg.Go(func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-tick.C:
				if err := s.purge(); err != nil {
					slog.Error("PostgreSQL session cleanup failed", LogErrorAttrs(err)...)
				}
			}
		}
	})
	return nil
}
func (s *Store) purge() error {
	return errors.Join(s.sessions().Purge(context.Background(), time.Now().UnixNano()), s.KeySync().Expire(context.Background()))
}

// DatabaseConfig configures the query pool. A separate connection owns the
// session advisory lock until the query pool has been closed.
type DatabaseConfig struct {
	URL                              string
	MaxOpenConns, MaxIdleConns       int
	ConnMaxLifetime, ConnMaxIdleTime time.Duration
}

func DefaultDatabaseConfig(url string) DatabaseConfig {
	return DatabaseConfig{URL: url, MaxOpenConns: 10, MaxIdleConns: 5,
		ConnMaxLifetime: 30 * time.Minute, ConnMaxIdleTime: 5 * time.Minute}
}

func (cfg DatabaseConfig) parse() (*pgx.ConnConfig, error) {
	if cfg.URL == "" {
		return nil, startupDetail("DATABASE_URL is required")
	}
	if cfg.MaxOpenConns < 1 || cfg.MaxIdleConns < 0 || cfg.MaxIdleConns > cfg.MaxOpenConns ||
		cfg.ConnMaxLifetime < 0 || cfg.ConnMaxIdleTime < 0 {
		return nil, startupDetail("invalid database pool limits")
	}
	pg, err := pgx.ParseConfig(cfg.URL)
	if err != nil {
		return nil, startupDetail("invalid DATABASE_URL")
	}
	return pg, nil
}

func (s *Store) acquireDatabaseLock(ctx context.Context, pg *pgx.ConnConfig) error {
	owner := pg.Copy()
	owner.RuntimeParams["idle_session_timeout"] = "0"
	s.lockPool = stdlib.OpenDB(*owner)
	s.lockPool.SetMaxIdleConns(0)
	s.lockPool.SetMaxOpenConns(1)
	var err error
	s.databaseLock, err = s.lockPool.Conn(ctx)
	if err != nil {
		return err
	}
	var acquired bool
	err = s.databaseLock.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(
        hashtextextended('mai-file-store:' || current_schema(), 0))`).Scan(&acquired)
	if err != nil {
		return err
	}
	if !acquired {
		return startupDetail("database schema is already in use by another backend")
	}
	return nil
}

// DatabaseOwnershipLost closes when the dedicated PostgreSQL session fails.
func (s *Store) DatabaseOwnershipLost() <-chan struct{} { return s.databaseLost }

func (s *Store) watchDatabaseLock() {
	ctx, cancel := context.WithCancel(context.Background())
	s.stopDatabaseWatch = cancel
	s.wg.Go(func() {
		// Wait for socket input so a terminated session is detected without
		// polling PostgreSQL or attempting to reacquire ownership.
		err := s.databaseLock.Raw(func(driverConn any) error {
			_, err := driverConn.(*stdlib.Conn).Conn().WaitForNotification(ctx)
			return err
		})
		if err != nil && ctx.Err() == nil {
			close(s.databaseLost)
		}
	})
}

// Capture the structure of the application tables to detect schema changes
// made without a version change. Catalog definitions omit object OIDs.
func databaseLayout(ctx context.Context, tx *sql.Tx) (string, error) {
	var layout string
	err := tx.QueryRowContext(ctx, `
        WITH tables AS (
            SELECT c.oid, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname=current_schema() AND c.relkind='r'
              AND c.relname IN ('users','sessions','refresh_tokens','operations','protection','key_exchanges','schema_version')
        ), definitions AS (
            SELECT t.relname, 'column' AS kind, a.attname AS name,
                jsonb_build_array(format_type(a.atttypid,a.atttypmod), a.attnotnull, a.attidentity,
                    pg_get_expr(d.adbin,d.adrelid))::text AS definition
            FROM tables t JOIN pg_attribute a ON a.attrelid=t.oid
            LEFT JOIN pg_attrdef d ON d.adrelid=t.oid AND d.adnum=a.attnum
            WHERE a.attnum>0 AND NOT a.attisdropped
            UNION ALL
            SELECT t.relname, 'constraint', c.conname, pg_get_constraintdef(c.oid)
            FROM tables t JOIN pg_constraint c ON c.conrelid=t.oid
            UNION ALL
            SELECT t.relname, 'index', c.relname, pg_get_indexdef(c.oid)
            FROM tables t JOIN pg_index i ON i.indrelid=t.oid JOIN pg_class c ON c.oid=i.indexrelid
            WHERE i.indisvalid
        )
        SELECT COALESCE(string_agg(to_jsonb(d)::text, E'\n' ORDER BY relname COLLATE "C", kind COLLATE "C", name COLLATE "C"), '')
        FROM definitions d`).Scan(&layout)
	return layout, err
}

func (s *Store) initSchema(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var hasVersion, nonempty bool
	if err = tx.QueryRowContext(ctx, `SELECT
        EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname=current_schema() AND c.relname='schema_version' AND c.relkind='r'),
        EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname=current_schema())
        OR EXISTS(SELECT 1 FROM pg_proc WHERE pronamespace=current_schema()::regnamespace)
        OR EXISTS(SELECT 1 FROM pg_type WHERE typnamespace=current_schema()::regnamespace)`).Scan(&hasVersion, &nonempty); err != nil {
		return err
	}
	if !hasVersion {
		if nonempty {
			return startupDetail("unrecognized PostgreSQL schema; use an empty schema")
		}
		if err = s.checkFreshLayout(); err != nil {
			return err
		}
	} else {
		var version int
		var expected string
		if err = tx.QueryRowContext(ctx, "SELECT version,layout FROM schema_version WHERE singleton").Scan(&version, &expected); err != nil {
			return errors.Join(startupDetail("invalid schema_version"), err)
		}
		if version != schemaVersion {
			return startupDetail(fmt.Sprintf("unsupported database schema version %d (expected %d)", version, schemaVersion))
		}
		actual, err := databaseLayout(ctx, tx)
		if err != nil {
			return err
		}
		if actual != expected {
			return startupDetail("unsupported database layout")
		}
	}
	key, err := s.rotationKey(!hasVersion)
	if err != nil {
		return err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	s.box, err = cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	check := sha256.Sum256(key)
	if !hasVersion {
		if _, err = tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO protection(checksum) VALUES($1)", check[:]); err != nil {
			return err
		}
		layout, err := databaseLayout(ctx, tx)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO schema_version(version,layout) VALUES($1,$2)", schemaVersion, layout); err != nil {
			return err
		}
		if err = s.root.MkdirAll("files", 0700); err != nil {
			return err
		}
	} else {
		var expected []byte
		if err = tx.QueryRowContext(ctx, "SELECT checksum FROM protection WHERE singleton").Scan(&expected); err != nil {
			return err
		}
		if !bytes.Equal(expected, check[:]) {
			return startupDetail("rotation.key mismatch")
		}
		files, e := s.root.Lstat("files")
		if e != nil || !files.IsDir() {
			return startupDetail("existing PostgreSQL schema requires its local files directory")
		}
	}
	if err = s.syncDir("."); err != nil {
		return err
	}
	return tx.Commit()
}

// A failed initialization can reuse a key already persisted to the directory.
func (s *Store) rotationKey(fresh bool) ([]byte, error) {
	const name = "rotation.key"
	info, err := s.root.Lstat(name)
	if fresh && errors.Is(err, fs.ErrNotExist) {
		key := make([]byte, 32)
		rand.Read(key)
		temp := ".rotation-" + randomToken()
		file, err := s.root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		defer s.root.Remove(temp)
		_, err = file.Write(key)
		if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
			return nil, err
		}
		if err = s.root.Link(temp, name); err != nil {
			return nil, err
		}
		return key, nil
	}
	if err != nil {
		return nil, errors.Join(startupDetail("cannot read rotation.key"), err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 32 {
		return nil, startupDetail("invalid or insecure rotation.key")
	}
	key, err := s.root.ReadFile(name)
	if err != nil {
		return nil, errors.Join(startupDetail("cannot read rotation.key"), err)
	}
	if len(key) != 32 {
		return nil, startupDetail("invalid rotation.key length")
	}
	return key, nil
}

func (s *Store) SaveAccount(login string, data []byte) error {
	return s.SaveAccountContext(context.Background(), login, data)
}
func (s *Store) SaveAccountContext(ctx context.Context, login string, data []byte) error {
	if !ValidLogin(login) {
		return ErrName
	}
	return (postgres.Accounts{DB: s.db}).Insert(ctx, login, data)
}
func (s *Store) Account(login string) ([]byte, error) {
	return s.AccountContext(context.Background(), login)
}
func (s *Store) AccountContext(ctx context.Context, login string) ([]byte, error) {
	if !ValidLogin(login) {
		return nil, ErrName
	}
	return (postgres.Accounts{DB: s.db}).Record(ctx, login)
}
