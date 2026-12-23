package postgres

import (
	"context"
	"database/sql"
	"errors"

	"coursework/internal/domain"

	"github.com/jackc/pgx/v5/pgconn"
)

// OperationKey identifies an entry without loading its file metadata.
type OperationKey struct {
	User, ID string
}

func (r Operations) Due(cutoff, publicationCutoff int64) ([]OperationKey, error) {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	rows, err := r.DB.QueryContext(ctx, "SELECT login,id FROM operations WHERE status='pending' AND ((claim='' AND updated_at<=$1) OR (claim<>'' AND updated_at<=$2))", cutoff, publicationCutoff)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	var due []OperationKey
	for rows.Next() {
		var key OperationKey
		if err := rows.Scan(&key.User, &key.ID); err != nil {
			return nil, classify(err)
		}
		due = append(due, key)
	}
	return due, classify(rows.Err())
}

func (r Operations) PendingSince(ctx context.Context, sequence int64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	var pending bool
	err := r.DB.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM operations WHERE seq > $1 AND status = 'pending'
	)`, sequence).Scan(&pending)
	return pending, classify(err)
}

func insertOperation(result sql.Result, err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23503" && pg.ConstraintName == "operations_login_fkey" {
		return domain.ErrUnauthorized
	}
	return requireChange(result, err)
}

func (r Operations) InsertUpload(user, id, name, digest string, now int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	return insertOperation(r.DB.ExecContext(ctx, `INSERT INTO operations(login,id,name,digest,status,created_at,updated_at)
		VALUES($1,$2,$3,$4,'pending',$5,$5) ON CONFLICT(login,id) DO NOTHING`, user, id, name, digest, now))
}

func (r Operations) InsertDownload(user, id, name, source string, size, now int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	return insertOperation(r.DB.ExecContext(ctx, `INSERT INTO operations(login,id,name,digest,status,size,kind,source,created_at,updated_at)
		VALUES($1,$2,$3,'','pending',$4,'download',$5,$6,$6) ON CONFLICT(login,id) DO NOTHING`, user, id, name, size, source, now))
}

func (r Operations) InsertCancellation(user, id, kind string, now int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	return insertOperation(r.DB.ExecContext(ctx, `INSERT INTO operations(login,id,name,digest,status,kind,created_at,updated_at)
		VALUES($1,$2,'','','cancelled',$3,$4,$4) ON CONFLICT(login,id) DO NOTHING`, user, id, kind, now))
}

func (r Operations) Touch(user, id string, now int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	_, err := r.DB.ExecContext(ctx, "UPDATE operations SET updated_at=$1 WHERE login=$2 AND id=$3 AND status='pending' AND claim=''", now, user, id)
	return classify(err)
}

func (r Operations) BindDigest(user, id, digest string, now int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	return requireChange(r.DB.ExecContext(ctx, `UPDATE operations SET digest=$1,updated_at=$2
        WHERE login=$3 AND id=$4 AND kind='upload' AND status='pending' AND digest IN ('',$1)`, digest, now, user, id))
}

func (r Operations) CompleteUpload(user, id string, size, now int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	return requireChange(r.DB.ExecContext(ctx, `UPDATE operations SET status='completed',size=$1,updated_at=$2
        WHERE login=$3 AND id=$4 AND kind='upload' AND status='pending'`, size, now, user, id))
}

// UpdatePending optionally requires an unclaimed operation, as for download cancellation.
func (r Operations) UpdatePending(user, id, status string, now int64, unclaimed bool) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	query := "UPDATE operations SET status=$1,updated_at=$2 WHERE login=$3 AND id=$4 AND status='pending'"
	if unclaimed {
		query += " AND claim=''"
	}
	result, err := r.DB.ExecContext(ctx, query, status, now, user, id)
	if err != nil {
		return false, classify(err)
	}
	count, err := result.RowsAffected()
	return count > 0, classify(err)
}

func (r Operations) DownloadMatches(user, id, source string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	var match bool
	err := r.DB.QueryRowContext(ctx, "SELECT source=$1 AND claim='' FROM operations WHERE login=$2 AND id=$3", source, user, id).Scan(&match)
	return match, classify(err)
}

func (r Operations) Claim(user, id string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	var claim string
	err := r.DB.QueryRowContext(ctx, "SELECT claim FROM operations WHERE login=$1 AND id=$2", user, id).Scan(&claim)
	return claim, classify(err)
}

func (r Operations) SavePublication(user, id, claim, status, digest, previousClaim, previousStatus string, now int64) error {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	return requireChange(r.DB.ExecContext(ctx, `UPDATE operations SET claim=$1,status=$2,digest=$3,updated_at=$4
        WHERE login=$5 AND id=$6 AND kind='download' AND claim=$7 AND status=$8 AND digest IN ('',$3)`,
		claim, status, digest, now, user, id, previousClaim, previousStatus))
}

func (r Operations) LatestSequence(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	var sequence int64
	err := r.DB.QueryRowContext(ctx, "SELECT COALESCE(MAX(seq),0) FROM operations").Scan(&sequence)
	return sequence, classify(err)
}

type UploadMetadata struct {
	Size, AddedAt int64
}

// LatestUploads only retains metadata for names selected by the file listing.
func (r Operations) LatestUploads(user string, names map[string]struct{}) (map[string]UploadMetadata, error) {
	ctx, cancel := context.WithTimeout(context.Background(), QueryTimeout)
	defer cancel()
	selected := make([]string, 0, len(names))
	for name := range names {
		selected = append(selected, name)
	}
	rows, err := r.DB.QueryContext(ctx, `SELECT DISTINCT ON (name) name,size,updated_at FROM operations
        WHERE login=$1 AND kind='upload' AND status='completed' AND name=ANY($2::text[])
        ORDER BY name,updated_at DESC,seq DESC`, user, selected)
	if err != nil {
		return nil, classify(err)
	}
	defer rows.Close()
	result := make(map[string]UploadMetadata, len(names))
	for rows.Next() {
		var name string
		var metadata UploadMetadata
		if err := rows.Scan(&name, &metadata.Size, &metadata.AddedAt); err != nil {
			return nil, classify(err)
		}
		result[name] = metadata
	}
	return result, classify(rows.Err())
}
