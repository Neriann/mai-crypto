package sqlite

import "context"

// OperationKey identifies an entry without loading its file metadata.
type OperationKey struct {
	User, ID string
}

func (r Operations) Due(cutoff, publicationCutoff int64) ([]OperationKey, error) {
	rows, err := r.DB.Query("SELECT login,id FROM operations WHERE status='pending' AND ((claim='' AND updated_at<=?) OR (claim<>'' AND updated_at<=?))", cutoff, publicationCutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var due []OperationKey
	for rows.Next() {
		var key OperationKey
		if err := rows.Scan(&key.User, &key.ID); err != nil {
			return nil, err
		}
		due = append(due, key)
	}
	return due, rows.Err()
}

func (r Operations) PendingSince(ctx context.Context, rowID int64) (bool, error) {
	var pending bool
	err := r.DB.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM operations WHERE rowid > ? AND status = 'pending'
	)`, rowID).Scan(&pending)
	return pending, err
}

func (r Operations) InsertUpload(user, id, name, digest string, now int64) error {
	_, err := r.DB.Exec(`INSERT INTO operations(login,id,name,digest,status,created_at,updated_at)
		VALUES(?,?,?,?,'pending',?,?)`, user, id, name, digest, now, now)
	return err
}

func (r Operations) InsertDownload(user, id, name, source string, size, now int64) error {
	_, err := r.DB.Exec(`INSERT INTO operations(login,id,name,digest,status,size,kind,source,created_at,updated_at)
		VALUES(?,?,?,'','pending',?,'download',?,?,?)`, user, id, name, size, source, now, now)
	return err
}

func (r Operations) InsertCancellation(user, id, kind string, now int64) error {
	_, err := r.DB.Exec(`INSERT INTO operations(login,id,name,digest,status,kind,created_at,updated_at)
		VALUES(?,?,'','','cancelled',?,?,?)`, user, id, kind, now, now)
	return err
}

func (r Operations) Touch(user, id string, now int64) error {
	_, err := r.DB.Exec("UPDATE operations SET updated_at=? WHERE login=? AND id=? AND status='pending' AND claim=''", now, user, id)
	return err
}

func (r Operations) BindDigest(user, id, digest string, now int64) error {
	_, err := r.DB.Exec("UPDATE operations SET digest=?,updated_at=? WHERE login=? AND id=?", digest, now, user, id)
	return err
}

func (r Operations) CompleteUpload(user, id string, size, now int64) error {
	_, err := r.DB.Exec("UPDATE operations SET status='completed',size=?,updated_at=? WHERE login=? AND id=?", size, now, user, id)
	return err
}

// UpdatePending optionally requires an unclaimed operation, as for download cancellation.
func (r Operations) UpdatePending(user, id, status string, now int64, unclaimed bool) (bool, error) {
	query := "UPDATE operations SET status=?,updated_at=? WHERE login=? AND id=? AND status='pending'"
	if unclaimed {
		query += " AND claim=''"
	}
	result, err := r.DB.Exec(query, status, now, user, id)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	return count > 0, err
}

func (r Operations) DownloadMatches(user, id, source string) (bool, error) {
	var match bool
	err := r.DB.QueryRow("SELECT source=? AND claim='' FROM operations WHERE login=? AND id=?", source, user, id).Scan(&match)
	return match, err
}

func (r Operations) Claim(user, id string) (string, error) {
	var claim string
	err := r.DB.QueryRow("SELECT claim FROM operations WHERE login=? AND id=?", user, id).Scan(&claim)
	return claim, err
}

func (r Operations) SavePublication(user, id, claim, status, digest string, now int64) error {
	_, err := r.DB.Exec("UPDATE operations SET claim=?,status=?,digest=?,updated_at=? WHERE login=? AND id=?", claim, status, digest, now, user, id)
	return err
}

func (r Operations) LatestRowID() (int64, error) {
	var rowID int64
	err := r.DB.QueryRow("SELECT COALESCE(MAX(rowid),0) FROM operations").Scan(&rowID)
	return rowID, err
}

type UploadMetadata struct {
	Size, AddedAt int64
}

// LatestUploads only retains metadata for names selected by the file listing.
func (r Operations) LatestUploads(user string, names map[string]struct{}) (map[string]UploadMetadata, error) {
	rows, err := r.DB.Query(`SELECT name,size,MAX(updated_at) FROM operations
		WHERE login=? AND kind='upload' AND status='completed' GROUP BY name`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]UploadMetadata, len(names))
	for rows.Next() {
		var name string
		var metadata UploadMetadata
		if err := rows.Scan(&name, &metadata.Size, &metadata.AddedAt); err != nil {
			return nil, err
		}
		if _, requested := names[name]; requested {
			result[name] = metadata
		}
	}
	return result, rows.Err()
}
