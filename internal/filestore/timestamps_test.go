package filestore

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestFileAndOperationTimes(t *testing.T) {
	s, advance := clockStore(t)
	id := strings.Repeat("a", 32)
	must(t, s.RegisterUpload("u", id, "one"))
	start := s.now().UnixNano()
	advance(time.Hour)
	data := []byte("file")
	o, e := s.Upload("u", id, "one", fmt.Sprintf("%x", sha256.Sum256(data)), bytes.NewReader(data))
	must(t, e)
	end := s.now().UnixNano()
	if o.CreatedAt != start || o.UpdatedAt != end {
		t.Fatal(o)
	}
	advance(time.Hour)
	must(t, s.RegisterDownload("u", strings.Repeat("b", 32), "one"))
	list, e := s.Operations("u")
	must(t, e)
	if len(list) != 2 || list[0].CreatedAt != s.now().UnixNano() || list[1].UpdatedAt != end {
		t.Fatal(list)
	}
	files, e := s.List("u")
	must(t, e)
	if len(files) != 1 || files[0].AddedAt != end {
		t.Fatal(files)
	}
	must(t, s.Delete("u", "one"))
	advance(time.Hour)
	id = strings.Repeat("c", 32)
	must(t, s.RegisterUpload("u", id, "one"))
	advance(time.Hour)
	_, e = s.Upload("u", id, "one", fmt.Sprintf("%x", sha256.Sum256(data)), bytes.NewReader(data))
	must(t, e)
	files, e = s.List("u")
	must(t, e)
	if len(files) != 1 || files[0].AddedAt != s.now().UnixNano() {
		t.Fatal(files)
	}
}
