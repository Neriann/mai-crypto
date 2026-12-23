package fileserver

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestLargeFileLifecycle(t *testing.T) {
	client, _, _, dir := setup(t)
	token := register(t, client, "streamuser")
	if err := client.InitAccountKey(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "source")
	dest := source + ".out"
	// One byte beyond the former 8 MiB limit.
	data := bytes.Repeat([]byte{0x42}, (8<<20)+1)
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := client.UploadAccountFile(t.Context(), token, "big.bin", "macguffin", source); err != nil {
		t.Fatal(err)
	}
	if err := client.DownloadAccountFile(t.Context(), token, "big.bin", dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip: %v", err)
	}
	// Tamper with final tag and ensure output isn't published.
	f, err := os.OpenFile(filepath.Join(dir, "files", "streamuser", "big.bin"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Seek(-1, 2); err != nil {
		t.Fatal(err)
	}
	b := []byte{0}
	if _, err = f.Read(b); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Seek(-1, 2); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 1
	if _, err = f.Write(b); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := client.DownloadAccountFile(t.Context(), token, "big.bin", dest+".bad"); err == nil {
		t.Fatal("tampered file accepted")
	}
	if _, err := os.Stat(dest + ".bad"); !os.IsNotExist(err) {
		t.Fatal("invalid output published")
	}
}
