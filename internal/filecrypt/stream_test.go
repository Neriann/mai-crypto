package filecrypt

import (
	"encoding/hex"
	"errors"
	"testing"

	"coursework/internal/fileapi"
)

func TestRejectManualKeyContainer(t *testing.T) {
	// The old manual-key format used the MAI1 marker and a raw cipher key.
	wire, err := hex.DecodeString("4d414931011c94f6400ae05a2319122586f639dfeefc7cbb309a0e80acf223828e7fb93f20c3df960e43990780c942b9fb96ff3d6fb085847d99732590")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openAccount(make([]byte, fileapi.AccountKeySize), wire); !errors.Is(err, ErrEnvelope) {
		t.Fatalf("manual-key container: %v", err)
	}
}
