package demo

import (
	"bytes"
	"crypto/internal/modes"
	"testing"
)

func TestSafeRandomLastByteNonZero(t *testing.T) {
	for i := 0; i < 1000; i++ {
		data, err := safeRandom(16)
		if err != nil {
			t.Fatal(err)
		}
		if len(data) != 16 {
			t.Fatalf("len = %d, want 16", len(data))
		}
		if data[len(data)-1] == 0 {
			t.Fatal("safeRandom returned a trailing zero byte")
		}
	}
}

func TestModeExtraRandomDelta(t *testing.T) {
	extra := modeExtra(modes.RandomDelta, 8)
	if len(extra) != 2 {
		t.Fatalf("modeExtra returned %d values, want 2", len(extra))
	}

	d1, ok := extra[0].([]byte)
	if !ok || len(d1) != 8 {
		t.Fatalf("delta1 = %T %v, want 8-byte []byte", extra[0], extra[0])
	}
	d2, ok := extra[1].([]byte)
	if !ok || len(d2) != 8 {
		t.Fatalf("delta2 = %T %v, want 8-byte []byte", extra[1], extra[1])
	}
	if !bytes.Equal(d2, append(make([]byte, 7), 3)) {
		t.Fatalf("delta2 = %X, want 0000000000000003", d2)
	}

	if got := modeExtra(modes.CBC, 8); got != nil {
		t.Fatalf("modeExtra(CBC) = %v, want nil", got)
	}
}
