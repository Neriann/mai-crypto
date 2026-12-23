package filecrypt

import (
	"bytes"
	"errors"
	"testing"

	"coursework/internal/fileapi"
)

type fragmented struct{ *bytes.Buffer }

func (r fragmented) Read(b []byte) (int, error) { return r.Buffer.Read(b[:min(101, len(b))]) }

func TestReceiveFragments(t *testing.T) {
	for _, alg := range []string{"magenta", "macguffin"} {
		key := make([]byte, fileapi.AccountKeySize)
		for _, n := range []int{0, 1, 7, 8, 15, 16, StreamBatch - 1, StreamBatch, StreamBatch + 1, 2*StreamBatch + 17} {
			data := bytes.Repeat([]byte{123}, n)
			wire := sealAccount(t, alg, key, data)
			var dst bytes.Buffer
			if err := ReceiveAccount(key, fragmented{bytes.NewBuffer(wire)}, &dst); err != nil || !bytes.Equal(dst.Bytes(), data) {
				t.Fatalf("%s %d: %v", alg, n, err)
			}
			wire[len(wire)-1] ^= 1
			if err := ReceiveAccount(key, bytes.NewReader(wire), &dst); !errors.Is(err, ErrEnvelope) {
				t.Fatal(err)
			}
		}
	}
}
