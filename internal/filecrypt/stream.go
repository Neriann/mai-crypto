package filecrypt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"hash"
	"io"
)

// StreamBatch is aligned to the block sizes of both supported ciphers.
const StreamBatch = 64 * 1024

func streamMAC(id byte, key []byte) hash.Hash {
	derive := hmac.New(sha256.New, key)
	derive.Write([]byte("MAI1 file authentication"))
	derive.Write([]byte{id})
	return hmac.New(sha256.New, derive.Sum(nil))
}

func writeAll(dst io.Writer, b []byte) error {
	n, err := dst.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

// SealAccountStream encrypts until EOF, with fixed-size batches and one final padding.
// dst must be discarded if this function returns an error.
func SealAccountStream(name string, accountKey []byte, src io.Reader, dst io.Writer) error {
	key, err := accountFileKey(name, accountKey)
	if err != nil {
		return err
	}
	defer clear(key)

	block, id, err := algorithm(name, key)
	if err != nil {
		return err
	}
	size := block.BlockSize()
	header := make([]byte, len(accountMagic)+1+size)
	copy(header, accountMagic)
	header[len(accountMagic)] = id
	previous := append([]byte(nil), header[len(accountMagic)+1:]...)
	if _, err := rand.Read(previous); err != nil {
		return err
	}
	copy(header[len(accountMagic)+1:], previous)
	mac := streamMAC(id, key)
	w := io.MultiWriter(dst, mac)
	if err := writeAll(w, header); err != nil {
		return err
	}
	buf := make([]byte, StreamBatch+size)
	for {
		n, err := io.ReadFull(src, buf[:StreamBatch])
		final := err == io.EOF || err == io.ErrUnexpectedEOF
		if err != nil && !final {
			return err
		}
		if final {
			p := size - n%size
			for i := n; i < n+p; i++ {
				buf[i] = byte(p)
			}
			n += p
		}
		for off := 0; off < n; off += size {
			current := buf[off : off+size]
			for i := range current {
				current[i] ^= previous[i]
			}
			encrypted, err := block.Encrypt(current)
			if err != nil {
				return err
			}
			copy(current, encrypted)
			copy(previous, current)
		}
		if err := writeAll(w, buf[:n]); err != nil {
			return err
		}
		if final {
			break
		}
	}
	return writeAll(dst, mac.Sum(nil))
}
