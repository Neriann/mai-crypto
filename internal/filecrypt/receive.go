package filecrypt

import (
	"crypto/hmac"
	"crypto/sha256"
	"io"
)

// ReceiveAccount decrypts MAI1 from a non-seekable stream. The caller must
// isolate dst until success and discard it on any failure. No padding is
// examined until the entire ciphertext has authenticated.
func ReceiveAccount(accountKey []byte, src io.Reader, dst io.Writer) error {
	var prefix [len(accountMagic) + 1]byte
	if _, err := io.ReadFull(src, prefix[:]); err != nil {
		return err
	}
	if string(prefix[:len(accountMagic)]) != accountMagic {
		return ErrEnvelope
	}
	var name string
	switch prefix[len(accountMagic)] {
	case 1:
		name = "macguffin"
	case 2:
		name = "magenta"
	default:
		return ErrEnvelope
	}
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
	header := make([]byte, len(prefix)+size)
	copy(header, prefix[:])
	if _, err = io.ReadFull(src, header[len(prefix):]); err != nil {
		return err
	}
	mac := streamMAC(id, key)
	mac.Write(header)
	prev := header[len(prefix):]
	decrypt := func(data []byte) error {
		for off := 0; off < len(data); off += size {
			b := data[off : off+size]
			plain, e := block.Decrypt(b)
			if e != nil {
				return e
			}
			for i := range b {
				b[i], prev[i] = plain[i]^prev[i], b[i]
			}
		}
		return nil
	}
	// Retain a final CBC block plus the tag, even for chunked HTTP bodies.
	tail := size + sha256.Size
	buf := make([]byte, StreamBatch+tail)
	used := 0
	for {
		n, e := src.Read(buf[used:])
		used += n
		if e != nil && e != io.EOF {
			return e
		}
		if used == len(buf) {
			chunk := buf[:StreamBatch]
			mac.Write(chunk)
			if err = decrypt(chunk); err != nil {
				return err
			}
			if err = writeAll(dst, chunk); err != nil {
				return err
			}
			used = copy(buf, buf[StreamBatch:])
		}
		if e == io.EOF {
			break
		}
	}
	if used < tail || (used-tail)%size != 0 {
		return ErrEnvelope
	}
	body := buf[:used-sha256.Size]
	mac.Write(body)
	if !hmac.Equal(mac.Sum(nil), buf[len(body):used]) {
		return ErrEnvelope
	}
	if err = decrypt(body); err != nil {
		return err
	}
	pad := int(body[len(body)-1])
	if pad < 1 || pad > size {
		return ErrEnvelope
	}
	for _, v := range body[len(body)-pad:] {
		if v != byte(pad) {
			return ErrEnvelope
		}
	}
	return writeAll(dst, body[:len(body)-pad])
}
