package filecrypt

import (
    "crypto/hmac"
    "crypto/rand"
    "crypto/sha256"
    "hash"
    "io"
)

// StreamBatch is aligned to the block sizes of both supported ciphers.
// The MAI1 wire format is unchanged: a single IV, CBC chain and MAC per file.
const StreamBatch = 64 * 1024

func streamMAC(id byte, key []byte) hash.Hash {
    derive := hmac.New(sha256.New, key)
    derive.Write([]byte("MAI1 file authentication"))
    derive.Write([]byte{id})
    return hmac.New(sha256.New, derive.Sum(nil))
}

func writeAll(dst io.Writer, b []byte) error {
    n, err := dst.Write(b)
    if err == nil && n != len(b) { return io.ErrShortWrite }
    return err
}

// SealStream encrypts until EOF, with fixed-size batches and one final padding.
// dst must be discarded if this function returns an error.
func SealStream(name string, key []byte, src io.Reader, dst io.Writer) error {
    block, id, err := algorithm(name, key)
    if err != nil { return err }
    size := block.BlockSize()
    header := make([]byte, len(magic)+1+size)
    copy(header, magic)
    header[len(magic)] = id
    previous := append([]byte(nil), header[len(magic)+1:]...)
    if _, err := rand.Read(previous); err != nil { return err }
    copy(header[len(magic)+1:], previous)
    mac := streamMAC(id, key)
    w := io.MultiWriter(dst, mac)
    if err := writeAll(w, header); err != nil { return err }
    buf := make([]byte, StreamBatch+size)
    for {
        n, err := io.ReadFull(src, buf[:StreamBatch])
        final := err == io.EOF || err == io.ErrUnexpectedEOF
        if err != nil && !final { return err }
        if final {
            p := size - n%size
            for i := n; i < n+p; i++ { buf[i] = byte(p) }
            n += p
        }
        for off := 0; off < n; off += size {
            current := buf[off:off+size]
            for i := range current { current[i] ^= previous[i] }
            encrypted, err := block.Encrypt(current)
            if err != nil { return err }
            copy(current, encrypted)
            copy(previous, current)
        }
        if err := writeAll(w, buf[:n]); err != nil { return err }
        if final { break }
    }
    return writeAll(dst, mac.Sum(nil))
}

// OpenStream authenticates the whole seekable container before decryption.
// src must be a private, immutable temporary file (or an immutable reader).
// dst must not be published unless the entire operation succeeds.
func OpenStream(name string, key []byte, src io.ReadSeeker, dst io.Writer) error {
    return OpenStreamObserved(name,key,src,dst,nil)
}

// OpenStreamObserved reports ciphertext size once authentication succeeds.
func OpenStreamObserved(name string, key []byte, src io.ReadSeeker, dst io.Writer, verified func(int64)) error {
    block, id, err := algorithm(name, key)
    if err != nil { return err }
    size := block.BlockSize()
    headerSize := len(magic)+1+size
    total, err := src.Seek(0, io.SeekEnd)
    if err != nil { return err }
    body := total-int64(headerSize)-sha256.Size
    if body < int64(size) || body%int64(size) != 0 { return ErrEnvelope }
    if _, err := src.Seek(0, io.SeekStart); err != nil { return err }
    header := make([]byte, headerSize)
    if _, err := io.ReadFull(src, header); err != nil { return err }
    if string(header[:len(magic)]) != magic || header[len(magic)] != id { return ErrEnvelope }
    mac := streamMAC(id, key)
    mac.Write(header)
    buf := make([]byte, StreamBatch)
    remaining := body
    for remaining > 0 {
        n := min(int64(len(buf)), remaining)
        if _, err := io.ReadFull(src, buf[:n]); err != nil { return err }
        mac.Write(buf[:n])
        remaining -= n
    }
    expected := make([]byte, sha256.Size)
    if _, err := io.ReadFull(src, expected); err != nil { return err }
    if !hmac.Equal(mac.Sum(nil), expected) { return ErrEnvelope }
    if verified != nil { verified(body) }
    if _, err := src.Seek(int64(headerSize), io.SeekStart); err != nil { return err }
    previous := append([]byte(nil), header[len(magic)+1:]...)
    for remaining = body; remaining > 0; {
        n := int(min(int64(len(buf)), remaining))
        if _, err := io.ReadFull(src, buf[:n]); err != nil { return err }
        for off := 0; off < n; off += size {
            current := buf[off:off+size]
            plain, err := block.Decrypt(current)
            if err != nil { return err }
            for i := range plain { plain[i] ^= previous[i] }
            copy(previous, current)
            copy(current, plain)
        }
        remaining -= int64(n)
        if remaining == 0 {
            p := int(buf[n-1])
            if p < 1 || p > size { return ErrEnvelope }
            for _, v := range buf[n-p:n] { if int(v) != p { return ErrEnvelope } }
            n -= p
        }
        if err := writeAll(dst, buf[:n]); err != nil { return err }
    }
    return nil
}
