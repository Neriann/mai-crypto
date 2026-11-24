package cipherctx

import (
	"bufio"
	"bytes"
	"crypto/internal/modes"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const fileChunkSize = 64 * 1024

func (c *CipherContext) transformFile(srcPath, dstPath string, encrypt, parallel bool, workers int) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}

	perm := info.Mode().Perm()
	existing := false
	if dstInfo, err := os.Stat(dstPath); err == nil {
		existing = true
		perm = dstInfo.Mode().Perm()
		// Preserve an existing symlink by replacing its target.
		dstPath, err = filepath.EvalSymlinks(dstPath)
		if err != nil {
			return err
		}
		if !dstInfo.Mode().IsRegular() {
			return fmt.Errorf("cipherctx: destination %q is not a regular file", dstPath)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	// Stage the result so an invalid final block or a write error leaves
	// the destination intact. This also permits srcPath == dstPath.
	stage, err := os.MkdirTemp(filepath.Dir(dstPath), ".cipherctx-*")
	if err != nil {
		return err
	}
	defer os.Remove(stage)

	stagedPath := filepath.Join(stage, "result")
	dst, err := os.OpenFile(stagedPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	defer os.Remove(stagedPath)
	defer dst.Close()

	if err := c.transformChunks(dst, src, encrypt, parallel, workers); err != nil {
		return err
	}
	if existing {
		if err := dst.Chmod(perm); err != nil {
			return err
		}
	}
	if err := dst.Close(); err != nil {
		return err
	}
	return os.Rename(stagedPath, dstPath)
}

func (c *CipherContext) transformChunks(dst *os.File, src io.Reader, encrypt, parallel bool, workers int) error {
	bs := c.cipher.BlockSize()
	chunkSize := max(1, fileChunkSize/bs) * bs
	input := make([]byte, chunkSize)
	output := make([]byte, chunkSize+bs)
	reader := bufio.NewReader(src)
	transform := modes.ChunkTransform(c.mode, c.cipher, c.iv, encrypt, parallel, workers)
	padded := c.mode.NeedsPadding()
	trimZeros := padded && !encrypt && c.zeroPadding
	var written, lastNonzero int64

	for {
		n, err := io.ReadFull(reader, input)
		if err == nil {
			// With an exact chunk boundary, the last full chunk still
			// needs padding or unpadding.
			_, err = reader.Peek(1)
		}
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		final := err != nil
		block := input[:n]
		if final && padded {
			if encrypt {
				block, err = c.padding.Pad(block, bs)
				if err != nil {
					return err
				}
			} else if n%bs != 0 {
				return fmt.Errorf("cipherctx: ciphertext length %d is not a multiple of block size %d", written+int64(n), bs)
			}
		}

		out := output[:len(block)]
		if err := transform(out, block); err != nil {
			return err
		}
		if final && padded && !encrypt && !trimZeros {
			out, err = c.padding.Unpad(out, bs)
			if err != nil {
				return err
			}
		}
		if trimZeros {
			end := len(bytes.TrimRight(out, "\x00"))
			if end > 0 {
				lastNonzero = written + int64(end)
			}
		}
		if _, err := dst.Write(out); err != nil {
			return err
		}
		written += int64(len(out))
		if final {
			break
		}
	}

	if trimZeros {
		return dst.Truncate(lastNonzero)
	}
	return nil
}
