package modes

import "crypto/internal/cipher"

// ChunkTransform keeps the mode state for one operation. Every chunk except
// the last must contain a whole number of cipher blocks, and buffers must
// not overlap.
func ChunkTransform(mode Mode, bc cipher.BlockCipher, iv []byte, encrypt, parallel bool, workers int) func(dst, src []byte) error {
	state := append([]byte(nil), iv...)
	bs := bc.BlockSize()
	transform := mode.Decrypt
	if encrypt {
		transform = mode.Encrypt
	}
	if pm, ok := mode.(ParallelMode); parallel && ok {
		process := pm.DecryptParallel
		if encrypt {
			process = pm.EncryptParallel
		}
		transform = func(bc cipher.BlockCipher, iv, dst, src []byte) error {
			return process(bc, iv, dst, src, workers)
		}
	}

	switch m := mode.(type) {
	case ofb:
		return func(dst, src []byte) error {
			return m.process(bc, state, dst, src, bs)
		}
	case ctr:
		step := oneDelta(bs)
		return func(dst, src []byte) error {
			if err := transform(bc, state, dst, src); err != nil {
				return err
			}
			state = deltaAt(state, step, uint64(len(src)/bs))
			return nil
		}
	case rd:
		return func(dst, src []byte) error {
			var err error
			if parallel {
				err = m.EncryptParallel(bc, nil, dst, src, workers)
			} else {
				err = m.Encrypt(bc, nil, dst, src)
			}
			if err != nil {
				return err
			}
			m.delta1 = deltaAt(m.delta1, m.delta2, uint64(len(src)/bs))
			return nil
		}
	}

	return func(dst, src []byte) error {
		if err := transform(bc, state, dst, src); err != nil {
			return err
		}
		if len(src) == 0 || len(src)%bs != 0 {
			return nil
		}
		switch mode.(type) {
		case cbc, cfb:
			ciphertext := src
			if encrypt {
				ciphertext = dst
			}
			copy(state, ciphertext[len(ciphertext)-bs:])
		case pcbc:
			start := len(src) - bs
			for i := range state {
				state[i] = src[start+i] ^ dst[start+i]
			}
		}
		return nil
	}
}
