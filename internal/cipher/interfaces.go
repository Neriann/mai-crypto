package cipher

type KeyExpander interface {
	ExpandKey(key []byte) ([][]byte, error) // Round count == len(expandedKeys)
}

type RoundTransformer interface {
	Apply(half, roundKey []byte) ([]byte, error)
}

type BlockCipher interface {
	SetKey(key []byte) error
	Encrypt(block []byte) ([]byte, error)
	Decrypt(block []byte) ([]byte, error)
	BlockSize() int
}
