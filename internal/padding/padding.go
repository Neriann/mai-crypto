package padding

type PaddingKind int

const (
	Zeros PaddingKind = iota
	ANSIX923
	PKCS7
	ISO10126
)

type Padding interface {
    Pad(src []byte, blockSize int) ([]byte, error)
    Unpad(src []byte, blockSize int) ([]byte, error)
}

func NewPadding(kind PaddingKind, extra ...any) (Padding, error) {
	
}