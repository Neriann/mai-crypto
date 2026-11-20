package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type rd struct{}

var _ Mode = rd{}

func (r rd) NeedsPadding() bool {
	return false
}