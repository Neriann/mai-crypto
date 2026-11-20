package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type ctr struct{}

var _ Mode = ctr{}

func (e ctr) NeedsPadding() bool {
	return false
}