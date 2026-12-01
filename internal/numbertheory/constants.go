package numbertheory

import "math/big"

// Small constants shared by the package. They are treated as immutable: every
// operation that needs a mutable value copies them first.
var (
	one = big.NewInt(1)
	two = big.NewInt(2)
)
