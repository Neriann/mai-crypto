package gf256

// carrylessMulByte returns the carry-less product of two bytes, that is
// their polynomial product over GF(2) packed into a uint16.
func carrylessMulByte(a, b byte) uint16 {
	var r uint16
	for i := 0; i < 8; i++ {
		if b>>uint(i)&1 != 0 {
			r ^= uint16(a) << uint(i)
		}
	}
	return r
}

// reduceByte reduces the polynomial v modulo x^8 + bits(modulus) by XORing
// the shifted modulus polynomial for every set coefficient of degree eight
// or higher.
func reduceByte(v uint16, modulus byte) byte {
	f := uint16(modulus) | 0x100
	for i := 15; i >= 8; i-- {
		if v>>uint(i)&1 != 0 {
			v ^= f << uint(i-8)
		}
	}
	return byte(v)
}

// mulByte returns a*b modulo x^8 + bits(modulus). The modulus is not
// validated here; callers must establish irreducibility first.
func mulByte(a, b, modulus byte) byte {
	return reduceByte(carrylessMulByte(a, b), modulus)
}

// squareByte returns a*a modulo x^8 + bits(modulus).
func squareByte(a, modulus byte) byte {
	return reduceByte(carrylessMulByte(a, a), modulus)
}

// inverseByte returns a^254 = a^(2^8-2), the multiplicative inverse of a
// modulo x^8 + bits(modulus). The modulus must be irreducible and a must be
// nonzero.
func inverseByte(a, modulus byte) byte {
	result := byte(1)
	base := a
	for e := 254; e > 0; e >>= 1 {
		if e&1 != 0 {
			result = mulByte(result, base, modulus)
		}
		base = mulByte(base, base, modulus)
	}
	return result
}
