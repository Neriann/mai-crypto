// Package demo exercises the number-theory, primality, RSA and Wiener attack
// services and prints a human-readable report.
package demo

import (
	"bytes"
	"crypto_lab2/internal/numbertheory"
	"crypto_lab2/internal/primality"
	"crypto_lab2/internal/rsa"
	"crypto_lab2/internal/wiener"
	"errors"
	"fmt"
	"math/big"
)

// Run executes every part of the lab demonstration.
func Run() error {
	fmt.Println("RSA laboratory work #2")

	if err := runNumberTheory(); err != nil {
		return fmt.Errorf("number theory demo: %w", err)
	}
	if err := runPrimality(); err != nil {
		return fmt.Errorf("primality demo: %w", err)
	}

	service, key, err := runRSA()
	if err != nil {
		return fmt.Errorf("RSA demo: %w", err)
	}
	if err := runWiener(service, key); err != nil {
		return fmt.Errorf("Wiener demo: %w", err)
	}

	fmt.Println("\nAll demonstrations finished successfully.")
	return nil
}

func runNumberTheory() error {
	fmt.Println("\n=== 1. Number-theory service ===")
	service := numbertheory.NewService()

	fmt.Println("\nLegendre symbols:")
	for _, item := range []struct{ a, p int64 }{
		{0, 11}, {1, 11}, {2, 11}, {3, 11}, {5, 11}, {10, 11},
	} {
		symbol, err := service.Legendre(big.NewInt(item.a), big.NewInt(item.p))
		if err != nil {
			return err
		}
		fmt.Printf("  (%d/%d) = %+d\n", item.a, item.p, symbol)
	}

	fmt.Println("\nJacobi symbols:")
	for _, item := range []struct{ a, n int64 }{
		{2, 15}, {5, 21}, {7, 15}, {3, 9},
	} {
		symbol, err := service.Jacobi(big.NewInt(item.a), big.NewInt(item.n))
		if err != nil {
			return err
		}
		fmt.Printf("  (%d/%d) = %+d\n", item.a, item.n, symbol)
	}

	a, b := big.NewInt(240), big.NewInt(46)
	euclid, err := service.GCD(a, b)
	if err != nil {
		return err
	}
	binary, err := service.BinaryGCD(a, b)
	if err != nil {
		return err
	}
	bezout, err := service.ExtendedGCD(a, b)
	if err != nil {
		return err
	}
	fmt.Printf("\nGCD(%s, %s):\n", a, b)
	fmt.Printf("  Euclidean algorithm: %s\n", euclid)
	fmt.Printf("  binary algorithm:    %s\n", binary)
	fmt.Printf("  extended algorithm:  gcd=%s, x=%s, y=%s, %s*%s + %s*%s = %s\n",
		bezout.GCD, bezout.X, bezout.Y, a, bezout.X, b, bezout.Y, bezout.GCD)

	power, err := service.ModPow(big.NewInt(2), big.NewInt(10), big.NewInt(1000))
	if err != nil {
		return err
	}
	fmt.Printf("\n2^10 mod 1000 = %s\n", power)

	fmt.Println("\nEuler's totient by three methods and the Carmichael function:")
	fmt.Printf("  %-6s %-14s %-17s %-10s %-10s\n", "n", "definition", "factorization", "DFT", "Carmichael")
	for _, n := range []int64{1, 2, 6, 9, 36, 97, 360, 1000} {
		value := big.NewInt(n)

		byDefinition, err := service.EulerPhiByDefinition(value)
		if err != nil {
			return err
		}
		byFactorization, err := service.EulerPhiByFactorization(value)
		if err != nil {
			return err
		}
		byDFT, err := service.EulerPhiByDFT(value)
		if err != nil {
			return err
		}
		if byDefinition.Cmp(byFactorization) != 0 || byDefinition.Cmp(byDFT) != 0 {
			return fmt.Errorf("phi(%d) methods disagree: %s, %s, %s",
				n, byDefinition, byFactorization, byDFT)
		}

		lambda, err := service.CarmichaelLambda(value)
		if err != nil {
			return err
		}
		fmt.Printf("  %-6d %-14s %-17s %-10s %-10s\n",
			n, byDefinition, byFactorization, byDFT, lambda)
	}

	factors, err := service.PrimeFactorization(big.NewInt(360))
	if err != nil {
		return err
	}
	fmt.Printf("\nCanonical factorization of 360: ")
	for i, factor := range factors {
		if i > 0 {
			fmt.Print(" * ")
		}
		fmt.Printf("%s^%d", factor.Prime, factor.Exponent)
	}
	fmt.Println()
	return nil
}

func runPrimality() error {
	fmt.Println("\n=== 2. Probabilistic primality tests ===")

	numbers := numbertheory.NewService()
	fermat, err := primality.NewFermat(numbers)
	if err != nil {
		return err
	}
	solovayStrassen, err := primality.NewSolovayStrassen(numbers)
	if err != nil {
		return err
	}
	millerRabin, err := primality.NewMillerRabin(numbers)
	if err != nil {
		return err
	}

	tests := []primality.Test{fermat, solovayStrassen, millerRabin}
	candidates := []struct {
		value *big.Int
		note  string
	}{
		{big.NewInt(104729), "10000th prime"},
		{big.NewInt(2147483647), "2^31-1, prime"},
		{big.NewInt(10403), "101*103, composite"},
		{big.NewInt(561), "Carmichael number"},
	}

	fmt.Printf("minimum probability: 0.999\n")
	fmt.Printf("  %-12s %-20s %-10s %-18s %-12s\n", "value", "note", "Fermat", "Solovay-Strassen", "Miller-Rabin")
	for _, candidate := range candidates {
		verdicts := make([]bool, len(tests))
		for i, test := range tests {
			prime, err := test.IsPrime(candidate.value, 0.999)
			if err != nil {
				return err
			}
			verdicts[i] = prime
		}
		fmt.Printf("  %-12s %-20s %-10v %-18v %-12v\n",
			candidate.value, candidate.note, verdicts[0], verdicts[1], verdicts[2])
	}
	return nil
}

func runRSA() (*rsa.Service, *rsa.PrivateKey, error) {
	fmt.Println("\n=== 3. RSA encryption/decryption service ===")

	service, err := rsa.NewService(rsa.MillerRabin, 0.999, 512)
	if err != nil {
		return nil, nil, err
	}
	generator := service.KeyGenerator()
	fmt.Printf("nested key generator: test=%s, min probability=%.3f, prime bits=%d\n",
		generator.TestName(), generator.MinProbability(), generator.PrimeBits())

	key, err := generator.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}

	distance := new(big.Int).Sub(key.P, key.Q)
	distance.Abs(distance)
	wienerBound := new(big.Int).Sqrt(new(big.Int).Sqrt(key.N))
	wienerBound.Mul(wienerBound, big.NewInt(3))

	fmt.Printf("modulus: %d bits; private exponent: %d bits\n", key.N.BitLen(), key.D.BitLen())
	fmt.Printf("public exponent: %s\n", key.E)
	fmt.Printf("primes: p=%d bits, q=%d bits, |p-q|=%d bits (Fermat guard)\n",
		key.P.BitLen(), key.Q.BitLen(), distance.BitLen())
	fmt.Printf("Wiener guard: d > 3*n^(1/4) is %v\n", key.D.Cmp(wienerBound) > 0)

	message := bytes.Repeat([]byte("RSA is a trapdoor permutation. "), 20)
	ciphertext, err := service.Encrypt(&key.PublicKey, message)
	if err != nil {
		return nil, nil, err
	}
	plaintext, err := service.Decrypt(key, ciphertext)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(plaintext, message) {
		return nil, nil, fmt.Errorf("RSA round trip mismatch")
	}
	fmt.Printf("PKCS#1 v1.5: %d plaintext bytes -> %d ciphertext bytes -> %d plaintext bytes\n",
		len(message), len(ciphertext), len(plaintext))
	fmt.Println("encryption/decryption round trip: OK")

	second, err := service.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	fmt.Printf("another key pair generated: different modulus=%v\n", second.N.Cmp(key.N) != 0)

	return service, key, nil
}

func runWiener(service *rsa.Service, secureKey *rsa.PrivateKey) error {
	fmt.Println("\n=== 4. Wiener attack service ===")
	attack := wiener.NewService()

	fmt.Println("\nKnown vulnerable key:")
	known := &rsa.PublicKey{N: big.NewInt(90581), E: big.NewInt(17993)}
	result, err := attack.Attack(known)
	if err != nil {
		return err
	}
	fmt.Printf("  public key: n=%s, e=%s\n", known.N, known.E)
	fmt.Printf("  recovered: d=%s, phi(n)=%s, p=%s, q=%s\n",
		result.D, result.Phi, result.P, result.Q)
	fmt.Println("  convergents examined:")
	for _, convergent := range result.Convergents {
		fmt.Printf("    %s\n", convergent)
	}

	fmt.Println("\nGenerated vulnerable key pair:")
	generator, err := wiener.NewVulnerableKeyGenerator(rsa.MillerRabin, 0.999, 128)
	if err != nil {
		return err
	}
	fmt.Printf("  generator: test=%s, min probability=%.3f, prime bits=%d\n",
		rsa.MillerRabin, generator.MinProbability(), generator.PrimeBits())
	vulnerableKey, err := generator.GenerateKeyPair()
	if err != nil {
		return err
	}
	fmt.Printf("  n=%d bits, d=%d bits, e=%s\n",
		vulnerableKey.N.BitLen(), vulnerableKey.D.BitLen(), vulnerableKey.E)

	result, err = attack.Attack(&vulnerableKey.PublicKey)
	if err != nil {
		return err
	}
	if result.D.Cmp(vulnerableKey.D) != 0 {
		return fmt.Errorf("recovered d=%s, generated d=%s", result.D, vulnerableKey.D)
	}
	fmt.Printf("  recovered: d=%s, phi(n)=%s (%d convergents)\n",
		result.D, result.Phi, len(result.Convergents))

	message := []byte("the recovered private exponent decrypts this message")
	ciphertext, err := service.Encrypt(&vulnerableKey.PublicKey, message)
	if err != nil {
		return err
	}
	recoveredKey := &rsa.PrivateKey{
		PublicKey: vulnerableKey.PublicKey,
		D:         result.D,
		P:         result.P,
		Q:         result.Q,
	}
	plaintext, err := service.Decrypt(recoveredKey, ciphertext)
	if err != nil {
		return err
	}
	if !bytes.Equal(plaintext, message) {
		return fmt.Errorf("decryption with the recovered key failed")
	}
	fmt.Println("  decryption with the recovered private exponent: OK")

	fmt.Println("\nSecure key from section 3:")
	result, err = attack.Attack(&secureKey.PublicKey)
	if !errors.Is(err, wiener.ErrAttackFailed) {
		return fmt.Errorf("secure key attack returned %v, want ErrAttackFailed", err)
	}
	fmt.Printf("  attack failed as expected after %d convergents\n", len(result.Convergents))
	return nil
}
