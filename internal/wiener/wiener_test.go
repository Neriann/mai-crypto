package wiener

import (
	"bytes"
	"crypto_lab2/internal/rsa"
	"errors"
	"math/big"
	"testing"
)

func TestKnownVector(t *testing.T) {
	service := NewService()
	publicKey := &rsa.PublicKey{
		N: big.NewInt(90581),
		E: big.NewInt(17993),
	}

	result, err := service.Attack(publicKey)
	if err != nil {
		t.Fatal(err)
	}

	if got, want := result.D, big.NewInt(5); got.Cmp(want) != 0 {
		t.Fatalf("d = %s, want %s", got, want)
	}
	if got, want := result.Phi, big.NewInt(89964); got.Cmp(want) != 0 {
		t.Fatalf("phi = %s, want %s", got, want)
	}
	if got, want := result.P, big.NewInt(379); got.Cmp(want) != 0 {
		t.Fatalf("p = %s, want %s", got, want)
	}
	if got, want := result.Q, big.NewInt(239); got.Cmp(want) != 0 {
		t.Fatalf("q = %s, want %s", got, want)
	}
	if len(result.Convergents) != 2 {
		t.Fatalf("got %d convergents, want 2", len(result.Convergents))
	}
	if got, want := result.Convergents[1].Denominator, big.NewInt(5); got.Cmp(want) != 0 {
		t.Fatalf("last convergent denominator = %s, want %s", got, want)
	}
	if got, want := result.P.String()+"*"+result.Q.String(), "379*239"; got != want {
		t.Fatalf("recovered factors are %s, want %s", got, want)
	}
}

func TestContinuedFractionAndConvergents(t *testing.T) {
	service := NewService()
	numerator := big.NewInt(17993)
	denominator := big.NewInt(90581)

	coefficients, err := service.ContinuedFraction(numerator, denominator)
	if err != nil {
		t.Fatal(err)
	}
	wantCoefficients := []int64{0, 5, 29, 4, 1, 3, 2, 4, 3}
	if len(coefficients) != len(wantCoefficients) {
		t.Fatalf("got %d coefficients, want %d", len(coefficients), len(wantCoefficients))
	}
	for i, want := range wantCoefficients {
		if coefficients[i].Cmp(big.NewInt(want)) != 0 {
			t.Fatalf("coefficient %d = %s, want %d", i, coefficients[i], want)
		}
	}

	convergents, err := service.Convergents(numerator, denominator)
	if err != nil {
		t.Fatal(err)
	}
	wantConvergents := [][2]int64{
		{0, 1},
		{1, 5},
		{29, 146},
		{117, 589},
		{146, 735},
		{555, 2794},
		{1256, 6323},
		{5579, 28086},
		{17993, 90581},
	}
	if len(convergents) != len(wantConvergents) {
		t.Fatalf("got %d convergents, want %d", len(convergents), len(wantConvergents))
	}
	for i, want := range wantConvergents {
		if convergents[i].Numerator.Cmp(big.NewInt(want[0])) != 0 ||
			convergents[i].Denominator.Cmp(big.NewInt(want[1])) != 0 {
			t.Fatalf("convergent %d = %s, want %d/%d",
				i, convergents[i], want[0], want[1])
		}
	}
}

func TestVulnerableKeyGenerationAndAttack(t *testing.T) {
	generator, err := NewVulnerableKeyGenerator(rsa.MillerRabin, 0.999, 128)
	if err != nil {
		t.Fatal(err)
	}

	key, err := generator.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	phi := new(big.Int).Mul(
		new(big.Int).Sub(key.P, big.NewInt(1)),
		new(big.Int).Sub(key.Q, big.NewInt(1)),
	)
	if key.D.Cmp(attackBound(key.N)) >= 0 {
		t.Fatalf("generated d = %s is not below the attack bound %s", key.D, attackBound(key.N))
	}

	service := NewService()
	result, err := service.Attack(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	if result.D.Cmp(key.D) != 0 {
		t.Fatalf("recovered d = %s, want %s", result.D, key.D)
	}
	if result.Phi.Cmp(phi) != 0 {
		t.Fatalf("recovered phi = %s, want %s", result.Phi, phi)
	}
	if new(big.Int).Mul(result.P, result.Q).Cmp(key.N) != 0 {
		t.Fatal("recovered factors do not multiply to n")
	}

	// The recovered private exponent must actually work.
	rsaService, err := rsa.NewService(rsa.MillerRabin, 0.999, 128)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("Wiener attack demonstration")
	ciphertext, err := rsaService.Encrypt(&key.PublicKey, message)
	if err != nil {
		t.Fatal(err)
	}
	recovered := &rsa.PrivateKey{
		PublicKey: key.PublicKey,
		D:         result.D,
		P:         result.P,
		Q:         result.Q,
	}
	plaintext, err := rsaService.Decrypt(recovered, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plaintext, message) {
		t.Fatalf("decryption with the recovered key = %q, want %q", plaintext, message)
	}
}

func TestVulnerableKeyMinimumBits(t *testing.T) {
	generator, err := NewVulnerableKeyGenerator(rsa.MillerRabin, 0.99, rsa.MinPrimeBits)
	if err != nil {
		t.Fatal(err)
	}
	key, err := generator.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	result, err := NewService().Attack(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if result.D.Cmp(key.D) != 0 {
		t.Fatalf("recovered d = %s, want %s", result.D, key.D)
	}
}

func TestSecureKeyResistsAttack(t *testing.T) {
	rsaService, err := rsa.NewService(rsa.MillerRabin, 0.999, 128)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsaService.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	result, err := NewService().Attack(&key.PublicKey)
	if !errors.Is(err, ErrAttackFailed) {
		t.Fatalf("Attack error = %v, want ErrAttackFailed", err)
	}
	if result == nil || len(result.Convergents) == 0 {
		t.Fatal("failed attack must still report the examined convergents")
	}
	if result.D != nil || result.Phi != nil {
		t.Fatal("failed attack must not report d or phi")
	}
}

func TestAttackValidation(t *testing.T) {
	service := NewService()

	if _, err := service.Attack(nil); err == nil {
		t.Fatal("expected an error for a nil key")
	}
	if _, err := service.Attack(&rsa.PublicKey{N: big.NewInt(15)}); err == nil {
		t.Fatal("expected an error for a missing exponent")
	}
	if _, err := service.Attack(&rsa.PublicKey{N: big.NewInt(15), E: big.NewInt(2)}); err == nil {
		t.Fatal("expected an error for an even exponent")
	}
	if _, err := service.Attack(&rsa.PublicKey{N: big.NewInt(15), E: big.NewInt(17)}); err == nil {
		t.Fatal("expected an error for an exponent above the modulus")
	}
}

func TestContinuedFractionValidation(t *testing.T) {
	service := NewService()
	if _, err := service.ContinuedFraction(nil, big.NewInt(1)); err == nil {
		t.Fatal("expected an error for a nil numerator")
	}
	if _, err := service.ContinuedFraction(big.NewInt(-1), big.NewInt(2)); err == nil {
		t.Fatal("expected an error for a negative numerator")
	}
	if _, err := service.ContinuedFraction(big.NewInt(1), big.NewInt(0)); err == nil {
		t.Fatal("expected an error for a zero denominator")
	}
}

func TestVulnerableGeneratorValidation(t *testing.T) {
	if _, err := NewVulnerableKeyGenerator(rsa.MillerRabin, 0.4, 128); err == nil {
		t.Fatal("expected an error for a probability below 0.5")
	}
	if _, err := NewVulnerableKeyGenerator(rsa.MillerRabin, 1, 128); err == nil {
		t.Fatal("expected an error for probability 1")
	}
	if _, err := NewVulnerableKeyGenerator(rsa.MillerRabin, 0.999, rsa.MinPrimeBits-1); err == nil {
		t.Fatal("expected an error for a short prime")
	}
	if _, err := NewVulnerableKeyGenerator(rsa.PrimalityTest(99), 0.999, 128); err == nil {
		t.Fatal("expected an error for an unknown test")
	}
}
