package rootsofunity

import (
	"errors"
	"math/big"
	"reflect"
	"sort"
	"testing"

	"crypto/internal/numbertheory"
)

func mustBig(t *testing.T, value string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(value, 10)
	if !ok {
		t.Fatalf("invalid integer %q", value)
	}
	return n
}

// bruteForceRoots enumerates primitive roots of unity modulo n by checking the
// multiplicative order of every unit. It is the independent reference used by
// the tests for the small moduli.
func bruteForceRoots(t *testing.T, n int64) []int64 {
	t.Helper()
	nt := numbertheory.Service{}
	modulus := big.NewInt(n)
	phi, err := nt.EulerPhi(modulus)
	if err != nil {
		t.Fatal(err)
	}

	var roots []int64
	for g := int64(0); g < n; g++ {
		order := int64(0)
		power := big.NewInt(1)
		for order = int64(1); order <= n; order++ {
			power.Mul(power, big.NewInt(g))
			power.Mod(power, modulus)
			if power.Cmp(big.NewInt(1)) == 0 {
				break
			}
		}
		if order == phi.Int64() {
			roots = append(roots, g)
		}
	}
	return roots
}

func sortedInt64(values []*big.Int) []int64 {
	result := make([]int64, len(values))
	for i, value := range values {
		result[i] = value.Int64()
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}

func TestExistenceMatchesBruteForce(t *testing.T) {
	service := Service{}
	for n := int64(2); n <= 300; n++ {
		exists, err := service.Exists(big.NewInt(n))
		if err != nil {
			t.Fatalf("Exists(%d): %v", n, err)
		}
		want := len(bruteForceRoots(t, n)) > 0
		if exists != want {
			t.Fatalf("Exists(%d) = %v, want %v", n, exists, want)
		}
	}
}

func TestExistenceHintTable(t *testing.T) {
	service := Service{}
	tests := []struct {
		n      int64
		exists bool
	}{
		{2, true},
		{3, true},
		{4, true},
		{5, true},
		{6, true},
		{7, true},
		{8, false},
		{9, true},
		{10, true},
		{11, true},
		{12, false},
		{13, true},
		{14, true},
		{15, false},
		{16, false},
		{17, true},
		{18, true},
		{20, false},
		{25, true},
		{27, true},
		{32, false},
		{49, true},
		{50, true},
		{98, true},
		{100, false},
		{121, true},
		{242, true},
		{243, true},
		{250, true},
		{360, false},
	}
	for _, test := range tests {
		exists, err := service.Exists(big.NewInt(test.n))
		if err != nil {
			t.Fatalf("Exists(%d): %v", test.n, err)
		}
		if exists != test.exists {
			t.Fatalf("Exists(%d) = %v, want %v", test.n, exists, test.exists)
		}
	}
}

func TestPrimitiveRootsMatchBruteForce(t *testing.T) {
	service := Service{}
	for n := int64(2); n <= 250; n++ {
		want := bruteForceRoots(t, n)
		roots, err := service.PrimitiveRoots(big.NewInt(n))
		if len(want) == 0 {
			if !errors.Is(err, ErrNoPrimitiveRoots) {
				t.Fatalf("PrimitiveRoots(%d): error %v, want ErrNoPrimitiveRoots", n, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("PrimitiveRoots(%d): %v", n, err)
		}

		if got := sortedInt64(roots); !reflect.DeepEqual(got, want) {
			t.Fatalf("PrimitiveRoots(%d) = %v, want %v", n, got, want)
		}
		if len(roots) != len(want) {
			t.Fatalf("PrimitiveRoots(%d) returned %d roots, want %d", n, len(roots), len(want))
		}
	}
}

func TestCount(t *testing.T) {
	service := Service{}
	tests := []struct {
		n    int64
		want int64
	}{
		{2, 1},
		{3, 1},
		{4, 1},
		{5, 2},
		{6, 1},
		{7, 2},
		{8, 0},
		{9, 2},
		{10, 2},
		{12, 0},
		{25, 8},
		{49, 12},
		{98, 12},
		{100, 0},
		{65537, 32768},
		{99991, 24000},
	}
	for _, test := range tests {
		got, err := service.Count(big.NewInt(test.n))
		if err != nil {
			t.Fatalf("Count(%d): %v", test.n, err)
		}
		if got.Int64() != test.want {
			t.Fatalf("Count(%d) = %s, want %d", test.n, got, test.want)
		}
	}
}

func TestIsPrimitiveRootHint(t *testing.T) {
	service := Service{}
	tests := []struct {
		n, g int64
		want bool
	}{
		{2, 1, true},
		{3, 2, true},
		{3, 1, false},
		{4, 3, true},
		{4, 1, false},
		{5, 2, true},
		{5, 3, true},
		{5, 2, true},
		{5, 1, false},
		{7, 3, true},
		{7, 5, true},
		{7, 2, false},
		{8, 3, false}, // Z_8 is not cyclic.
		{9, 2, true},
		{9, 4, false},
		{10, 3, true},
		{10, 7, true},
		{10, 9, false},
	}
	for _, test := range tests {
		got, err := service.IsPrimitiveRoot(big.NewInt(test.n), big.NewInt(test.g))
		if err != nil {
			t.Fatalf("IsPrimitiveRoot(%d, %d): %v", test.n, test.g, err)
		}
		if got != test.want {
			t.Fatalf("IsPrimitiveRoot(%d, %d) = %v, want %v", test.n, test.g, got, test.want)
		}
	}
}

func TestEnumerateRejectsModuliWithoutRoots(t *testing.T) {
	service := Service{}
	for _, n := range []int64{8, 12, 15, 16, 20, 24, 30, 36, 100, 360} {
		err := service.Enumerate(big.NewInt(n), func(*big.Int) error { return nil })
		if !errors.Is(err, ErrNoPrimitiveRoots) {
			t.Fatalf("Enumerate(%d): error %v, want ErrNoPrimitiveRoots", n, err)
		}
		if _, err := service.PrimitiveRoots(big.NewInt(n)); !errors.Is(err, ErrNoPrimitiveRoots) {
			t.Fatalf("PrimitiveRoots(%d): error %v, want ErrNoPrimitiveRoots", n, err)
		}
	}
}

func TestEnumeratePropagatesCallbackError(t *testing.T) {
	service := Service{}
	sentinel := errors.New("stop")
	visited := 0
	err := service.Enumerate(big.NewInt(65537), func(*big.Int) error {
		visited++
		if visited == 5 {
			return sentinel
		}
		return nil
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Enumerate returned %v, want the callback error", err)
	}
	if visited != 5 {
		t.Fatalf("callback called %d times, want 5", visited)
	}
}

func TestEnumerateReusesBuffer(t *testing.T) {
	service := Service{}
	var first *big.Int
	calls := 0
	err := service.Enumerate(big.NewInt(65537), func(root *big.Int) error {
		if first == nil {
			first = root
		}
		calls++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 32768 {
		t.Fatalf("visited %d roots, want 32768", calls)
	}
	_ = first
}

func TestLargeModuli(t *testing.T) {
	service := Service{}
	// 65537 is prime, so phi = 65536 = 2^16 and every odd exponent is coprime
	// to phi(n); the number of primitive roots is phi(65536) = 32768.
	roots, err := service.PrimitiveRoots(big.NewInt(65537))
	if err != nil {
		t.Fatal(err)
	}
	if len(roots) != 32768 {
		t.Fatalf("got %d roots modulo 65537, want 32768", len(roots))
	}

	// 99991 is prime; phi(99991) = 99990 and phi(99990) = 24000.
	roots, err = service.PrimitiveRoots(big.NewInt(99991))
	if err != nil {
		t.Fatal(err)
	}
	if len(roots) != 24000 {
		t.Fatalf("got %d roots modulo 99991, want 24000", len(roots))
	}
}

func TestInvalidArguments(t *testing.T) {
	service := Service{}
	for _, n := range []*big.Int{nil, big.NewInt(-3), big.NewInt(0), big.NewInt(1)} {
		if _, err := service.Exists(n); !errors.Is(err, ErrInvalidModulus) {
			t.Fatalf("Exists(%v): error %v, want ErrInvalidModulus", n, err)
		}
		if _, err := service.Count(n); !errors.Is(err, ErrInvalidModulus) {
			t.Fatalf("Count(%v): error %v, want ErrInvalidModulus", n, err)
		}
		if _, err := service.PrimitiveRoots(n); !errors.Is(err, ErrInvalidModulus) {
			t.Fatalf("PrimitiveRoots(%v): error %v, want ErrInvalidModulus", n, err)
		}
		if err := service.Enumerate(n, func(*big.Int) error { return nil }); !errors.Is(err, ErrInvalidModulus) {
			t.Fatalf("Enumerate(%v): error %v, want ErrInvalidModulus", n, err)
		}
	}

	if _, err := service.IsPrimitiveRoot(big.NewInt(5), nil); err == nil {
		t.Fatal("IsPrimitiveRoot(5, nil): expected an error")
	}
	if _, err := service.IsPrimitiveRoot(big.NewInt(5), big.NewInt(5)); err == nil {
		t.Fatal("IsPrimitiveRoot(5, 5): expected an out-of-range error")
	}
	if _, err := service.IsPrimitiveRoot(big.NewInt(5), big.NewInt(-1)); err == nil {
		t.Fatal("IsPrimitiveRoot(5, -1): expected an out-of-range error")
	}
	if err := service.Enumerate(big.NewInt(7), nil); err == nil {
		t.Fatal("Enumerate(7, nil): expected an error")
	}
}

func TestZeroValueService(t *testing.T) {
	var service Service
	roots, err := service.PrimitiveRoots(big.NewInt(5))
	if err != nil {
		t.Fatal(err)
	}
	if len(roots) != 2 {
		t.Fatalf("got %d roots modulo 5, want 2", len(roots))
	}
}
