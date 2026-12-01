package lab4demo

import (
	"fmt"
	"io"
	"math/big"
	"sort"
	"strings"
	"time"

	"crypto/internal/numbertheory"
	"crypto/internal/rootsofunity"
)

// maxRootsDemoLimit bounds the largest modulus of the demonstration. The full
// range of the assignment is 10^5; larger limits are allowed for experiments
// but the number of roots grows quickly.
const maxRootsDemoLimit = 1 << 20

// bruteForceBound is the largest modulus for which runRoots compares the
// service with an independent enumeration of the multiplicative orders.
const bruteForceBound = 200

// runRoots computes every primitive root of unity for 2 <= n <= limit. The
// computation is streamed: the roots of one modulus are enumerated, counted
// and verified, but the whole set of more than two hundred million values is
// not kept in memory.
func runRoots(w io.Writer, limit int64) error {
	if limit < 2 {
		return fmt.Errorf("lab4demo: roots limit %d must be at least 2", limit)
	}
	if limit > maxRootsDemoLimit {
		return fmt.Errorf("lab4demo: roots limit %d exceeds the demonstration limit %d", limit, maxRootsDemoLimit)
	}

	service := rootsofunity.Service{}
	nt := numbertheory.Service{}

	fmt.Fprintln(w, "\n=== Primitive roots of unity modulo n ===")
	fmt.Fprintln(w, "A primitive root of unity modulo n is a generator of Z_n^*: an element of order phi(n).")
	fmt.Fprintln(w, "They exist exactly for n = 2, 4, p^k and 2*p^k with an odd prime p, and then")
	fmt.Fprintln(w, "there are phi(phi(n)) of them. The implementation follows the three hints of the assignment.")

	fmt.Fprintln(w, "\n  Small moduli:")
	fmt.Fprintf(w, "  %3s %7s %7s  %s\n", "n", "phi(n)", "count", "primitive roots")
	for n := int64(2); n <= 12 && n <= limit; n++ {
		modulus := big.NewInt(n)
		phi, err := nt.EulerPhi(modulus)
		if err != nil {
			return err
		}
		exists, err := service.Exists(modulus)
		if err != nil {
			return err
		}
		if !exists {
			fmt.Fprintf(w, "  %3d %7s %7d  (none)\n", n, phi, 0)
			continue
		}
		roots, err := service.PrimitiveRoots(modulus)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "  %3d %7s %7d  %s\n", n, phi, len(roots), formatRoots(roots))
	}

	if limit >= bruteForceBound {
		if err := checkRootsAgainstBruteForce(service, nt, bruteForceBound); err != nil {
			return err
		}
		fmt.Fprintf(w, "\nCross-check for n <= %d against the multiplicative order of every element: OK\n", bruteForceBound)
	}

	start := time.Now()
	var (
		moduliWithRoots int64
		totalRoots      int64
		checksum        uint64
		maxRoots        int64
		maxRootsModulus int64
	)
	for n := int64(2); n <= limit; n++ {
		modulus := big.NewInt(n)
		exists, err := service.Exists(modulus)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		moduliWithRoots++

		count, err := service.Count(modulus)
		if err != nil {
			return err
		}
		local := int64(0)
		var first, last uint64
		err = service.Enumerate(modulus, func(root *big.Int) error {
			local++
			value := root.Uint64()
			if local == 1 {
				first = value
			}
			last = value
			checksum += value
			return nil
		})
		if err != nil {
			return err
		}
		if local != count.Int64() {
			return fmt.Errorf("lab4demo: n = %d: enumerated %d roots, formula gives %s", n, local, count)
		}
		for _, value := range []uint64{first, last} {
			primitive, err := service.IsPrimitiveRoot(modulus, new(big.Int).SetUint64(value))
			if err != nil {
				return err
			}
			if !primitive {
				return fmt.Errorf("lab4demo: n = %d: root %d is not primitive", n, value)
			}
		}
		totalRoots += local
		if local > maxRoots {
			maxRoots = local
			maxRootsModulus = n
		}
	}
	elapsed := time.Since(start)

	fmt.Fprintf(w, "\n  Full range 2 <= n <= %d:\n", limit)
	fmt.Fprintf(w, "    moduli with primitive roots: %d\n", moduliWithRoots)
	fmt.Fprintf(w, "    primitive roots in total:    %d\n", totalRoots)
	fmt.Fprintf(w, "    largest set:                 phi(phi(%d)) = %d roots\n", maxRootsModulus, maxRoots)
	fmt.Fprintf(w, "    checksum of all roots:       %d\n", checksum)
	fmt.Fprintf(w, "    every count equals phi(phi(n)); the first and the last root of every modulus\n")
	fmt.Fprintf(w, "    were checked again with the order criterion.\n")
	fmt.Fprintf(w, "    elapsed:                     %v\n", elapsed)

	fmt.Fprintln(w, "\n  Selected moduli:")
	fmt.Fprintf(w, "  %8s %8s %8s  %s\n", "n", "phi(n)", "count", "first roots")
	for _, n := range []int64{2, 3, 4, 5, 6, 7, 9, 10, 18, 25, 49, 98, 242, 625, 2401, 4802, 65537, 99991} {
		if n > limit {
			continue
		}
		modulus := big.NewInt(n)
		exists, err := service.Exists(modulus)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		phi, err := nt.EulerPhi(modulus)
		if err != nil {
			return err
		}
		count, err := service.Count(modulus)
		if err != nil {
			return err
		}
		roots, err := service.PrimitiveRoots(modulus)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "  %8d %8s %8s  %s\n", n, phi, count, formatRoots(roots))
	}
	return nil
}

// formatRoots renders at most eight roots in ascending order followed by an
// ellipsis. The service returns the roots in exponent order; the sorted view is
// easier to read and does not change the set.
func formatRoots(roots []*big.Int) string {
	const shown = 8
	sorted := make([]*big.Int, len(roots))
	for i, root := range roots {
		sorted[i] = new(big.Int).Set(root)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Cmp(sorted[j]) < 0 })

	parts := make([]string, 0, shown+1)
	for i, root := range sorted {
		if i == shown {
			parts = append(parts, fmt.Sprintf("... (%d roots)", len(sorted)))
			break
		}
		parts = append(parts, root.String())
	}
	return strings.Join(parts, " ")
}

// checkRootsAgainstBruteForce verifies the existence criterion and the root
// sets for every n <= bound with an independent order computation.
func checkRootsAgainstBruteForce(service rootsofunity.Service, nt numbertheory.Service, bound int64) error {
	for n := int64(2); n <= bound; n++ {
		modulus := big.NewInt(n)
		expected, err := bruteForceRoots(nt, n)
		if err != nil {
			return err
		}
		exists, err := service.Exists(modulus)
		if err != nil {
			return err
		}
		if exists != (len(expected) > 0) {
			return fmt.Errorf("lab4demo: n = %d: Exists = %v, brute force found %d roots", n, exists, len(expected))
		}
		if !exists {
			continue
		}

		actual := make([]bool, n)
		err = service.Enumerate(modulus, func(root *big.Int) error {
			value := root.Int64()
			if value < 0 || value >= n || actual[value] {
				return fmt.Errorf("lab4demo: n = %d: bad or duplicate root %d", n, value)
			}
			actual[value] = true
			return nil
		})
		if err != nil {
			return err
		}
		for _, value := range expected {
			if !actual[value] {
				return fmt.Errorf("lab4demo: n = %d: root %d is missing", n, value)
			}
			actual[value] = false
		}
		for value := range actual {
			if actual[value] {
				return fmt.Errorf("lab4demo: n = %d: unexpected root %d", n, value)
			}
		}
	}
	return nil
}

// bruteForceRoots enumerates the primitive roots of unity modulo n by
// computing the multiplicative order of every element. It is the independent
// reference of the demonstration.
func bruteForceRoots(nt numbertheory.Service, n int64) ([]int64, error) {
	modulus := big.NewInt(n)
	phi, err := nt.EulerPhi(modulus)
	if err != nil {
		return nil, err
	}

	var roots []int64
	power := new(big.Int)
	one := big.NewInt(1)
	for g := int64(0); g < n; g++ {
		power.SetInt64(1)
		for order := int64(1); order <= n; order++ {
			power.Mul(power, big.NewInt(g))
			power.Mod(power, modulus)
			if power.Cmp(one) == 0 {
				if order == phi.Int64() {
					roots = append(roots, g)
				}
				break
			}
		}
	}
	return roots, nil
}
