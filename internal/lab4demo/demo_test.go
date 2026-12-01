package lab4demo

import (
	"bytes"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestMain doubles as the entry point of the child processes used by the
// two-process tests: the test binary is re-executed with RoleEnv set and runs
// RunChild instead of the tests.
func TestMain(m *testing.M) {
	if role := os.Getenv(RoleEnv); role != "" {
		if err := RunChild(role, os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// testCommand starts the test binary itself as a protocol process.
func testCommand(role string, stdin io.Reader, stdout, log io.Writer) *exec.Cmd {
	command := exec.Command(os.Args[0])
	command.Env = append(os.Environ(), RoleEnv+"="+role)
	command.Stdin = stdin
	command.Stdout = stdout
	command.Stderr = log
	return command
}

func TestRunRoots(t *testing.T) {
	var output bytes.Buffer
	if err := runRoots(&output, 200); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	for _, want := range []string{
		"=== Primitive roots of unity modulo n ===",
		"Cross-check for n <= 200",
		"Full range 2 <= n <= 200",
		"every count equals phi(phi(n))",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("output does not contain %q", want)
		}
	}
}

func TestRunRootsDefaultRangePart(t *testing.T) {
	if testing.Short() {
		t.Skip("full roots of unity range")
	}
	var output bytes.Buffer
	if err := runRoots(&output, 2000); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "moduli with primitive roots:") {
		t.Fatal("missing summary")
	}
}

func TestRunRootsRejectsLimits(t *testing.T) {
	for _, limit := range []int64{-1, 0, 1, maxRootsDemoLimit + 1} {
		if err := runRoots(io.Discard, limit); err == nil {
			t.Fatalf("runRoots(%d): expected an error", limit)
		}
	}
}

func TestRunDiffieHellman(t *testing.T) {
	var output bytes.Buffer
	if err := runDiffieHellman(&output, testCommand); err != nil {
		t.Fatal(err)
	}

	text := output.String()
	for _, want := range []string{
		"=== Diffie-Hellman key agreement ===",
		"Parameter validation (p prime, q prime, g^q = 1): OK",
		"--- process alice ---",
		"--- process bob ---",
		"key confirmation from the peer matched",
		"Both processes derived the same DES and Rijndael keys.",
		"DES/CBC, Rijndael-128/CBC and Rijndael-256/CBC round trips",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("output does not contain %q", want)
		}
	}

	// Both processes must report the same shared secret fingerprint.
	fingerprints := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if index := strings.Index(line, "shared secret fingerprint (SHA-256) = "); index >= 0 {
			fingerprints[line[index+len("shared secret fingerprint (SHA-256) = "):]] = true
		}
	}
	if len(fingerprints) != 1 {
		t.Fatalf("processes reported %d different shared secret fingerprints", len(fingerprints))
	}
}

func TestRunChildInvalidRole(t *testing.T) {
	for _, role := range []string{"", "eve", "Alice"} {
		if err := RunChild(role, strings.NewReader(""), io.Discard, io.Discard); err == nil {
			t.Fatalf("RunChild(%q): expected an error", role)
		}
	}
}

func TestFormatRoots(t *testing.T) {
	var roots []*big.Int
	for i := 1; i <= 3; i++ {
		roots = append(roots, big.NewInt(int64(i)))
	}
	if got := formatRoots(roots); got != "1 2 3" {
		t.Fatalf("formatRoots = %q", got)
	}
	roots = nil
	for i := 1; i <= 10; i++ {
		roots = append(roots, big.NewInt(int64(i)))
	}
	if got := formatRoots(roots); !strings.Contains(got, "... (10 roots)") {
		t.Fatalf("formatRoots = %q", got)
	}
}
