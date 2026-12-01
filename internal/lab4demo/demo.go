// Package lab4demo demonstrates the two parts of lab 4: finding every
// primitive root of unity modulo n for n <= 10^5 and the Diffie-Hellman key
// agreement between two operating-system processes.
//
// Run prints the whole demonstration to the given writer and starts the two
// processes by re-executing the current executable. RunChild is the entry
// point of one of those processes: it performs the Diffie-Hellman handshake,
// derives the DES and Rijndael keys and demonstrates the agreed keys with the
// ciphers of labs 1 and 3. The role of a child process is passed in the
// environment variable RoleEnv, so the parent and the child share one binary.
package lab4demo

import (
	"fmt"
	"io"
	"os"
	"os/exec"
)

// RoleEnv is the environment variable that selects the process role of a
// child process: "alice", "bob" or empty for the parent.
const RoleEnv = "LAB4_DEMO_ROLE"

// DefaultRootsLimit is the largest modulus of the roots-of-unity
// demonstration required by the assignment: 10^5.
const DefaultRootsLimit = 100000

// openPlaintext is the message that the two processes encrypt and decrypt with
// the keys derived from the Diffie-Hellman shared secret.
const openPlaintext = "Diffie-Hellman key agreement for DES and Rijndael"

// Run executes the demonstration. rootsLimit is the largest modulus of the
// roots-of-unity part; the assignment asks for 10^5, which is also the default
// of cmd/demo-lab4.
func Run(w io.Writer, rootsLimit int64) error {
	fmt.Fprintln(w, "=== Cryptography lab 4: roots of unity and Diffie-Hellman ===")

	if err := runRoots(w, rootsLimit); err != nil {
		return err
	}

	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("lab4demo: locate the executable: %w", err)
	}
	if err := runDiffieHellman(w, execCommand(executable)); err != nil {
		return err
	}

	fmt.Fprintln(w, "\nLab 4 demo finished successfully.")
	return nil
}

// execCommand returns a command factory that starts the current executable as
// one Diffie-Hellman process. The children inherit the standard streams that
// the parent connects; the role is passed through RoleEnv.
func execCommand(executable string) func(role string, stdin io.Reader, stdout, log io.Writer) *exec.Cmd {
	return func(role string, stdin io.Reader, stdout, log io.Writer) *exec.Cmd {
		command := exec.Command(executable)
		command.Env = append(os.Environ(), RoleEnv+"="+role)
		command.Stdin = stdin
		command.Stdout = stdout
		command.Stderr = log
		return command
	}
}
