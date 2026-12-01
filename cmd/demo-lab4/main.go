// Command demo-lab4 runs the demonstration of lab 4: every primitive root of
// unity modulo n for n <= 10^5 and the Diffie-Hellman key agreement between two
// processes.
//
// The command re-executes itself to start the two Diffie-Hellman processes; the
// role of a child is passed in the LAB4_DEMO_ROLE environment variable, so the
// parent and the children share one binary.
package main

import (
	"flag"
	"log"
	"os"

	"crypto/internal/lab4demo"
)

func main() {
	rootsLimit := flag.Int64("roots-limit", lab4demo.DefaultRootsLimit,
		"largest modulus of the primitive-roots-of-unity demonstration")
	flag.Parse()

	if role := os.Getenv(lab4demo.RoleEnv); role != "" {
		if err := lab4demo.RunChild(role, os.Stdin, os.Stdout, os.Stderr); err != nil {
			log.Fatal(err)
		}
		return
	}

	if err := lab4demo.Run(os.Stdout, *rootsLimit); err != nil {
		log.Fatal(err)
	}
}
