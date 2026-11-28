package main

import (
	"crypto_lab2/internal/demo"
	"fmt"
	"os"
)

func main() {
	if err := demo.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		os.Exit(1)
	}
}
