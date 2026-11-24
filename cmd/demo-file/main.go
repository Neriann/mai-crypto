package main

import (
	"crypto/internal/cipherctx"
	"crypto/internal/des"
	"crypto/internal/modes"
	"crypto/internal/padding"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 4 {
		fmt.Println("Usage: go run ./cmd/file-demo encrypt|decrypt input output")
		os.Exit(1)
	}

	action := os.Args[1]
	input := os.Args[2]
	output := os.Args[3]

	// DES: key 8 byte
	key := []byte("12345678")

	// CTR: IV size 8 byte
	iv := []byte("abcdefgh")

	ctx, err := cipherctx.NewCipherContext(
		key,
		des.New(),
		modes.CTR,
		padding.Zeros,
		iv,
	)
	if err != nil {
		panic(err)
	}

	switch action {
	case "encrypt":
		err = ctx.EncryptFile(input, output)
	case "decrypt":
		err = ctx.DecryptFile(input, output)
	default:
		fmt.Println("Unknown action:", action)
		os.Exit(1)
	}

	if err != nil {
		panic(err)
	}

	fmt.Println("Success:", output)
}
