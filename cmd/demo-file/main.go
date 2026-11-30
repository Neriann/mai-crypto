package main

import (
	"crypto/internal/cipherctx"
	"crypto/internal/rijndael"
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

	// AES: key 16 byte
	key := []byte("1234567890123456")

	// CTR: IV size 16 byte
	iv := []byte("abcdefghijklmnop")
	
	rijndael, err := rijndael.New(rijndael.BlockSize128, rijndael.KeySize128, rijndael.AESModulus)
	if err != nil {
		panic(err)
	}

	ctx, err := cipherctx.NewCipherContext(
		key,
		rijndael,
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
