package main

import (
	"crypto/internal/cipher"
	"crypto/internal/demo"
	"crypto/internal/des"
	"log"
)

func main() {
	err := demo.Run(
		"DES",
		func() cipher.BlockCipher { return des.New() },
		[]int{des.KeySize},
		des.BlockSize,
		64*1024,
	)
	if err != nil {
		log.Fatal(err)
	}
}
