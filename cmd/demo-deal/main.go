package main

import (
	"crypto/internal/cipher"
	"crypto/internal/deal"
	"crypto/internal/demo"
	"log"
)

func main() {
	err := demo.Run(
		"DEAL",
		func() cipher.BlockCipher { return deal.New() },
		[]int{deal.KeySize128, deal.KeySize192, deal.KeySize256},
		deal.BlockSize,
		16*1024,
	)
	if err != nil {
		log.Fatal(err)
	}
}
