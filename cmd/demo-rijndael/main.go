package main

import (
	"crypto/internal/rijndaeldemo"
	"log"
)

func main() {
	if err := rijndaeldemo.Run(); err != nil {
		log.Fatal(err)
	}
}
