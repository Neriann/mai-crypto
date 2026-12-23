package main

import (
	"context"
	"flag"
	"log"
	"os"

	"coursework/internal/filecli"
	"coursework/internal/fileclient"
)

func main() {
	address := flag.String("server", "http://127.0.0.1:8080", "server origin")
	state := flag.String("state", "", "private client state directory (overrides MAI_STATE)")
	flag.Parse()
	client, err := fileclient.NewWithState(*address, *state)
	if err != nil {
		log.Fatal(err)
	}
	if err := filecli.Run(context.Background(), client, os.Stdin, os.Stdout); err != nil {
		log.Fatal(err)
	}
}
