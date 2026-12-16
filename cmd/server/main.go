package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"coursework/internal/fileserver"
	"coursework/internal/filestore"
)

func main() {
	address := flag.String("addr", "127.0.0.1:8080", "HTTP listen address")
	directory := flag.String("data", "data", "server data directory")
	cert := flag.String("tls-cert", "", "TLS certificate")
	key := flag.String("tls-key", "", "TLS private key")
	flag.Parse()
	if (*cert == "") != (*key == "") {
		log.Fatal("provide both -tls-cert and -tls-key")
	}
	store, err := filestore.Open(*directory)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()
	server := &http.Server{
		Addr: *address, Handler: fileserver.New(store),
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second,
		// No total body deadline: large transfers may take arbitrarily long.
	}
	log.Printf("listening on %s", *address)
	if *cert != "" {
		err = server.ListenAndServeTLS(*cert, *key)
	} else {
		err = server.ListenAndServe()
	}
	log.Fatal(err)
}
