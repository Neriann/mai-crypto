package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"coursework/internal/fileserver"
	"coursework/internal/filestore"
)

func main() {
	address := flag.String("addr", "127.0.0.1:8080", "HTTP listen address")
	directory := flag.String("data", "data", "server data directory")
	cert := flag.String("tls-cert", "", "TLS certificate")
	key := flag.String("tls-key", "", "TLS private key")
	timeout := flag.Duration("shutdown-timeout", 30*time.Second, "maximum wait for pending transfers and active HTTP requests on shutdown")
	flag.Parse()
	if *timeout <= 0 {
		log.Fatal("-shutdown-timeout must be positive")
	}
	if (*cert == "") != (*key == "") {
		log.Fatal("provide both -tls-cert and -tls-key")
	}
	store, err := filestore.Open(*directory)
	if err != nil {
		log.Fatal(err)
	}
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	server := &http.Server{
		Addr: *address, Handler: fileserver.New(store),
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second,
		ReadTimeout: 30 * time.Minute, WriteTimeout: 31 * time.Minute,
	}
	log.Printf("listening on %s", *address)
	served := make(chan error, 1)
	go func() {
		if *cert != "" {
			served <- server.ListenAndServeTLS(*cert, *key)
		} else {
			served <- server.ListenAndServe()
		}
	}()
	err = waitForShutdown(server, store.Drain, served, signals, *timeout)
	signal.Stop(signals)
	if err = errors.Join(err, store.Close()); err != nil {
		log.Fatal(err)
	}
}

func waitForShutdown(server *http.Server, drain func(context.Context) error, served <-chan error, signals <-chan os.Signal, timeout time.Duration) error {
	select {
	case err := <-served:
		return err
	case sig := <-signals:
		log.Printf("received %s, waiting up to %s for pending transfers and active requests", sig, timeout)
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	drained := make(chan error, 1)
	go func() {
		if err := drain(ctx); err != nil {
			drained <- err
			return
		}
		drained <- server.Shutdown(ctx)
	}()
	var err error
	select {
	case err = <-drained:
	case <-ctx.Done():
		err = ctx.Err()
	case sig := <-signals:
		cancel()
		err = fmt.Errorf("received second signal (%s)", sig)
	}
	if err != nil {
		log.Printf("forcing shutdown: %v", err)
		err = errors.Join(err, server.Close())
	}
	if serveErr := <-served; !errors.Is(serveErr, http.ErrServerClosed) {
		return errors.Join(err, serveErr)
	}
	return err
}
