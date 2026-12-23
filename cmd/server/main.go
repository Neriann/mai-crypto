package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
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
	publicationTimeout := flag.Duration("publication-timeout", filestore.DefaultPublicationTimeout, "time to wait for download publication confirmation")
	logLevel := flag.String("log-level", "INFO", "minimum server log level: DEBUG, INFO, WARN or ERROR")
	database := filestore.DefaultDatabaseConfig(os.Getenv("DATABASE_URL"))
	flag.IntVar(&database.MaxOpenConns, "db-max-open", database.MaxOpenConns, "maximum open query connections")
	flag.IntVar(&database.MaxIdleConns, "db-max-idle", database.MaxIdleConns, "maximum idle query connections")
	flag.DurationVar(&database.ConnMaxLifetime, "db-conn-lifetime", database.ConnMaxLifetime, "maximum database connection lifetime")
	flag.DurationVar(&database.ConnMaxIdleTime, "db-conn-idle-time", database.ConnMaxIdleTime, "maximum database connection idle time")
	flag.Parse()
	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		log.Fatal(err)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	if *publicationTimeout <= 0 {
		log.Fatal("-publication-timeout must be positive")
	}
	if *timeout <= 0 {
		log.Fatal("-shutdown-timeout must be positive")
	}
	if (*cert == "") != (*key == "") {
		log.Fatal("provide both -tls-cert and -tls-key")
	}
	store, err := filestore.Open(context.Background(), *directory, *publicationTimeout, database)
	if err != nil {
		slog.Error("server startup failed", filestore.LogErrorAttrs(err)...)
		os.Exit(1)
	}
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	server := &http.Server{
		Addr: *address, Handler: fileserver.New(store),
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second,
		ReadTimeout: 30 * time.Minute, WriteTimeout: 31 * time.Minute,
	}
	slog.Info("server starting", "address", *address)
	served := make(chan error, 1)
	go func() {
		if *cert != "" {
			served <- server.ListenAndServeTLS(*cert, *key)
		} else {
			served <- server.ListenAndServe()
		}
	}()
	watchDone := make(chan struct{})
	go func() {
		select {
		case <-store.DatabaseOwnershipLost():
			slog.Error("PostgreSQL ownership session lost")
			server.Close()
		case <-watchDone:
		}
	}()
	err = waitForShutdown(server, store.Drain, served, signals, *timeout)
	close(watchDone)
	signal.Stop(signals)
	if err = errors.Join(err, store.Close()); err != nil {
		slog.Error("server stopped with an error", filestore.LogErrorAttrs(err)...)
		os.Exit(1)
	}
	slog.Info("server stopped")
}

func waitForShutdown(server *http.Server, drain func(context.Context) error, served <-chan error, signals <-chan os.Signal, timeout time.Duration) error {
	select {
	case err := <-served:
		return err
	case sig := <-signals:
		slog.Info("server draining", "signal", sig.String(), "timeout", timeout)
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
		slog.Warn("forcing shutdown", filestore.LogErrorAttrs(err)...)
		err = errors.Join(err, server.Close())
	}
	if serveErr := <-served; !errors.Is(serveErr, http.ErrServerClosed) {
		return errors.Join(err, serveErr)
	}
	return err
}
