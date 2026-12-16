package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"exposure/internal/httpapi"
	"exposure/internal/store"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dataDir := os.Getenv("EXPOSURE_DATA_DIR")
	if dataDir == "" {
		dataDir = "/data"
	}

	eng, err := store.NewEngine(dataDir)
	if err != nil {
		log.Fatalf("failed to initialize engine from %s: %v", dataDir, err)
	}
	defer func() {
		_ = eng.Close()
	}()

	srv := &http.Server{
		Addr:              "0.0.0.0:" + port,
		Handler:           httpapi.NewServer(eng),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("exposure stage-1 listening on 0.0.0.0:%s (data=%s)", port, dataDir)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("server error: %v", err)
		}
	case sig := <-sigCh:
		log.Printf("received signal %v, shutting down", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}
