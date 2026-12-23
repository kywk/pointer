package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"pointer/server/internal/platform"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: pointer all|api|worker")
	}
	mode := os.Args[1]
	if mode != "all" && mode != "api" && mode != "worker" {
		return errors.New("invalid mode")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	db, err := pgxpool.New(ctx, "connect_timeout=3")
	if err != nil {
		return errors.New("invalid database configuration")
	}
	defer db.Close()
	var wg sync.WaitGroup
	if mode != "api" {
		wg.Go(func() { platform.Work(ctx, db, version) })
	}
	var serveErr error
	if mode != "worker" {
		srv := &http.Server{Addr: ":8080", Handler: platform.Routes(db, version), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
		wg.Go(func() {
			log.Printf("api started version=%s", version)
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				serveErr = errors.New("api listener failed")
				cancel()
			}
		})
		<-ctx.Done()
		stop, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if srv.Shutdown(stop) != nil {
			srv.Close()
		}
		log.Print("api stopped")
	}
	wg.Wait()
	return serveErr
}
