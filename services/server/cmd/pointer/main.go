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
	"pointer/server/internal/ai"
	"pointer/server/internal/alerts"
	"pointer/server/internal/deployment"
	"pointer/server/internal/exposure"
	"pointer/server/internal/identity"
	"pointer/server/internal/intelligence"
	"pointer/server/internal/inventory"
	"pointer/server/internal/matching"
	"pointer/server/internal/notification"
	"pointer/server/internal/overview"
	"pointer/server/internal/platform"
	"pointer/server/internal/watch"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return errors.New("usage: pointer all|api|worker|bootstrap")
	}
	mode := os.Args[1]
	if mode != "all" && mode != "api" && mode != "worker" && mode != "bootstrap" {
		return errors.New("invalid mode")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	db, err := pgxpool.New(ctx, "connect_timeout=3")
	if err != nil {
		return errors.New("invalid database configuration")
	}
	defer db.Close()
	auth, err := identity.New(db)
	if err != nil {
		return err
	}
	if mode == "bootstrap" {
		if err := auth.Bootstrap(ctx, os.Stdin); err != nil {
			return errors.New("bootstrap failed: check enrollment, migration and existing accounts")
		}
		return nil
	}
	collector, err := intelligence.New(db)
	if err != nil {
		return err
	}
	bundles, err := intelligence.BundleLimit()
	if err != nil {
		return err
	}
	limit, err := inventory.Limit()
	if err != nil {
		return err
	}
	sender, err := notification.NewSender(db, auth)
	if err != nil {
		return err
	}
	assistant, err := ai.New(db, auth)
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	if mode != "api" {
		wg.Go(func() { platform.Work(ctx, db, version) })
		wg.Go(func() { collector.Schedule(ctx) })
		wg.Go(func() { alerts.Schedule(ctx, db) })
		wg.Go(func() { notification.Schedule(ctx, db) })
		wg.Go(func() { notification.FollowAll(ctx, db) })
		wg.Go(func() { sender.Consume(ctx) })
		download := platform.Lane{"source.sync": collector.Sync}
		// A first load of CVE List or NVD takes long. Four lanes let KEV and
		// the feeds continue beside it.
		wg.Go(func() { platform.Consume(ctx, db, download, download, download, download) })
		wg.Go(func() { platform.Consume(ctx, db, platform.Lane{"bundle.import": intelligence.Import}) })
		// Company data has its own lanes, which no public source can delay.
		match := platform.Lane{"match": matching.Match}
		wg.Go(func() { platform.Consume(ctx, db, platform.Lane{"sbom.import": inventory.Import}, match, match) })
		// A slow or silent model holds up nobody but itself.
		write := platform.Lane{"ai.digest": assistant.Digest}
		wg.Go(func() { platform.Consume(ctx, db, write, write) })
		wg.Go(func() { assistant.Schedule(ctx) })
	}
	var serveErr error
	if mode != "worker" {
		mux := platform.Routes(db, version)
		auth.Register(mux)
		intelligence.Register(mux, auth)
		intelligence.RegisterImports(mux, auth, bundles)
		inventory.Register(mux, auth, limit)
		matching.Register(mux, auth)
		deployment.Register(mux, auth, deployment.Production())
		alerts.Register(mux, auth)
		notification.Register(mux, auth)
		watch.Register(mux, auth)
		overview.Register(mux, auth)
		exposure.Register(mux, auth)
		assistant.Register(mux)
		srv := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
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
