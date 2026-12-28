package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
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
	"pointer/server/internal/reachability"
	"pointer/server/internal/recovery"
	"pointer/server/internal/report"
	"pointer/server/internal/retention"
	"pointer/server/internal/surface"
	"pointer/server/internal/watch"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	const usage = "usage: pointer all|api|worker|bootstrap|reset-account|health|recover [--stopped-at TIME]"
	if len(os.Args) < 2 {
		return errors.New(usage)
	}
	mode := os.Args[1]
	// The image has no shell, so the program probes itself. A worker serves
	// no HTTP and must not be given this check.
	if mode == "health" && len(os.Args) == 2 {
		return alive("http://127.0.0.1:8080/health/live")
	}
	if !slices.Contains([]string{"all", "api", "worker", "bootstrap", "reset-account", "recover"}, mode) || mode != "recover" && len(os.Args) != 2 {
		return errors.New(usage)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	config, err := pgxpool.ParseConfig("connect_timeout=3")
	if err != nil {
		return errors.New("invalid database configuration")
	}
	// Size the pool for concurrent API requests plus background worker lanes.
	if config.MaxConns < 32 {
		config.MaxConns = max(32, int32(runtime.NumCPU()*4))
	}
	config.MinConns = 4
	config.MaxConnLifetime = 30 * time.Minute
	config.MaxConnIdleTime = 5 * time.Minute
	// The queries are short. Compiling them would take longer than running them.
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET jit=off")
		return err
	}
	db, err := pgxpool.NewWithConfig(ctx, config)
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
	if mode == "reset-account" {
		// The cause may carry input, so only a known code is shown.
		if err := auth.Rescue(ctx, os.Stdin); err != nil {
			if p, ok := errors.AsType[identity.Problem](err); ok {
				return errors.New("reset-account failed: " + p.Code)
			}
			return errors.New("reset-account failed: check database and migration")
		}
		return nil
	}
	if mode == "recover" {
		return restored(ctx, db, auth, os.Args[2:])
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
	surfaces := surface.New(db, assistant)
	reach, err := reachability.New(db, auth)
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	work := func() {
		// Nothing is sent before a restored copy was recognized.
		if recovery.Guard(ctx, db) != nil {
			return
		}
		wg.Go(func() { collector.Schedule(ctx) })
		wg.Go(func() { alerts.Schedule(ctx, db) })
		wg.Go(func() { matching.Schedule(ctx, db) })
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
		surf := platform.Lane{"ai.surface": surfaces.Extract}
		wg.Go(func() { platform.Consume(ctx, db, surf, surf) })
		wg.Go(func() { surfaces.Schedule(ctx) })
		wg.Go(func() { reach.Schedule(ctx) })
		wg.Go(func() { retention.Schedule(ctx, db) })
		// Neither of these is urgent, so they share a lane.
		wg.Go(func() {
			platform.Consume(ctx, db, platform.Lane{"retention.clean": retention.Clean, "source.reparse": intelligence.Reparse})
		})
	}
	if mode != "api" {
		wg.Go(func() { platform.Work(ctx, db, version) })
		wg.Go(work)
	}
	var serveErr error
	if mode != "worker" {
		mux := platform.Routes(db, version)
		auth.Register(mux)
		identity.RegisterOrganization(mux, auth)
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
		report.Register(mux, auth)
		assistant.Register(mux)
		surface.Register(mux, auth)
		reach.Register(mux)
		retention.Register(mux, auth)
		recovery.Register(mux, auth)
		notification.RegisterRecovery(mux, auth)
		srv := &http.Server{Addr: ":8080", Handler: platform.Observe(mux), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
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

func alive(url string) error {
	res, err := (&http.Client{Timeout: 3 * time.Second}).Get(url)
	if err != nil {
		return errors.New("not live")
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New("not live")
	}
	return nil
}

// restored prepares a restored copy for service and prints what became of its
// deliveries.
func restored(ctx context.Context, db *pgxpool.Pool, auth *identity.Server, args []string) error {
	f := flag.NewFlagSet("recover", flag.ContinueOnError)
	at := f.String("stopped-at", "", "when the former service stopped, such as 2026-12-24T09:30:00+08:00")
	if err := f.Parse(args); err != nil || f.NArg() > 0 {
		return errors.New("invalid options")
	}
	var stopped *time.Time
	if *at != "" {
		t, err := time.Parse(time.RFC3339, *at)
		if err != nil {
			return errors.New("--stopped-at needs a time such as 2026-12-24T09:30:00+08:00")
		}
		stopped = &t
	}
	report, err := recovery.Recover(ctx, db, auth, stopped)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(report)
}
