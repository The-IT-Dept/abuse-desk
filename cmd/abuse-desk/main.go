// Command abuse-desk is a single-binary abuse-report processor and staff
// portal. Subcommands:
//
//	abuse-desk serve              run the portal + API (HTTP)
//	abuse-desk ingest <path>      process a .eml file or directory
//	abuse-desk tickets            list recent tickets (debug)
//	abuse-desk version            print version
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/The-IT-Dept/abuse-desk/internal/config"
	"github.com/The-IT-Dept/abuse-desk/internal/ingest/eml"
	"github.com/The-IT-Dept/abuse-desk/internal/parse"
	"github.com/The-IT-Dept/abuse-desk/internal/parse/arf"
	"github.com/The-IT-Dept/abuse-desk/internal/pipeline"
	"github.com/The-IT-Dept/abuse-desk/internal/store"
	"github.com/The-IT-Dept/abuse-desk/internal/store/sqlite"
	"github.com/The-IT-Dept/abuse-desk/internal/web"
)

// version is set via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cfg := config.Load()
	ctx := context.Background()

	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Println("abuse-desk", version)
	case "ingest":
		mustArgs(2, "ingest <path>")
		runIngest(ctx, cfg, os.Args[2])
	case "tickets":
		runTickets(ctx, cfg)
	case "serve":
		runServe(ctx, cfg)
	default:
		usage()
		os.Exit(2)
	}
}

// registry builds the parser registry. New parsers are registered here.
func registry() *parse.Registry {
	r := parse.NewRegistry()
	r.Register(arf.New())
	return r
}

func openStore(cfg *config.Config) store.Store {
	st, err := sqlite.Open(cfg.DBPath)
	if err != nil {
		fatal("open database: %v", err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		fatal("migrate: %v", err)
	}
	return st
}

func runIngest(ctx context.Context, cfg *config.Config, path string) {
	st := openStore(cfg)
	defer st.Close()
	proc := &pipeline.Processor{Store: st, Registry: registry(), StorageDir: cfg.StorageDir}
	res, err := eml.Ingest(ctx, proc, path)
	if err != nil {
		fatal("ingest: %v", err)
	}
	fmt.Printf("ingested: processed=%d failed=%d\n", res.Processed, res.Failed)
}

func runTickets(ctx context.Context, cfg *config.Config) {
	st := openStore(cfg)
	defer st.Close()
	tickets, err := st.ListTickets(ctx, store.TicketFilter{Limit: 50})
	if err != nil {
		fatal("list tickets: %v", err)
	}
	if len(tickets) == 0 {
		fmt.Println("no tickets")
		return
	}
	for _, t := range tickets {
		id := t.IP
		if id == "" {
			id = t.Domain
		}
		fmt.Printf("#%-5d %-10s %-13s %-9s events=%-4d last=%s\n",
			t.ID, t.Class, id, t.Status, t.EventCount, t.LastSeen.Format(time.RFC3339))
	}
}

func runServe(ctx context.Context, cfg *config.Config) {
	if err := cfg.ValidateForServe(); err != nil {
		fatal("%v", err)
	}
	st := openStore(cfg)
	defer st.Close()
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           web.New(cfg, st).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	fmt.Printf("abuse-desk %s listening on %s (base %s)\n", version, cfg.ListenAddr, cfg.BaseURL)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fatal("serve: %v", err)
	}
	_ = ctx
}

func mustArgs(n int, how string) {
	if len(os.Args) <= n {
		fatal("usage: abuse-desk %s", how)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `abuse-desk — standards-based abuse-report processing

usage:
  abuse-desk serve            run the staff portal (HTTP)
  abuse-desk ingest <path>    process a .eml file or directory of them
  abuse-desk tickets          list recent tickets
  abuse-desk version          print version
`)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
