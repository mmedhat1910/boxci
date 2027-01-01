// boxci: self-hosted GitHub Actions runners + deploy tasks on boxes you own.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		killTasks()
		os.Exit(1)
	}()
	switch os.Args[1] {
	case "server":
		serverCmd(os.Args[2:])
	case "agent":
		fs := flag.NewFlagSet("agent", flag.ExitOnError)
		a := &Agent{}
		fs.StringVar(&a.Server, "server", "http://localhost:8080", "control plane URL")
		fs.StringVar(&a.Token, "token", os.Getenv("BOXCI_AGENT_TOKEN"), "agent-scope token")
		fs.IntVar(&a.Capacity, "capacity", 4, "max concurrent runners+tasks on this box")
		fs.StringVar(&a.CacheDir, "cache-dir", filepath.Join(home(), ".local/share/boxci/cache"), "shared cache dir mounted into runners")
		fs.Parse(os.Args[2:])
		if a.Token == "" {
			log.Fatal("--token (agent scope) required")
		}
		a.Server = strings.TrimRight(a.Server, "/")
		a.Run()
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: boxci server [flags] | boxci agent [flags]   (-h for flags)")
	os.Exit(2)
}

func home() string { h, _ := os.UserHomeDir(); return h }

func serverCmd(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	addr := fs.String("addr", ":8080", "listen address")
	base := fs.String("url", "http://localhost:8080", "public base URL (GitHub webhooks + app redirect)")
	data := fs.String("data", filepath.Join(home(), ".local/share/boxci"), "data dir (SQLite DB)")
	keyFile := fs.String("master-key", filepath.Join(home(), ".config/boxci/master.key"), "master key file (keep outside the data dir)")
	poll := fs.Duration("poll", 0, "poll GitHub for queued jobs every N (use when webhooks can't reach this box), e.g. 20s")
	noAgent := fs.Bool("no-agent", false, "don't run the built-in local agent")
	capacity := fs.Int("capacity", 4, "built-in agent capacity")
	tagPoll := fs.Duration("tag-poll", time.Minute, "how often to look for new tags in projects that build them automatically")
	buildCache := fs.String("build-cache", "20GB", "trim this box's Docker build cache to this size before each release build (\"\" = never)")
	fs.Parse(args)

	// Scripts change directory, so paths handed to them must be absolute.
	if abs, err := filepath.Abs(*data); err == nil {
		*data = abs
	}
	tmp := filepath.Join(*data, "tmp")
	os.RemoveAll(tmp) // a crash can leave run files (including keys) behind
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		log.Fatal(err)
	}
	db, err := openDB(filepath.Join(*data, "boxci.db"))
	if err != nil {
		log.Fatal(err)
	}
	box, err := newBox(FileKeyProvider{*keyFile})
	if err != nil {
		log.Fatal(err)
	}
	s := &Server{db: db, box: box, baseURL: strings.TrimRight(*base, "/"), noAgent: *noAgent, buildCache: *buildCache, tmpDir: tmp}

	// First start: mint an admin token and show it once.
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM tokens WHERE scope='admin'`).Scan(&n)
	if n == 0 {
		tok, _ := s.insertToken("initial-admin", "admin")
		fmt.Printf("\n  boxci admin token (shown once, log in to the dashboard with it):\n  %s\n\n", tok)
	}

	if *poll > 0 {
		go s.poll(*poll)
	}
	if *tagPoll > 0 {
		go s.watchTags(*tagPoll)
	}
	// Work the previous built-in agent held died with it.
	db.Exec(`UPDATE runs SET status='failed', log=log||'boxci: agent restarted'||char(10), finished=? WHERE status='running'
		AND id IN (SELECT ref FROM work WHERE status='claimed' AND agent='builtin-agent')`, now())
	db.Exec(`UPDATE work SET status='lost' WHERE status='claimed' AND agent='builtin-agent'`)
	if !*noAgent {
		// The built-in agent still talks to the control plane over HTTP, exactly
		// like a remote one. Its token is per-process and never persisted.
		db.Exec(`DELETE FROM tokens WHERE name='builtin-agent'`)
		tok, _ := s.insertToken(builtinAgent, "agent")
		local := "http://127.0.0.1" + (*addr)[strings.LastIndex(*addr, ":"):]
		go func() {
			time.Sleep(300 * time.Millisecond)
			(&Agent{Server: local, Token: tok, Capacity: *capacity, CacheDir: filepath.Join(*data, "cache"), TmpDir: tmp}).Run()
		}()
	}

	log.Printf("boxci control plane on %s (dashboard %s)", *addr, s.baseURL)
	log.Fatal(http.ListenAndServe(*addr, s.routes()))
}
