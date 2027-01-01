// Command artex-tour is an interactive, zero-dependency discovery component
// that walks through ARTEX's codebase features from simple pure-Go building
// blocks to multi-agent orchestration, running safe offline, tempdir, and
// loopback-only demos at every stage.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed static/*
var staticFS embed.FS

const (
	loopbackHost = "127.0.0.1"
	maxBodyBytes = 8 << 10
	cspHeader    = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)

func main() {
	args := os.Args[1:]
	mode := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode = args[0]
		args = args[1:]
	}

	switch mode {
	case "serve":
		if err := runServe(args); err != nil {
			fmt.Fprintf(os.Stderr, "artex-tour: %v\n", err)
			os.Exit(1)
		}
	case "list":
		printStageList()
	case "show":
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "usage: artex-tour show <stage-id>")
			os.Exit(2)
		}
		if err := printStageDetail(args[0]); err != nil {
			fmt.Fprintf(os.Stderr, "artex-tour: %v\n", err)
			os.Exit(1)
		}
	case "run":
		if len(args) < 1 || len(args) > 2 {
			fmt.Fprintln(os.Stderr, "usage: artex-tour run <stage-id|all> [custom-input]")
			os.Exit(2)
		}
		custom := ""
		if len(args) == 2 {
			custom = args[1]
		}
		if err := runCLI(args[0], custom); err != nil {
			fmt.Fprintf(os.Stderr, "artex-tour: %v\n", err)
			os.Exit(1)
		}
	case "map":
		printFeatureMap()
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"stages":      tourStages,
			"feature_map": codebaseFeatureMap,
		})
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", mode)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Print(`artex-tour — interactive safe discovery tour of ARTEX codebase features

Usage:
  artex-tour [serve] [--port 0] [--seconds 0]   Launch local loopback web UI (default)
  artex-tour list                               List all progressive tour stages
  artex-tour show <stage-id>                    Show summary, files, and safe-use guide
  artex-tour run <stage-id|all> [custom-input]  Run one or all safe offline demos
  artex-tour map                                Print the complete codebase feature map
  artex-tour json                               Emit stages and feature map as JSON
`)
}

func printStageList() {
	tier := 0
	for _, s := range tourStages {
		if s.Tier != tier {
			tier = s.Tier
			fmt.Printf("\nTier %d — %s\n", s.Tier, s.TierTitle)
		}
		fmt.Printf("  %2d. %-22s [%-8s] %s\n", s.Order, s.ID, s.Mode, s.Title)
	}
	fmt.Printf("\nRun any stage:  go run ./cmd/artex-tour run <stage-id>\n")
	fmt.Printf("Open web tour:  go run ./cmd/artex-tour serve\n")
}

func printStageDetail(id string) error {
	s, ok := findStage(id)
	if !ok {
		return fmt.Errorf("unknown stage %q (run 'artex-tour list')", id)
	}
	fmt.Printf("%d. %s (%s)\n", s.Order, s.Title, s.ID)
	fmt.Printf("Tier %d · %s · Mode: %s\n", s.Tier, s.TierTitle, s.Mode)
	fmt.Printf("Packages: %s\n\n%s\n\n", strings.Join(s.Packages, ", "), s.Summary)
	fmt.Println("What this stage demonstrates:")
	for _, item := range s.WhatItShows {
		fmt.Printf("  - %s\n", item)
	}
	fmt.Printf("\nSource files: %s\n", strings.Join(s.SourceFiles, ", "))
	fmt.Printf("Docs:         %s\n", strings.Join(s.Docs, ", "))
	fmt.Printf("\nSafe use in approved / controlled environments:\n")
	fmt.Printf("  Lab mode:      %s\n", s.SafeUse.LabMode)
	fmt.Printf("  Authorization: %s\n", s.SafeUse.Authorization)
	fmt.Println("  Controls:")
	for _, c := range s.SafeUse.Controls {
		fmt.Printf("    - %s\n", c)
	}
	fmt.Println("  Boundaries:")
	for _, b := range s.SafeUse.Boundaries {
		fmt.Printf("    - %s\n", b)
	}
	fmt.Printf("\nTry it: %s\n", s.ExampleCmd)
	return nil
}

func printFeatureMap() {
	cat := ""
	for _, area := range codebaseFeatureMap {
		if area.Category != cat {
			cat = area.Category
			fmt.Printf("\n=== %s ===\n", cat)
		}
		fmt.Printf("  • %s (%s)\n", area.Name, strings.Join(area.Paths, ", "))
		fmt.Printf("    %s\n", area.Description)
		fmt.Printf("    Needs: %s | Safe use: %s\n", area.Needs, area.SafetyNote)
		if area.TourStageID != "" {
			fmt.Printf("    Tour stage: %s\n", area.TourStageID)
		}
	}
}

func runCLI(target, custom string) error {
	if target == "all" {
		if custom != "" {
			return errors.New("custom input is only supported for a single stage")
		}
		for _, s := range tourStages {
			res, err := runStageDemo(s.ID, "")
			if err != nil {
				return fmt.Errorf("stage %s: %w", s.ID, err)
			}
			printDemoResult(res)
		}
		return nil
	}
	res, err := runStageDemo(target, custom)
	if err != nil {
		return err
	}
	printDemoResult(res)
	return nil
}

func printDemoResult(res DemoResult) {
	fmt.Printf("\n[%s] %s (%s, %dms)\n", res.StageID, res.Title, res.Mode, res.DurationMS)
	fmt.Printf("  %s\n", res.Summary)
	for _, c := range res.Checks {
		fmt.Printf("  [%-7s] %s: %s\n", strings.ToUpper(c.Status), c.Label, c.Detail)
	}
	fmt.Printf("  Safety: %s\n", res.SafetyNote)
}

func runServe(args []string) error {
	fsFlags := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fsFlags.Int("port", 0, "TCP port on 127.0.0.1 (0 picks a free port, or 1024-65535)")
	seconds := fsFlags.Int("seconds", 0, "optional auto-shutdown lifetime in seconds (0 = until Ctrl+C)")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if *port != 0 && (*port < 1024 || *port > 65535) {
		return fmt.Errorf("port must be 0 or 1024–65535, got %d", *port)
	}
	if *seconds < 0 || *seconds > 86400 {
		return fmt.Errorf("seconds must be 0–86400, got %d", *seconds)
	}

	ln, err := net.Listen("tcp4", net.JoinHostPort(loopbackHost, strconv.Itoa(*port)))
	if err != nil {
		return err
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	authority := net.JoinHostPort(loopbackHost, strconv.Itoa(actualPort))

	srv := &http.Server{
		Handler:           newTourHandler(authority),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *seconds > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(*seconds)*time.Second)
		defer cancel()
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Printf("ARTEX Discovery Tour running at http://%s/  (Ctrl+C to stop)\n", authority)
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func newTourHandler(allowedHost string) http.Handler {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/tour", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"stages":      tourStages,
			"feature_map": codebaseFeatureMap,
		})
	})
	mux.HandleFunc("POST /api/stages/{id}/run", func(w http.ResponseWriter, r *http.Request) {
		if !sameOriginAllowed(r, allowedHost) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request refused"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		var req struct {
			Input string `json:"input"`
		}
		if r.Body != nil && r.ContentLength != 0 {
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
				return
			}
		}
		id := r.PathValue("id")
		if _, ok := findStage(id); !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown stage"})
			return
		}
		res, err := runStageDemo(id, req.Input)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.Handle("GET /", fileServer)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", cspHeader)
		if r.Host != allowedHost {
			http.Error(w, "invalid Host header", http.StatusBadRequest)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func sameOriginAllowed(r *http.Request, allowedHost string) bool {
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+allowedHost {
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(payload)
}
