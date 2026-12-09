package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/andriguez/aeon/internal/parsers/caddy"
)

func main() {
	input := flag.String("input", "", "path to a Caddy JSON access log")
	stdout := flag.Bool("stdout", false, "print events as JSON lines instead of sending them")
	source := flag.String("source", "", "log source of events")
	flag.Parse()

	if *input == "" {
		fmt.Fprintln(os.Stderr, "usage: aeong-agent --input <file> --stdout")
		os.Exit(2)
	}

	if !*stdout {
		fmt.Fprintln(os.Stderr, "must use --stdout for v0.1")
		os.Exit(2)
	}

	if *source == "" {
		fmt.Fprintln(os.Stderr, "log source should is required")
		os.Exit(2)
	}

	if err := run(*input, os.Stdout, *source); err != nil {
		slog.Error("agent stopped", "err", err)
		os.Exit(1)
	}
}

func run(path string, out io.Writer, logSource string) error {
	f, err := os.Open(path) // #nosec G304 -- operator controlled path (no path traversal danger)
	if err != nil {
		return fmt.Errorf("open log: %w", err)
	}

	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	enc := json.NewEncoder(out)
	var parsed, skipped, malformed int

	for lineN := 1; sc.Scan(); lineN++ {
		ev, err := caddy.Parse(sc.Bytes())

		switch {
		case errors.Is(err, caddy.ErrNotAccessLog):
			skipped++
			continue
		case err != nil:
			malformed++
			slog.Warn("skipping malformed line", "line", lineN, "err", err)
			continue
		}

		ev.Source = logSource

		if err := enc.Encode(ev); err != nil {
			return fmt.Errorf("write event: %w", err)
		}
		parsed++
	}

	if err := sc.Err(); err != nil {
		return fmt.Errorf("read log: %w", err)
	}

	slog.Info("done", "parsed", parsed, "skipped", skipped, "malformed", malformed)
	return nil
}
