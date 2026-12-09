package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"testing"

	"github.com/andriguez/aeon/internal/event"
)

func TestRunSampleLog(t *testing.T) {
	var out bytes.Buffer

	if err := run("../../sample/caddy.json", &out, "portfolio"); err != nil {
		t.Fatalf("run: %v", err)
	}

	var events []event.Event
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		var ev event.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("output line is not a valid event: %v", err)
		}
		events = append(events, ev)
	}

	if len(events) != 6 {
		t.Fatalf("go %d events, expected 6", len(events))
	}

	if got := events[2].HTTP.Path; got != "/.env" {
		t.Errorf("third event path = %q, expected /.env", got)
	}

	if got := events[5].ClientIP; got != "2001:db8::7" {
		t.Errorf("last event client ip = %q, expected 2001:db8::7", got)
	}
}

func TestRunMissingFile(t *testing.T) {
	var out bytes.Buffer
	if err := run("fake.json", &out, "portfolio"); err == nil {
		t.Fatalf("expected an error for a missing file")
	}
}
