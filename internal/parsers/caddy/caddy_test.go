package caddy_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/andriguez/aeon/internal/event"
	"github.com/andriguez/aeon/internal/parsers/caddy"
)

const validLine = `{"level":"info","ts":1796299200.5,"logger":"http.log.access.log0","msg":"handled request","request":
{"remote_addr":"127.0.0.1", "remote_port":12345, "client_ip": "127.0.0.1", "proto":"HTTP/1.1","method":"GET","host":"example.com","uri":"/.env?debug=1",headers":
{"user_agent":"curl/8.5.0"}, "Accept":["*/*"], "status":404,"size":19,"bytes_read":0,"duration":0.0123}}`

func TestValidLine(t *testing.T) {
	ev, err := caddy.Parse([]byte(validLine))
	if err != nil {
		t.Fatalf("Unexpected error = %v", err)
	}

	wantTime := time.Date(2026, 12, 3, 12, 0, 0, 500_000_000, time.UTC)
	if !ev.Time.Equal(wantTime) {
		t.Errorf("Expected time %v, got %v", wantTime, ev.Time)
	}

	checks := []struct {
		field     string
		got, want any
	}{
		{"kind", ev.Kind, event.KindHTTP},
		{"sensor", ev.Sensor, caddy.Sensor},
		{"client_ip", ev.ClientIP, "127.0.0.1"},
		{"method", ev.HTTP.Method, "GET"},
		{"host", ev.HTTP.Host, "example.com"},
		{"path", ev.HTTP.Path, "/.env"},
		{"query", ev.HTTP.Query, "debug=1"},
		{"raw path", ev.HTTP.RawPath, "/.env"},
		{"raw query", ev.HTTP.RawQuery, "debug=1"},
		{"status", ev.HTTP.Status, 404},
		{"user_agent", ev.HTTP.UserAgent, "curl/8.5.0"},
		{"bytes_out", ev.HTTP.BytesOut, int64(19)},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("Expected %s %v, got %v", c.field, c.want, c.got)
		}
	}

	ev.ID, ev.Source = "test-id", "test-source"
	if err := ev.Validate(); err != nil {
		t.Errorf("Parser event does not validate: %v", err)
	}
}

func TestParseFailure(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		wantErr error
		check   func(*event.Event) string
	}{
		{
			name: "missing user agent still passes",
			line: strings.Replace(validLine, `"user_agent":"curl/8.5.0"`, "", 1),
			check: func(ev *event.Event) string {
				if ev.HTTP.UserAgent != "" {
					return "Expected empty user agent"
				}
				return ""
			},
		},
		{
			name: "no query string still passes",
			line: strings.Replace(validLine, "/.env?debug=1", "/.env", 1),
			check: func(ev *event.Event) string {
				if ev.HTTP.Query != "" {
					return "Expected empty query string"
				}
				return ""
			},
		},
		{
			name: "falls back to remote_ip if client_ip is missing",
			line: strings.Replace(validLine, `"client_ip": "127.0.0.1"`, "", 1),
			check: func(ev *event.Event) string {
				if ev.ClientIP != "127.0.0.1" {
					return "Expected client IP to fall back to remote IP"
				}
				return ""
			},
		},
		{
			name: "oversized user agent is truncated, not rejected",
			line: strings.Replace(validLine, "curl/8.5.0", strings.Repeat("a", 101), 1),
			check: func(ev *event.Event) string {
				if len(ev.HTTP.UserAgent) != event.MaxUserAgentLength {
					return "Expected user agent to be truncated"
				}
				return ""
			},
		},
		{name: "invalid json", line: "this is not json", wantErr: caddy.ErrMalformedLine},
		{name: "truncated line", line: validLine[:40], wantErr: caddy.ErrMalformedLine},
		{name: "empty line", line: "", wantErr: caddy.ErrMalformedLine},
		{
			name:    "missing method",
			line:    strings.Replace(validLine, `"method":"GET"`, "", 1),
			wantErr: caddy.ErrMissingMethod,
		},
		{
			name:    "missing status",
			line:    strings.Replace(validLine, `"status":404`, "", 1),
			wantErr: caddy.ErrMalformedLine,
		},
		{
			name:    "non-access log line is ignored",
			line:    `{"level":"info","ts":1796299200.5,"logger":"http.log.error.log0","msg":"some error message"}`,
			wantErr: caddy.ErrNotAccessLog,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := caddy.Parse([]byte(tt.line))

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Expected error %v, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}
			if tt.check != nil {
				if problem := tt.check(ev); problem != "" {
					t.Errorf(problem)
				}
			}
		})
	}
}
