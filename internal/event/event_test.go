package event_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/andriguez/aeon/internal/event"
)

func validEvent() event.Event {
	return event.Event{
		ID:       "01JEXAMPLE0000000000000000",
		Kind:     event.KindHTTP,
		Time:     time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		Source:   "test-source",
		Sensor:   "Caddy",
		ClientIP: "203.0.113.7",
		HTTP: &event.HTTP{
			Method:    "GET",
			Host:      "example.com",
			Path:      "/.env",
			Status:    404,
			UserAgent: "curl/8.5.0",
		},
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(e *event.Event)
		wantErr error
	}{
		{"valid event", func(e *event.Event) {}, nil},
		{"valid ipv6", func(e *event.Event) { e.ClientIP = "2001:db8::1" }, nil},

		{"missing id", func(e *event.Event) { e.ID = "" }, event.ErrMissingID},
		{"missing kind", func(e *event.Event) { e.Kind = ""; e.HTTP = nil }, event.ErrMissingKind},
		{"unknown kind", func(e *event.Event) { e.Kind = "smtp"; e.HTTP = nil }, event.ErrUnknownKind},
		{"zero time", func(e *event.Event) { e.Time = time.Time{} }, event.ErrMissingTime},
		{"missing source", func(e *event.Event) { e.Source = "" }, event.ErrEmptyEventSource},
		{"missing sensor", func(e *event.Event) { e.Sensor = "" }, event.ErrEmptyEventSensor},

		{"missing client ip", func(e *event.Event) { e.ClientIP = "" }, event.ErrInvalidClientIP},
		{"garbage client ip", func(e *event.Event) { e.ClientIP = "not-an-ip" }, event.ErrInvalidClientIP},
		{"sender sets actor hash", func(e *event.Event) { e.ActorHash = "abc" }, event.ErrActorHashSet},

		{"http kind without payload", func(e *event.Event) { e.HTTP = nil }, event.ErrMissingHTTP},
		{"payload without http kind", func(e *event.Event) { e.Kind = "" }, event.ErrUnexpectedHTTP},
		{"missing method", func(e *event.Event) { e.HTTP.Method = "" }, event.ErrMissingMethod},
		{"status too low", func(e *event.Event) { e.HTTP.Status = 0 }, event.ErrInvalidStatusCode},
		{"status too high", func(e *event.Event) { e.HTTP.Status = 600 }, event.ErrInvalidStatusCode},
		{"user agent too long", func(e *event.Event) {
			e.HTTP.UserAgent = strings.Repeat("A", event.MaxUserAgentLength+1)
		}, event.ErrFieldTooLong},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := validEvent()
			tt.modify(&e)

			err := e.Validate()

			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("expected valid, got error: %v", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("expected %v, got: %v", tt.wantErr, err)
			}
		})
	}
}

func TestValidateReportsAllErrors(t *testing.T) {
	e := validEvent()
	e.ID = ""
	e.Source = ""

	err := e.Validate()

	for _, want := range []error{event.ErrMissingID, event.ErrEmptyEventSource} {
		if !errors.Is(err, want) {
			t.Errorf("expected %v in %v", want, err)
		}
	}
}
