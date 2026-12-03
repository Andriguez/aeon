package event

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

type Kind string

const (
	KindHTTP Kind = "http"
)

var KnownEventKinds = map[Kind]bool{
	KindHTTP: true,
}

// Limits for event input validation
const (
	MaxHostLength      = 255
	MaxPathLength      = 8192
	MaxQueryLength     = 8192
	MaxUserAgentLength = 1024
	MaxIDLength        = 64
)

var (
	ErrMissingID         = errors.New("Event ID is missing")
	ErrMissingKind       = errors.New("Event kind is missing")
	ErrUnknownKind       = errors.New("Event kind is unknown")
	ErrMissingTime       = errors.New("Event time is missing")
	ErrEmptyEventSource  = errors.New("Event source cannot be empty")
	ErrEmptyEventSensor  = errors.New("Event sensor cannot be empty")
	ErrInvalidClientIP   = errors.New("Client IP is missing or not a valid IP address")
	ErrActorHashSet      = errors.New("actor_hash must not be set by the sender")
	ErrMissingHTTP       = errors.New("Kind is HTTP but HTTP data is missing")
	ErrUnexpectedHTTP    = errors.New("Kind is not HTTP but HTTP data is present")
	ErrInvalidStatusCode = errors.New("HTTP status code must be valid")
	ErrFieldTooLong      = errors.New("Field exceeds maximum allowed length")
	ErrMissingMethod     = errors.New("HTTP method is missing")
)

type HTTP struct {
	Method    string `json:"method"`
	Host      string `json:"host"`
	Status    int    `json:"status"`
	Query     string `json:"query,omitempty"`
	Path      string `json:"path"`
	RawQuery  string `json:"raw_query,omitempty"`
	RawPath   string `json:"raw_path"`
	UserAgent string `json:"user_agent"`
	BytesOut  int64  `json:"bytes_out"`
}

type Event struct {
	ID        string    `json:"id"`
	Kind      Kind      `json:"kind"`
	Time      time.Time `json:"time"`
	Source    string    `json:"source"`
	Sensor    string    `json:"sensor"`
	ClientIP  string    `json:"client_ip,omitempty"`  // only agent -> core
	ActorHash string    `json:"actor_hash,omitempty"` // hashed ClientIP (by the core before storage)
	HTTP      *HTTP     `json:"http,omitempty"`
}

func (e Event) Validate() error {
	var errs []error

	if e.ID == "" {
		errs = append(errs, ErrMissingID)
	}

	switch {
	case e.Kind == "":
		errs = append(errs, ErrMissingKind)
	case !KnownEventKinds[e.Kind]:
		errs = append(errs, fmt.Errorf("%w: %q", ErrUnknownKind, e.Kind))
	}

	if e.Time.IsZero() {
		errs = append(errs, ErrMissingTime)
	}

	if e.Source == "" {
		errs = append(errs, ErrEmptyEventSource)
	}

	if e.Sensor == "" {
		errs = append(errs, ErrEmptyEventSensor)
	}

	if _, err := netip.ParseAddr(e.ClientIP); err != nil {
		errs = append(errs, ErrInvalidClientIP)
	}

	if e.ActorHash != "" {
		errs = append(errs, ErrActorHashSet)
	}

	switch {
	case e.Kind == KindHTTP && e.HTTP == nil:
		errs = append(errs, ErrMissingHTTP)
	case e.Kind != KindHTTP && e.HTTP != nil:
		errs = append(errs, ErrUnexpectedHTTP)
	case e.HTTP != nil:
		errs = append(errs, e.HTTP.validate()...)
	}

	return errors.Join(errs...)
}

func (h *HTTP) validate() []error {
	var errs []error

	if h.Method == "" {
		errs = append(errs, ErrMissingMethod)
	}

	if h.Status < 100 || h.Status > 599 {
		errs = append(errs, ErrInvalidStatusCode)
	}

	errs = append(errs, checkLength("http.host", h.Host, MaxHostLength)...)
	errs = append(errs, checkLength("http.path", h.Path, MaxPathLength)...)
	errs = append(errs, checkLength("http.query", h.Query, MaxQueryLength)...)
	errs = append(errs, checkLength("http.raw_path", h.RawPath, MaxPathLength)...)
	errs = append(errs, checkLength("http.raw_query", h.RawQuery, MaxQueryLength)...)
	errs = append(errs, checkLength("http.user_agent", h.UserAgent, MaxUserAgentLength)...)
	return errs

}

func checkLength(fieldName, value string, maxLength int) []error {
	if len(value) > maxLength {
		return []error{fmt.Errorf("%w: %s is %d bytes (max %d)", ErrFieldTooLong, fieldName, len(value), maxLength)}
	}

	return nil
}
