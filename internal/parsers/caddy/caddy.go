package caddy

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/andriguez/aeon/internal/event"
)

const Sensor = "caddy"

var (
	ErrMalformedLine = errors.New("malformed log line")
	ErrNotAccessLog  = errors.New("not an access log entry")
)

type accessLine struct {
	Logger  string  `json:"logger"`
	TS      float64 `json:"ts"`
	Status  int     `json:"status"`
	Size    int64   `json:"size"`
	Request struct {
		RemoteIp string              `json:"remote_ip"`
		ClientIp string              `json:"client_ip"`
		Method   string              `json:"method"`
		Host     string              `json:"host"`
		URI      string              `json:"uri"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
}

func Parse(line []byte) (event.Event, error) {
	var al accessLine

	if err := json.Unmarshal(line, &al); err != nil {
		return event.Event{}, fmt.Errorf("%w: %v", ErrMalformedLine, err)
	}

	if !strings.HasPrefix(al.Logger, "http.log.access") {
		return event.Event{}, ErrNotAccessLog
	}

	if al.Request.Method == "" || al.Request.URI == "" || al.TS == 0 {
		return event.Event{}, fmt.Errorf("%w: missing method, uri or timestamp", ErrMalformedLine)
	}

	ip := al.Request.ClientIp
	if ip == "" {
		ip = al.Request.RemoteIp
	}

	path, query, _ := strings.Cut(al.Request.URI, "?")

	userAgent := http.Header(al.Request.Headers).Get("User-Agent")

	return event.Event{
		Kind:     event.KindHTTP,
		Time:     unixFloatToTime(al.TS),
		Sensor:   Sensor,
		ClientIP: ip,
		HTTP: &event.HTTP{
			Method:    al.Request.Method,
			Host:      truncate(al.Request.Host, event.MaxHostLength),
			Path:      truncate(path, event.MaxPathLength),
			Query:     truncate(query, event.MaxQueryLength),
			RawPath:   truncate(path, event.MaxPathLength),
			RawQuery:  truncate(query, event.MaxQueryLength),
			Status:    al.Status,
			UserAgent: truncate(userAgent, event.MaxUserAgentLength),
			BytesOut:  al.Size,
		},
	}, nil
}

func unixFloatToTime(ts float64) time.Time {
	sec, frac := math.Modf(ts)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC()
}

func truncate(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}

	return s
}
