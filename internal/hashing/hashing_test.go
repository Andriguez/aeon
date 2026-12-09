package hashing_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/andriguez/aeon/internal/hashing"
)

var testSecret = []byte("0123456789abcdef0123456789abcdef")

var (
	monday  = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	tuesday = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
)

func newHasher(t *testing.T) *hashing.Hasher {
	t.Helper()
	h, err := hashing.New(testSecret)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

func mustHash(t *testing.T, h *hashing.Hasher, ip string, at time.Time) string {
	t.Helper()
	got, err := h.ActorHash(ip, at)
	if err != nil {
		t.Fatalf("ActorHash(%q): %v", ip, err)
	}
	return got
}

func TestSameIPSameDaySameHash(t *testing.T) {
	h := newHasher(t)
	morning := mustHash(t, h, "203.0.113.7", monday)
	evening := mustHash(t, h, "203.0.113.7", monday.Add(9*time.Hour))
	if morning != evening {
		t.Errorf("same IP on the same day gave different hashes: %s vs %s", morning, evening)
	}
}

func TestHashChangesDaily(t *testing.T) {
	h := newHasher(t)
	if mustHash(t, h, "203.0.113.7", monday) == mustHash(t, h, "203.0.113.7", tuesday) {
		t.Error("same IP on different days should give different hashes")
	}
}

func TestDifferentIPsDifferentHashes(t *testing.T) {
	h := newHasher(t)
	if mustHash(t, h, "203.0.113.7", monday) == mustHash(t, h, "203.0.113.8", monday) {
		t.Error("different IPs gave the same hash")
	}
}

func TestDifferentSecretsDifferentHashes(t *testing.T) {
	other, err := hashing.New([]byte("ffffffffffffffffffffffffffffffff"))
	if err != nil {
		t.Fatal(err)
	}
	if mustHash(t, newHasher(t), "203.0.113.7", monday) == mustHash(t, other, "203.0.113.7", monday) {
		t.Error("different secrets gave the same hash")
	}
}

func TestNormalisation(t *testing.T) {
	h := newHasher(t)
	tests := []struct{ name, a, b string }{
		{"ipv4-mapped ipv6 equals ipv4", "::ffff:203.0.113.7", "203.0.113.7"},
		{"ipv6 long and short forms", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if mustHash(t, h, tt.a, monday) != mustHash(t, h, tt.b, monday) {
				t.Errorf("%s and %s should hash the same", tt.a, tt.b)
			}
		})
	}
}

func TestHashFormat(t *testing.T) {
	got := mustHash(t, newHasher(t), "203.0.113.7", monday)
	if len(got) != 32 {
		t.Errorf("hash length = %d, want 32 hex characters", len(got))
	}
	if strings.Contains(got, "203") {
		t.Errorf("hash %q looks like it contains the IP", got)
	}
}

func TestInvalidIP(t *testing.T) {
	_, err := newHasher(t).ActorHash("not-an-ip", monday)
	if !errors.Is(err, hashing.ErrInvalidIp) {
		t.Errorf("error = %v, want ErrInvalidIP", err)
	}
}

func TestSecretTooShort(t *testing.T) {
	_, err := hashing.New([]byte("short"))
	if !errors.Is(err, hashing.ErrSecretTooShort) {
		t.Errorf("error = %v, want ErrSecretTooShort", err)
	}
}

func TestNewCopiesSecret(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	h, err := hashing.New(secret)
	if err != nil {
		t.Fatal(err)
	}
	before := mustHash(t, h, "203.0.113.7", monday)
	secret[0] = 'X' // the caller changes their slice afterwards
	if mustHash(t, h, "203.0.113.7", monday) != before {
		t.Error("changing the caller's slice changed the Hasher's secret")
	}
}
