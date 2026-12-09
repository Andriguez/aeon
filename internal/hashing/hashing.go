package hashing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const MinSecretLength = 32

var (
	ErrSecretTooShort = errors.New("hash secret too short")
	ErrInvalidIp      = errors.New("invalid ip address")
)

type Hasher struct {
	secret []byte
}

func New(secret []byte) (*Hasher, error) {
	if len(secret) < MinSecretLength {
		return nil, fmt.Errorf("%w: got %d bytes, need at least %d", ErrSecretTooShort, len(secret), MinSecretLength)
	}

	s := make([]byte, len(secret))
	copy(s, secret)
	return &Hasher{secret: s}, nil
}

func (h *Hasher) ActorHash(ip string, eventTime time.Time) (string, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", fmt.Errorf("%w: %q", ErrInvalidIp, ip)
	}

	normalised := addr.Unmap().String()

	day := eventTime.UTC().Format("2006-01-02")
	dayKey := mac(h.secret, "aeon-actor-v1|"+day)
	sum := mac(dayKey, normalised)

	return hex.EncodeToString(sum[:16]), nil
}

// computes the HMAC-SHA256 of the given string with key
func mac(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}
