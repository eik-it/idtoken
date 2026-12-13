package idtoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"
)

var testNow = time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)

func newTestKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestAQueuedLookupDoesNotAnswerAnExpiredKey(t *testing.T) {
	k1, k2 := newTestKey(t), newTestKey(t)
	r := NewRemoteKeySet("http://issuer.invalid/jwks", nil)
	r.StaleFor = -1
	r.keys, r.expires = staticKeys{"k1": k1}, testNow.Add(time.Minute)
	missed := make(chan struct{})
	var once sync.Once
	r.now = func() time.Time { once.Do(func() { close(missed) }); return testNow }

	r.fetching.Lock()
	result := make(chan error, 1)
	go func() { _, err := r.PublicKey(t.Context(), "k2"); result <- err }()
	<-missed
	r.mu.Lock()
	r.keys = staticKeys{"k1": k1, "k2": k2}
	r.expires = testNow.Add(-time.Second)
	r.lastErr, r.retryAt = ErrKeySet, testNow.Add(time.Minute)
	r.mu.Unlock()
	r.fetching.Unlock()

	if err := <-result; !errors.Is(err, ErrKeySet) {
		t.Fatalf("a queued lookup of a key that expired while it waited: %v, want ErrKeySet", err)
	}
}

func TestACacheAnswerAppliesTheStaleRule(t *testing.T) {
	k2 := newTestKey(t)
	for _, tc := range []struct {
		name     string
		expires  time.Time
		lastErr  error
		staleFor time.Duration
		wantKey  bool
	}{
		{"fresh", testNow.Add(time.Minute), ErrKeySet, -1, true},
		{"expired, no failure since", testNow.Add(-time.Second), nil, -1, true},
		{"expired, refresh failing, within StaleFor", testNow.Add(-time.Second), ErrKeySet, 0, true},
		{"expired, refresh failing, StaleFor disabled", testNow.Add(-time.Second), ErrKeySet, -1, false},
		{"expired, refresh failing, past StaleFor", testNow.Add(-time.Hour), ErrKeySet, time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRemoteKeySet("http://issuer.invalid/jwks", nil)
			r.now = func() time.Time { return testNow }
			r.keys, r.expires, r.lastErr, r.StaleFor = staticKeys{"k2": k2}, tc.expires, tc.lastErr, tc.staleFor
			k, err := r.answerFromCache("k2")
			if tc.wantKey && (err != nil || !k.Equal(k2)) {
				t.Fatalf("got %v, want the key", err)
			}
			if !tc.wantKey && !errors.Is(err, ErrKeySet) {
				t.Fatalf("got key %v, err %v, want ErrKeySet", k, err)
			}
		})
	}
}
