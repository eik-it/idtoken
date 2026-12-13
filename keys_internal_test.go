package idtoken

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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

func TestAnExpiryRefreshWaitsForARotationInFlight(t *testing.T) {
	k1, k2 := newTestKey(t), newTestKey(t)
	var mu sync.Mutex
	armed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		armed = true
		mu.Unlock()
		w.Header().Set("Cache-Control", "max-age=600")
		_ = json.NewEncoder(w).Encode(JWKS{})
	}))
	defer srv.Close()
	r := NewRemoteKeySet(srv.URL, srv.Client())
	r.keys, r.expires = staticKeys{"k1": k1}, testNow.Add(-time.Second)
	installed := make(chan struct{})
	started := false
	r.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if armed && r.fetching.TryLock() {
			armed, started = false, true
			go func() {
				defer close(installed)
				r.mu.Lock()
				r.keys = staticKeys{"k1": k1, "k2": k2}
				r.mu.Unlock()
				r.fetching.Unlock()
			}()
		}
		return testNow
	}

	k, err := r.PublicKey(t.Context(), "k2")
	mu.Lock()
	rotationStarted := started
	mu.Unlock()
	if !rotationStarted {
		t.Fatal("the lookup after the expiry refresh never read the clock with the fetch lock free")
	}
	<-installed
	if err != nil || !k.Equal(k2) {
		t.Fatalf("after an expiry refresh without the kid, with a rotation in flight: %v, want the rotated key", err)
	}
}
