package idtoken

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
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

	r.inflight = make(chan struct{})
	result := make(chan error, 1)
	go func() { _, err := r.PublicKey(t.Context(), "k2"); result <- err }()
	<-missed
	r.mu.Lock()
	r.keys = staticKeys{"k1": k1, "k2": k2}
	r.expires = testNow.Add(-time.Second)
	r.lastErr, r.retryAt = ErrKeySet, testNow.Add(time.Minute)
	close(r.inflight)
	r.inflight = nil
	r.mu.Unlock()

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

type waitingContext struct {
	context.Context
	signal func()
}

func (c waitingContext) Done() <-chan struct{} {
	c.signal()
	return c.Context.Done()
}

func TestCancelingAKeyLookupLeavesTheSharedFetchRunning(t *testing.T) {
	for _, tc := range []struct {
		name         string
		cancelWaiter bool
		miss         bool
	}{
		{"initiator", false, false},
		{"waiter", true, false},
		{"initiator on a miss", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub := newTestKey(t)
			started, release := make(chan struct{}), make(chan struct{})
			var fetches atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if fetches.Add(1) == 1 {
					close(started)
				}
				<-release
				_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{PublicJWK(pub, "k1")}})
			}))
			defer srv.Close()
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			r := NewRemoteKeySet(srv.URL, srv.Client())
			r.keys, r.expires = staticKeys{"k1": newTestKey(t)}, testNow
			var wantMiss time.Time
			if tc.miss {
				r.keys, r.expires = staticKeys{}, testNow.Add(time.Minute)
				wantMiss = testNow
			}
			r.now = func() time.Time { return testNow }

			lookup := func(ctx context.Context) <-chan error {
				result := make(chan error, 1)
				go func() {
					key, err := r.PublicKey(ctx, "k1")
					if err == nil && !key.Equal(pub) {
						err = errors.New("got the stale key")
					}
					result <- err
				}()
				return result
			}
			a, cancelA := context.WithCancel(t.Context())
			defer cancelA()
			b, cancelB := context.WithCancel(t.Context())
			defer cancelB()
			first := lookup(a)
			<-started
			queued := make(chan struct{})
			second := lookup(waitingContext{b, sync.OnceFunc(func() { close(queued) })})
			select {
			case <-queued:
			case <-time.After(2 * time.Second):
				t.Fatal("second lookup never started waiting on its context")
			}

			leaving, remaining, cancel := first, second, cancelA
			if tc.cancelWaiter {
				leaving, remaining, cancel = second, first, cancelB
			}
			cancel()
			select {
			case err := <-leaving:
				if err != context.Canceled {
					t.Fatalf("canceled lookup: %v, want context.Canceled", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("canceled lookup still waiting for the issuer")
			}
			unblock()
			if err := <-remaining; err != nil {
				t.Fatalf("remaining lookup: %v", err)
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			if fetches.Load() != 1 || r.lastErr != nil || !r.retryAt.IsZero() || r.lastMiss != wantMiss {
				t.Fatalf("fetches=%d, lastErr=%v, retryAt=%v, lastMiss=%v", fetches.Load(), r.lastErr, r.retryAt, r.lastMiss)
			}
		})
	}
}

func TestTheDefaultClientRefusesADowngrade(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t.Error("followed a redirect to plain http")
	}))
	defer plain.Close()
	var reachedHTTPS atomic.Bool
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/" {
			http.Redirect(w, req, "/keys", http.StatusFound)
			return
		}
		reachedHTTPS.Store(true)
		http.Redirect(w, req, plain.URL, http.StatusFound)
	}))
	defer issuer.Close()
	r := NewRemoteKeySet(issuer.URL, nil)
	r.client.Transport = issuer.Client().Transport
	if _, err := r.PublicKey(t.Context(), "k1"); !errors.Is(err, ErrKeySet) {
		t.Fatalf("downgrade: %v, want ErrKeySet", err)
	}
	if !reachedHTTPS.Load() {
		t.Fatal("did not follow the https redirect")
	}
}

func TestCacheDirectivesOverrideMaxAge(t *testing.T) {
	for _, directive := range []string{"no-store", "No-Cache"} {
		t.Run(directive, func(t *testing.T) {
			pub := newTestKey(t)
			var fetches atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				fetches.Add(1)
				w.Header().Add("Cache-Control", "public, max-age=600")
				w.Header().Add("Cache-Control", directive)
				_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{PublicJWK(pub, "k1")}})
			}))
			defer srv.Close()
			r := NewRemoteKeySet(srv.URL, srv.Client())
			for range 2 {
				if _, err := r.PublicKey(t.Context(), "k1"); err != nil {
					t.Fatal(err)
				}
			}
			if fetches.Load() != 2 {
				t.Fatalf("fetched %d times, want 2", fetches.Load())
			}
		})
	}
}

func TestAMissDuringBackoffDoesNotDelayRecovery(t *testing.T) {
	pub := newTestKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{PublicJWK(pub, "k2")}})
	}))
	defer srv.Close()
	r := NewRemoteKeySet(srv.URL, srv.Client())
	r.MinRefresh = 10 * time.Second
	r.keys, r.expires = staticKeys{}, testNow.Add(time.Minute)
	r.lastMiss = testNow
	r.lastErr, r.retryAt = ErrKeySet, testNow.Add(15*time.Second)
	now := testNow.Add(11 * time.Second)
	r.now = func() time.Time { return now }
	if _, err := r.PublicKey(t.Context(), "k2"); !errors.Is(err, ErrKeySet) {
		t.Fatalf("during backoff: %v, want ErrKeySet", err)
	}
	now = r.retryAt
	if key, err := r.PublicKey(t.Context(), "k2"); err != nil || !key.Equal(pub) {
		t.Fatalf("at retry time: %v, want the rotated key", err)
	}
}
