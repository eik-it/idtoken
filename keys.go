package idtoken

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// KeySet resolves a kid to the App's public key. It answers ErrUnknownKey
// (possibly wrapped) for a kid it does not hold.
type KeySet interface {
	PublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error)
}

// staticKeys is a fixed key set.
type staticKeys map[string]ed25519.PublicKey

func (s staticKeys) PublicKey(_ context.Context, kid string) (ed25519.PublicKey, error) {
	if k, ok := s[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("%w %q", ErrUnknownKey, kid)
}

// StaticKeys is a KeySet over a fixed JWKS: for tests, or an App that pins
// its keys in configuration.
func StaticKeys(set JWKS) (KeySet, error) {
	out := staticKeys{}
	for _, k := range set.Keys {
		pub, err := k.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("idtoken: key %q: %w", k.Kid, err)
		}
		out[k.Kid] = pub
	}
	return out, nil
}

// RemoteKeySet caches the issuer's JWKS for its Cache-Control max-age
// (ten minutes when absent, zero for no-cache or no-store). An unknown
// kid triggers one refetch at most every MinRefresh to pick up rotations.
//
// A fetch is shared and bounded by FetchTimeout. Canceling a lookup stops
// only that caller's wait. A fresh cached key never waits for a fetch.
//
// After a failed fetch, retries wait for MinRefresh. Cached keys still
// answer for StaleFor past expiry. Every fetch failure wraps ErrKeySet,
// and an unknown kid returns that failure until a fetch succeeds.
type RemoteKeySet struct {
	url    string
	client *http.Client
	now    func() time.Time

	// MinRefresh is the shortest interval between two fetches caused by an
	// unknown kid, and how long a failed fetch is not retried. Zero means ten
	// seconds.
	MinRefresh time.Duration
	// FetchTimeout bounds one JWKS fetch. Zero means ten seconds.
	FetchTimeout time.Duration
	// StaleFor is how long past the cache's expiry its keys still answer
	// while refreshing fails (the issuer is down). Zero means ten minutes; a
	// negative value disables it. A key removed or revoked at the issuer
	// keeps verifying for at most this long during such an outage.
	StaleFor time.Duration

	mu       sync.Mutex
	inflight chan struct{}
	keys     staticKeys
	expires  time.Time
	lastMiss time.Time // when an unknown kid last caused a fetch
	retryAt  time.Time // after a failed fetch, no new one before this
	lastErr  error
}

// DefaultFetchTimeout is FetchTimeout's default, and the timeout of the
// client NewRemoteKeySet makes when given none.
const DefaultFetchTimeout = 10 * time.Second

// NewRemoteKeySet reads keys from jwksURL with client. A nil client uses
// DefaultFetchTimeout and refuses redirects from HTTPS to HTTP.
func NewRemoteKeySet(jwksURL string, client *http.Client) *RemoteKeySet {
	if client == nil {
		client = &http.Client{
			Timeout: DefaultFetchTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme == "http" {
					return errors.New("refusing a JWKS redirect from https to http")
				}
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				return nil
			},
		}
	}
	return &RemoteKeySet{url: jwksURL, client: client, now: time.Now}
}

const maxJWKSBytes = 1 << 20

func (r *RemoteKeySet) minRefresh() time.Duration {
	if r.MinRefresh == 0 {
		return 10 * time.Second
	}
	return r.MinRefresh
}

func (r *RemoteKeySet) PublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	k, have, fresh := r.cached(kid)
	if fresh && have {
		return k, nil
	}
	if fresh {
		keys, fetched, err := r.refetchForMiss(ctx, kid)
		switch {
		case err != nil:
			return nil, err
		case fetched:
			return keys.PublicKey(ctx, kid)
		}
		return r.answerFromCache(kid)
	}
	keys, fetched, err := r.refresh(ctx)
	if err != nil {
		if canceled := ctx.Err(); canceled != nil {
			return nil, canceled
		}
		if k, ok := r.stale(kid); ok {
			return k, nil
		}
		return nil, err
	}
	if fetched {
		if k, ok := keys[kid]; ok {
			return k, nil
		}
	} else if k, err := r.answerFromCache(kid); err == nil {
		return k, nil
	}
	r.mu.Lock()
	done := r.inflight
	r.mu.Unlock()
	if done != nil {
		if err := waitForFetch(ctx, done); err != nil {
			return nil, err
		}
	}
	return r.answerFromCache(kid)
}

func waitForFetch(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
	case <-ctx.Done():
	}
	return ctx.Err()
}

func (r *RemoteKeySet) answerFromCache(kid string) (ed25519.PublicKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	k, have := r.keys[kid]
	switch {
	case have && (r.lastErr == nil || !r.expiredAt(now) || r.staleAt(now)):
		return k, nil
	case r.lastErr != nil:
		return nil, r.lastErr
	}
	return nil, fmt.Errorf("%w %q", ErrUnknownKey, kid)
}

// cached is kid's key from the cache, and whether the cache is fresh.
func (r *RemoteKeySet) cached(kid string) (k ed25519.PublicKey, have, fresh bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k, have = r.keys[kid]
	return k, have, r.keys != nil && r.now().Before(r.expires)
}

func (r *RemoteKeySet) stale(kid string) (ed25519.PublicKey, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.staleAt(r.now()) {
		return nil, false
	}
	k, ok := r.keys[kid]
	return k, ok
}

func (r *RemoteKeySet) staleAt(now time.Time) bool {
	grace := r.StaleFor
	if grace == 0 {
		grace = 10 * time.Minute
	}
	return grace >= 0 && r.keys != nil && now.Before(r.expires.Add(grace))
}

func (r *RemoteKeySet) refresh(ctx context.Context) (staticKeys, bool, error) {
	return r.fetchOnceDue(ctx, r.expiredAt)
}

func (r *RemoteKeySet) refetchForMiss(ctx context.Context, kid string) (staticKeys, bool, error) {
	return r.fetchOnceDue(ctx, func(now time.Time) bool {
		_, have := r.keys[kid]
		return !have && (r.expiredAt(now) || r.claimMissAt(now))
	})
}

func (r *RemoteKeySet) expiredAt(now time.Time) bool {
	return r.keys == nil || !now.Before(r.expires)
}

func (r *RemoteKeySet) claimMissAt(now time.Time) bool {
	if now.Before(r.retryAt) || (!r.lastMiss.IsZero() && now.Sub(r.lastMiss) < r.minRefresh()) {
		return false
	}
	r.lastMiss = now
	return true
}

func (r *RemoteKeySet) fetchOnceDue(ctx context.Context, due func(time.Time) bool) (staticKeys, bool, error) {
	r.mu.Lock()
	for r.inflight != nil {
		done := r.inflight
		r.mu.Unlock()
		if err := waitForFetch(ctx, done); err != nil {
			return nil, false, err
		}
		r.mu.Lock()
	}

	now := r.now()
	switch {
	case ctx.Err() != nil:
		r.mu.Unlock()
		return nil, false, ctx.Err()
	case !due(now):
		r.mu.Unlock()
		return nil, false, nil
	case now.Before(r.retryAt):
		err := r.lastErr
		r.mu.Unlock()
		return nil, false, err
	}
	done := make(chan struct{})
	r.inflight = done
	r.mu.Unlock()

	var keys staticKeys
	var err error
	go func() {
		var ttl time.Duration
		keys, ttl, err = r.fetch(context.WithoutCancel(ctx))

		r.mu.Lock()
		defer r.mu.Unlock()
		now := r.now()
		if err != nil {
			r.lastErr, r.retryAt = err, now.Add(r.minRefresh())
		} else {
			r.keys, r.expires, r.lastErr, r.retryAt = keys, now.Add(ttl), nil, time.Time{}
		}
		r.inflight = nil
		close(done)
	}()
	if err := waitForFetch(ctx, done); err != nil {
		return nil, false, err
	}
	return keys, true, err
}

func (r *RemoteKeySet) fetch(ctx context.Context) (staticKeys, time.Duration, error) {
	timeout := r.FetchTimeout
	if timeout <= 0 {
		timeout = DefaultFetchTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: the JWKS request: %w", ErrKeySet, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: fetching the JWKS: %w", ErrKeySet, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("%w: fetching the JWKS: status %d", ErrKeySet, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: reading the JWKS: %w", ErrKeySet, err)
	}
	var set JWKS
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, 0, fmt.Errorf("%w: decoding the JWKS: %w", ErrKeySet, err)
	}
	keys := staticKeys{}
	for _, k := range set.Keys {
		if pub, err := k.PublicKey(); err == nil {
			keys[k.Kid] = pub
		}
	}
	return keys, maxAge(strings.Join(resp.Header.Values("Cache-Control"), ",")), nil
}

func maxAge(cacheControl string) time.Duration {
	ttl := 10 * time.Minute
	for _, directive := range strings.Split(cacheControl, ",") {
		name, value, ok := strings.Cut(strings.TrimSpace(directive), "=")
		if strings.EqualFold(name, "no-store") || strings.EqualFold(name, "no-cache") {
			return 0
		}
		if ok && strings.EqualFold(name, "max-age") {
			if s, err := strconv.Atoi(value); err == nil && s >= 0 && s <= 86400 {
				ttl = time.Duration(s) * time.Second
			}
		}
	}
	return ttl
}
