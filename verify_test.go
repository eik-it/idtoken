package idtoken_test

// Contract tests for the verification package's public API: every check Verify
// promises has a case that fails it, and nothing else about the token is wrong
// in that case, so each failure is attributable to exactly one check.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eik-it/idtoken"
)

const (
	issuer   = "https://auth.heldig.org/c/export-fish"
	audience = "export-fish"
	nonce    = "n-0S6_WzA2Mj"
)

var now = time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)

type signer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	kid  string
}

func newSigner(t *testing.T, kid string) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return signer{priv: priv, pub: pub, kid: kid}
}

func (s signer) jwks() idtoken.JWKS {
	return idtoken.JWKS{Keys: []idtoken.JWK{idtoken.PublicJWK(s.pub, s.kid)}}
}

func validClaims() idtoken.Claims {
	return idtoken.Claims{
		Issuer: issuer, Audience: audience, Subject: "7d0b6a52-6a5a-4a2e-9b55-2f1f0f3c9a10",
		Email: "kari@fjordbris.no", EmailVerified: true, Nonce: nonce, ID: "jti-1",
		IssuedAt: now.Unix(), Expiry: now.Add(2 * time.Minute).Unix(),
	}
}

func (s signer) sign(t *testing.T, c idtoken.Claims) string {
	t.Helper()
	tok, err := idtoken.Sign(s.priv, s.kid, c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func verifier(t *testing.T, keys idtoken.JWKS, iss, aud string, at time.Time) *idtoken.Verifier {
	t.Helper()
	set, err := idtoken.StaticKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	v, err := idtoken.NewVerifier(idtoken.Config{
		Issuer: iss, Audience: aud, Keys: set, UsedTokens: &idtoken.MemoryUsedTokens{Now: func() time.Time { return at }},
		Now: func() time.Time { return at },
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAValidTokenVerifies(t *testing.T) {
	s := newSigner(t, "k1")
	claims, err := verifier(t, s.jwks(), issuer, audience, now.Add(time.Minute)).Verify(t.Context(), s.sign(t, validClaims()), nonce)
	if err != nil {
		t.Fatal(err)
	}
	if claims != validClaims() {
		t.Fatalf("claims = %+v, want %+v", claims, validClaims())
	}
}

func TestEachCheckFailsOnItsOwn(t *testing.T) {
	s := newSigner(t, "k1")
	other := newSigner(t, "k1") // same kid, different key
	for _, tc := range []struct {
		name  string
		token func() string
		nonce string
		at    time.Time
		want  error
	}{
		{"wrong signature", func() string { return other.sign(t, validClaims()) }, nonce, now, idtoken.ErrSignature},
		{"wrong issuer", func() string {
			c := validClaims()
			c.Issuer = "https://auth.heldig.org/c/sudokuligaen"
			return s.sign(t, c)
		}, nonce, now, idtoken.ErrIssuer},
		{"wrong audience", func() string {
			c := validClaims()
			c.Audience = "sudokuligaen"
			return s.sign(t, c)
		}, nonce, now, idtoken.ErrAudience},
		{"another environment of the same App as audience", func() string {
			c := validClaims()
			c.Audience = "export-fish-test"
			return s.sign(t, c)
		}, nonce, now, idtoken.ErrAudience},
		{"expired", func() string { return s.sign(t, validClaims()) }, nonce, now.Add(3 * time.Minute), idtoken.ErrExpired},
		{"issued in the future", func() string { return s.sign(t, validClaims()) }, nonce, now.Add(-time.Minute), idtoken.ErrNotYet},
		{"zero lifetime", func() string {
			c := validClaims()
			c.Expiry = c.IssuedAt
			return s.sign(t, c)
		}, nonce, now, idtoken.ErrLifetime},
		{"negative lifetime within leeway", func() string {
			c := validClaims()
			c.Expiry = c.IssuedAt - 1
			return s.sign(t, c)
		}, nonce, now, idtoken.ErrLifetime},
		{"trailing claims data", func() string {
			header, _, _ := strings.Cut(s.sign(t, validClaims()), ".")
			body, err := json.Marshal(validClaims())
			if err != nil {
				t.Fatal(err)
			}
			enc := base64.RawURLEncoding
			input := header + "." + enc.EncodeToString(append(body, "{}"...))
			return input + "." + enc.EncodeToString(ed25519.Sign(s.priv, []byte(input)))
		}, nonce, now, idtoken.ErrMalformed},
		{"lifetime over two minutes", func() string {
			c := validClaims()
			c.Expiry = now.Add(time.Hour).Unix()
			return s.sign(t, c)
		}, nonce, now, idtoken.ErrLifetime},
		{"wrong nonce", func() string { return s.sign(t, validClaims()) }, "another-nonce", now, idtoken.ErrNonce},
		{"no expected nonce", func() string { return s.sign(t, validClaims()) }, "", now, idtoken.ErrNonce},
		{"unknown key ID", func() string { return newSigner(t, "k2").sign(t, validClaims()) }, nonce, now, idtoken.ErrUnknownKey},
		{"alg none", func() string { return unsigned(t, `{"alg":"none","kid":"k1"}`, validClaims()) }, nonce, now, idtoken.ErrAlgorithm},
		{"alg HS256", func() string { return unsigned(t, `{"alg":"HS256","kid":"k1"}`, validClaims()) }, nonce, now, idtoken.ErrAlgorithm},
		{"not a JWS", func() string { return "not.a.token.at.all" }, nonce, now, idtoken.ErrMalformed},
		{"missing sub", func() string {
			c := validClaims()
			c.Subject = ""
			return s.sign(t, c)
		}, nonce, now, idtoken.ErrMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifier(t, s.jwks(), issuer, audience, tc.at).Verify(t.Context(), tc.token(), tc.nonce)
			if !errors.Is(err, tc.want) || !errors.Is(err, idtoken.ErrRefused) {
				t.Fatalf("err = %v, want %v as ErrRefused", err, tc.want)
			}
		})
	}
}

// unsigned builds a token with an arbitrary header and a junk signature.
func unsigned(t *testing.T, header string, c idtoken.Claims) string {
	t.Helper()
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString(body) + "." + enc.EncodeToString(make([]byte, 64))
}

func TestAReusedTokenIsRefused(t *testing.T) {
	s := newSigner(t, "k1")
	v := verifier(t, s.jwks(), issuer, audience, now)
	tok := s.sign(t, validClaims())
	if _, err := v.Verify(t.Context(), tok, nonce); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(t.Context(), tok, nonce); !errors.Is(err, idtoken.ErrReused) || !errors.Is(err, idtoken.ErrRefused) {
		t.Fatalf("second use: err = %v, want ErrReused as ErrRefused", err)
	}
}

// A token that fails any other check is not spent: a misdirected copy of a
// token (wrong nonce, say) cannot burn the jti its rightful holder needs.
func TestAFailedVerificationDoesNotSpendTheToken(t *testing.T) {
	s := newSigner(t, "k1")
	v := verifier(t, s.jwks(), issuer, audience, now)
	tok := s.sign(t, validClaims())
	if _, err := v.Verify(t.Context(), tok, "wrong"); !errors.Is(err, idtoken.ErrNonce) {
		t.Fatalf("err = %v, want ErrNonce", err)
	}
	if _, err := v.Verify(t.Context(), tok, nonce); err != nil {
		t.Fatalf("the rightful verification failed after a refused one: %v", err)
	}
}

// Each App, and each environment of one App, has its own key and issuer, so
// a token issued to export-fish fails in export-fish-test for more than one
// reason; this case is the realistic shape, separate keys and issuers.
func TestATokenForOneEnvironmentFailsInAnother(t *testing.T) {
	prod := newSigner(t, "prod-key")
	test := newSigner(t, "test-key")
	tok := prod.sign(t, validClaims())
	_, err := verifier(t, test.jwks(), "https://auth.heldig.org/c/export-fish-test", "export-fish-test", now).Verify(t.Context(), tok, nonce)
	if err == nil {
		t.Fatal("a production token verified in the test environment")
	}
	if !errors.Is(err, idtoken.ErrUnknownKey) {
		t.Fatalf("err = %v, want ErrUnknownKey (separate keys)", err)
	}
}

type failingStore struct{}

func (failingStore) MarkUsed(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("database down")
}

func TestAStoreFailureIsNotAnAcceptance(t *testing.T) {
	s := newSigner(t, "k1")
	set, _ := idtoken.StaticKeys(s.jwks())
	v, err := idtoken.NewVerifier(idtoken.Config{Issuer: issuer, Audience: audience, Keys: set, UsedTokens: failingStore{}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(t.Context(), s.sign(t, validClaims()), nonce)
	if err == nil {
		t.Fatal("a token was accepted while the used-token store failed")
	}
	if errors.Is(err, idtoken.ErrRefused) {
		t.Fatalf("err = %v, a store failure is not a refusal", err)
	}
}

type keySetFunc func(context.Context, string) (ed25519.PublicKey, error)

func (f keySetFunc) PublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	return f(ctx, kid)
}

type storeFunc func() error

func (f storeFunc) MarkUsed(context.Context, string, time.Time) (bool, error) {
	return false, f()
}

// A key set or store failure is never a refusal, even when its error wraps a
// verdict sentinel, such as a key set whose configured JWK does not decode.
func TestAFailureToCheckIsNotARefusal(t *testing.T) {
	s := newSigner(t, "k1")
	set, _ := idtoken.StaticKeys(s.jwks())
	database := errors.New("database down")
	for _, tc := range []struct {
		name  string
		keys  idtoken.KeySet
		store idtoken.UsedTokenStore
		want  error
	}{
		{"a key set whose JWK does not decode", keySetFunc(func(context.Context, string) (ed25519.PublicKey, error) {
			_, err := idtoken.JWK{Kty: "RSA", Kid: "k1"}.PublicKey()
			return nil, fmt.Errorf("%w: %w", idtoken.ErrKeySet, err)
		}), &idtoken.MemoryUsedTokens{}, idtoken.ErrKeySet},
		{"a store whose error wraps a verdict", set, storeFunc(func() error {
			return errors.Join(database, idtoken.ErrExpired)
		}), database},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := idtoken.NewVerifier(idtoken.Config{Issuer: issuer, Audience: audience, Keys: tc.keys, UsedTokens: tc.store, Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			_, err = v.Verify(t.Context(), s.sign(t, validClaims()), nonce)
			if !errors.Is(err, tc.want) || errors.Is(err, idtoken.ErrRefused) {
				t.Fatalf("err = %v, want %v and no refusal", err, tc.want)
			}
		})
	}
}

func TestNewVerifierRequiresASingleUseStore(t *testing.T) {
	if _, err := idtoken.NewVerifier(idtoken.Config{Issuer: issuer, Audience: audience}); err == nil {
		t.Fatal("a verifier without a used-token store was built")
	}
}

// The remote key set refetches once on an unknown kid, which is how a key
// rotation reaches an App with no change on its side.
func TestTheRemoteKeySetPicksUpARotatedKey(t *testing.T) {
	first, second := newSigner(t, "k1"), newSigner(t, "k2")
	var mu sync.Mutex
	served := first.jwks()
	fetches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fetches++
		w.Header().Set("Cache-Control", "public, max-age=600")
		_ = json.NewEncoder(w).Encode(served)
	}))
	defer srv.Close()

	v, err := idtoken.NewVerifier(idtoken.Config{
		Issuer: issuer, Audience: audience, JWKSURL: srv.URL, HTTPClient: srv.Client(),
		UsedTokens: &idtoken.MemoryUsedTokens{Now: func() time.Time { return now }}, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	c := validClaims()
	if _, err := v.Verify(t.Context(), first.sign(t, c), nonce); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	served = idtoken.JWKS{Keys: append(first.jwks().Keys, second.jwks().Keys...)}
	mu.Unlock()
	c.ID = "jti-2"
	if _, err := v.Verify(t.Context(), second.sign(t, c), nonce); err != nil {
		t.Fatalf("a token under the rotated key: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if fetches != 2 {
		t.Fatalf("fetched the JWKS %d times, want 2 (initial, then once for the unknown kid)", fetches)
	}
}

func TestStaticKeysRefusesANonEd25519Key(t *testing.T) {
	_, err := idtoken.StaticKeys(idtoken.JWKS{Keys: []idtoken.JWK{{Kty: "RSA", Kid: "r"}}})
	if err == nil || !strings.Contains(err.Error(), "r") {
		t.Fatalf("err = %v, want a refusal naming the key", err)
	}
}

func remoteVerifier(t *testing.T, ks *idtoken.RemoteKeySet) *idtoken.Verifier {
	t.Helper()
	v, err := idtoken.NewVerifier(idtoken.Config{
		Issuer: issuer, Audience: audience, Keys: ks,
		UsedTokens: &idtoken.MemoryUsedTokens{Now: func() time.Time { return now }}, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// A JWKS that cannot be fetched is ErrKeySet, never an acceptance.
func TestAnUnavailableKeySetIsErrKeySet(t *testing.T) {
	s := newSigner(t, "k1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	v := remoteVerifier(t, idtoken.NewRemoteKeySet(srv.URL, srv.Client()))
	if _, err := v.Verify(t.Context(), s.sign(t, validClaims()), nonce); !errors.Is(err, idtoken.ErrKeySet) || errors.Is(err, idtoken.ErrRefused) {
		t.Fatalf("err = %v, want ErrKeySet and no refusal", err)
	}
}

// An issuer that accepts the connection and never answers holds a Verify for
// FetchTimeout, not for as long as the caller's context allows.
func TestAHungKeySetFetchIsBounded(t *testing.T) {
	s := newSigner(t, "k1")
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	ks := idtoken.NewRemoteKeySet(srv.URL, srv.Client())
	ks.FetchTimeout = 50 * time.Millisecond
	v := remoteVerifier(t, ks)
	start := time.Now()
	_, err := v.Verify(context.Background(), s.sign(t, validClaims()), nonce)
	if !errors.Is(err, idtoken.ErrKeySet) {
		t.Fatalf("err = %v, want ErrKeySet", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the hung fetch held Verify for %v", took)
	}
}

// While the issuer is down, the keys last fetched still verify for StaleFor
// past their expiry, and a failed fetch is not retried on every Verify.
func TestStaleKeysAnswerWhileTheIssuerIsDown(t *testing.T) {
	for _, tc := range []struct {
		name     string
		staleFor time.Duration
		want     error
	}{
		{"within StaleFor", 0, nil},
		{"StaleFor disabled", -1, idtoken.ErrKeySet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSigner(t, "k1")
			var mu sync.Mutex
			down, fetches := false, 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				fetches++
				if down {
					http.Error(w, "down", http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Cache-Control", "max-age=0") // expired at once
				_ = json.NewEncoder(w).Encode(s.jwks())
			}))
			defer srv.Close()
			ks := idtoken.NewRemoteKeySet(srv.URL, srv.Client())
			ks.StaleFor = tc.staleFor
			ks.MinRefresh = time.Hour
			v := remoteVerifier(t, ks)
			c := validClaims()
			if _, err := v.Verify(t.Context(), s.sign(t, c), nonce); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			down = true
			mu.Unlock()
			for i := range 3 {
				c.ID = "jti-stale-" + string(rune('a'+i))
				if _, err := v.Verify(t.Context(), s.sign(t, c), nonce); !errors.Is(err, tc.want) {
					t.Fatalf("Verify %d while the issuer is down: %v, want %v", i, err, tc.want)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if fetches != 2 {
				t.Fatalf("fetched %d times, want 2 (the first, then one failed refresh)", fetches)
			}
		})
	}
}

// A fetch in flight (here: one an unknown kid caused, hung at the issuer)
// does not hold up a Verify whose key is already cached.
func TestACachedKeyVerifiesWhileAFetchHangs(t *testing.T) {
	known, unknown := newSigner(t, "k1"), newSigner(t, "k2")
	release := make(chan struct{})
	var mu sync.Mutex
	fetches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetches++
		n := fetches
		mu.Unlock()
		if n > 1 {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Cache-Control", "max-age=600")
		_ = json.NewEncoder(w).Encode(known.jwks())
	}))
	defer srv.Close()
	defer close(release)
	ks := idtoken.NewRemoteKeySet(srv.URL, srv.Client())
	ks.FetchTimeout = 30 * time.Second
	v := remoteVerifier(t, ks)
	c := validClaims()
	if _, err := v.Verify(t.Context(), known.sign(t, c), nonce); err != nil {
		t.Fatal(err)
	}

	hung := make(chan error, 1)
	c.ID = "jti-unknown"
	unknownToken := unknown.sign(t, c)
	go func() { _, err := v.Verify(context.Background(), unknownToken, nonce); hung <- err }()
	for {
		mu.Lock()
		n := fetches
		mu.Unlock()
		if n > 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}

	done := make(chan error, 1)
	c.ID = "jti-known"
	knownToken := known.sign(t, c)
	go func() { _, err := v.Verify(context.Background(), knownToken, nonce); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a Verify with a cached key waited for the hung fetch")
	}
	select {
	case err := <-hung:
		t.Fatalf("the hung Verify returned early: %v", err)
	default:
	}
}

func TestAThrottledLookupKeepsTheRefreshError(t *testing.T) {
	known := newSigner(t, "k1")
	var mu sync.Mutex
	down, fetches, clock := false, 0, now
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fetches++
		if down {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "max-age=600")
		_ = json.NewEncoder(w).Encode(known.jwks())
	}))
	defer srv.Close()
	ks := idtoken.NewRemoteKeySet(srv.URL, srv.Client())
	idtoken.SetClock(ks, func() time.Time { mu.Lock(); defer mu.Unlock(); return clock })
	set := func(issuerDown bool, advance time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		down, clock = issuerDown, clock.Add(advance)
	}
	lookup := func(caller string, want error, wantFetches int) {
		t.Helper()
		_, err := ks.PublicKey(t.Context(), "k2")
		if !errors.Is(err, want) || (want == idtoken.ErrUnknownKey && errors.Is(err, idtoken.ErrKeySet)) {
			t.Fatalf("%s: %v, want %v", caller, err, want)
		}
		mu.Lock()
		defer mu.Unlock()
		if fetches != wantFetches {
			t.Fatalf("%s: fetched %d times, want %d", caller, fetches, wantFetches)
		}
	}
	if _, err := ks.PublicKey(t.Context(), "k1"); err != nil {
		t.Fatal(err)
	}

	set(true, 0)
	lookup("the refetching caller during the outage", idtoken.ErrKeySet, 2)
	lookup("a throttled caller during the outage", idtoken.ErrKeySet, 2)

	set(false, 10*time.Second)
	lookup("the refetching caller after the issuer is back", idtoken.ErrUnknownKey, 3)
	lookup("a throttled caller after the issuer is back", idtoken.ErrUnknownKey, 3)
}

func TestAQueuedLookupUsesTheKeyTheSlowRefetchInstalled(t *testing.T) {
	old, rotated := newSigner(t, "k1"), newSigner(t, "k2")
	var mu sync.Mutex
	fetches, clock := 0, now
	var queuedLookedUp chan struct{}
	inFlight, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetches++
		n := fetches
		mu.Unlock()
		switch n {
		case 1:
			w.Header().Set("Cache-Control", "max-age=600")
			_ = json.NewEncoder(w).Encode(old.jwks())
		case 2:
			close(inFlight)
			<-release
			w.Header().Set("Cache-Control", "max-age=600")
			_ = json.NewEncoder(w).Encode(idtoken.JWKS{Keys: append(old.jwks().Keys, rotated.jwks().Keys...)})
		default:
			http.Error(w, "down", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	ks := idtoken.NewRemoteKeySet(srv.URL, srv.Client())
	idtoken.SetClock(ks, func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if queuedLookedUp != nil {
			close(queuedLookedUp)
			queuedLookedUp = nil
		}
		return clock
	})
	if _, err := ks.PublicKey(t.Context(), "k1"); err != nil {
		t.Fatal(err)
	}

	refetching := make(chan error, 1)
	go func() { _, err := ks.PublicKey(t.Context(), "k2"); refetching <- err }()
	<-inFlight
	seen := make(chan struct{})
	mu.Lock()
	queuedLookedUp = seen
	mu.Unlock()
	queued := make(chan error, 1)
	go func() { _, err := ks.PublicKey(t.Context(), "k2"); queued <- err }()
	<-seen
	mu.Lock()
	clock = clock.Add(time.Minute)
	mu.Unlock()
	close(release)

	if err := <-refetching; err != nil {
		t.Fatalf("the refetching caller: %v", err)
	}
	if err := <-queued; err != nil {
		t.Fatalf("the queued caller: %v, want the rotated key", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if fetches != 2 {
		t.Fatalf("fetched %d times, want 2 (initial, then one refetch for k2)", fetches)
	}
}

func TestARefetchAnswersFromItsOwnResult(t *testing.T) {
	old, rotated := newSigner(t, "k1"), newSigner(t, "k2")
	var mu sync.Mutex
	fetches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fetches++
		switch fetches {
		case 1:
			w.Header().Set("Cache-Control", "max-age=600")
			_ = json.NewEncoder(w).Encode(old.jwks())
		case 2:
			w.Header().Set("Cache-Control", "max-age=0")
			_ = json.NewEncoder(w).Encode(rotated.jwks())
		default:
			http.Error(w, "down", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	ks := idtoken.NewRemoteKeySet(srv.URL, srv.Client())
	ks.StaleFor = -1
	idtoken.SetClock(ks, func() time.Time { return now })
	if _, err := ks.PublicKey(t.Context(), "k1"); err != nil {
		t.Fatal(err)
	}
	if k, err := ks.PublicKey(t.Context(), "k2"); err != nil || !k.Equal(rotated.pub) {
		t.Fatalf("a refetch that found the rotated key, with max-age=0: %v, want the rotated key", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if fetches != 2 {
		t.Fatalf("fetched %d times, want 2", fetches)
	}
}

func TestAThrottledMissStillRefreshesACacheThatExpiredWhileItWaited(t *testing.T) {
	old, rotated := newSigner(t, "k1"), newSigner(t, "k2")
	var mu sync.Mutex
	fetches, clock := 0, now
	var next []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fetches++
		w.Header().Set("Cache-Control", "max-age=1")
		if fetches <= 2 {
			_ = json.NewEncoder(w).Encode(old.jwks())
			return
		}
		_ = json.NewEncoder(w).Encode(rotated.jwks())
	}))
	defer srv.Close()
	ks := idtoken.NewRemoteKeySet(srv.URL, srv.Client())
	idtoken.SetClock(ks, func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if len(next) > 0 {
			clock, next = next[0], next[1:]
		}
		return clock
	})
	if _, err := ks.PublicKey(t.Context(), "k1"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.PublicKey(t.Context(), "k3"); !errors.Is(err, idtoken.ErrUnknownKey) {
		t.Fatalf("a miss that claims the refetch: %v, want ErrUnknownKey", err)
	}

	mu.Lock()
	next = []time.Time{now.Add(time.Second - time.Nanosecond), now.Add(time.Second)}
	mu.Unlock()
	if k, err := ks.PublicKey(t.Context(), "k2"); err != nil || !k.Equal(rotated.pub) {
		t.Fatalf("a throttled miss that reached the fetch lock after expiry: %v, want the rotated key", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if fetches != 3 {
		t.Fatalf("fetched %d times, want 3", fetches)
	}
}

func TestACanceledMissDoesNotThrottleKeyRotation(t *testing.T) {
	rotated := newSigner(t, "k2")
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if fetches.Add(1) == 1 {
			_ = json.NewEncoder(w).Encode(idtoken.JWKS{})
			return
		}
		_ = json.NewEncoder(w).Encode(rotated.jwks())
	}))
	defer srv.Close()
	r := idtoken.NewRemoteKeySet(srv.URL, srv.Client())
	idtoken.SetClock(r, func() time.Time { return now })
	if _, err := r.PublicKey(t.Context(), "k1"); !errors.Is(err, idtoken.ErrUnknownKey) {
		t.Fatalf("initial lookup: %v, want ErrUnknownKey", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.PublicKey(ctx, "k2"); err != context.Canceled {
		t.Fatalf("canceled lookup: %v, want context.Canceled", err)
	}
	if k, err := r.PublicKey(t.Context(), "k2"); err != nil || !k.Equal(rotated.pub) {
		t.Fatalf("next lookup: %v, want the rotated key", err)
	}
	if fetches.Load() != 2 {
		t.Fatalf("fetched %d times, want 2", fetches.Load())
	}
}
