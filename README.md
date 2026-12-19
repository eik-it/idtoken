# idtoken

Verifies ID tokens issued by magic-auth, the email sign-in service for EIK IT
apps. Standard library only, Go 1.24 or later.

```
go get github.com/eik-it/idtoken
```

## Use

```go
v, err := idtoken.NewVerifier(idtoken.Config{
	Issuer:     "https://auth.heldig.org/c/example-app",
	Audience:   "example-app",
	UsedTokens: store, // MarkUsed(ctx, jti, expiresAt) (first bool, err error)
})
claims, err := v.Verify(ctx, r.URL.Query().Get("id_token"), nonce)
```

`Verify` checks:

- the EdDSA (Ed25519) signature against the App's JWKS, following key rotation;
- `iss`, `aud`, `exp` (at most two minutes after `iat`) and `nonce`;
- that `jti` has not been used, through your `UsedTokens` store, so a token is
  accepted at most once.

A database table with a unique `jti` column is enough for `UsedTokens`, as long
as each row is kept until its `expiresAt`. `MemoryUsedTokens` is correct only
for an App that runs as one process.

Canceling a lookup returns `ctx.Err()` and lets the shared JWKS fetch finish.
Store failures wrap the store's error. Other failures wrap an `Err*` sentinel
(test with `errors.Is`). An error from `Verify` that is a verdict on the token
also matches `ErrRefused`; a key set or store failure, or a canceled lookup,
does not, even when its error wraps another `Err*` sentinel (only an error
that already carries an earlier `ErrRefused` keeps it). So a callback needs one check to tell a
refused token from a sign-in it could not check:

```go
claims, err := v.Verify(ctx, token, nonce)
switch {
case errors.Is(err, idtoken.ErrRefused):
	// the token is invalid, expired, for another App or already used
case err != nil:
	// ErrKeySet, a store failure or ctx.Err(): try again later
}
```

## Why not a generic OIDC library

magic-auth returns the token in the redirect URI's **query string**, not the
fragment. Generic OpenID Connect clients reject that response.

## Claims

`sub` is a stable UUID per person, the same for every App: key users on it.
`email` is the confirmed address at sign-in time (`email_verified` is always
true) and can change.

## Tests in your App

`Sign` and `PublicJWK` are exported so an App's own tests can mint tokens and
serve a JWKS without a running magic-auth.
