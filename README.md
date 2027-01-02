# go-jwt-cookie (v2)

An opinionated, security-hardened Go HTTP cookie transport layer built on top of [`github.com/stfsy/go-jwt`](https://github.com/stfsy/go-jwt).

All JWT cryptography, RFC 7517 JWKS key loading/rotation, JOSE header validation, and claims enforcement are delegated to `go-jwt`. This package focuses strictly on HTTP cookie security semantics:

- **Cookie prefix enforcement** (`__Host-`, `__Secure-`, `__Host-Http-`, `__Http-`) with fail-fast startup validation
- **Strict cookie configuration**: RFC 6265 cookie name validation, `Secure=true`, `HttpOnly=true`, `SameSite=Strict` defaults, `SameSite=None` and `Partitioned` (CHIPS) `Secure` checks, and control-character/semicolon rejection
- **Browser 4096-byte cookie budget**: enforces `MaxCookieBytes = 4096` on serialized `Set-Cookie` headers and incoming cookies, and rejects post-quantum `ML-DSA-*` issuers whose signatures exceed browser cookie limits
- **Duplicate cookie rejection**: rejects requests carrying multiple cookies with the same name (`ErrDuplicateCookie`) to prevent cookie-tossing / shadowing attacks
- **Issuer / Validator separation**: configure an issuer-only manager (login service), a validator-only manager (downstream services with public JWKS), or both
- **Safe logout & HTTP middleware**: `ClearCookie` with matching attributes and `net/http` `Middleware` attaching `*gojwt.Claims` to the request context

## Installation

```bash
go get github.com/stfsy/go-jwt-cookie/v2
```

Requires Go 1.27 or later.

## Quick Usage

```go
package main

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"net/http"

	gojwt "github.com/stfsy/go-jwt"
	jwtcookie "github.com/stfsy/go-jwt-cookie/v2"
)

func main() {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	issuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
		Issuer:     "https://auth.example.com",
		Audience:   "example-web",
		KeyID:      "key-2026-01",
		Signer:     priv,
		HeaderType: "sess+jwt",
	})
	if err != nil {
		log.Fatal(err)
	}

	kp, err := gojwt.NewStaticKeyProvider(map[string]crypto.PublicKey{
		"key-2026-01": pub,
	})
	if err != nil {
		log.Fatal(err)
	}

	validator, err := gojwt.NewValidator(gojwt.ValidatorConfig{
		Issuer:            "https://auth.example.com",
		Audience:          "example-web",
		KeyProvider:       kp,
		HeaderType:        "sess+jwt",
		AllowedAlgorithms: []string{"EdDSA"},
	})
	if err != nil {
		log.Fatal(err)
	}

	manager, err := jwtcookie.NewCookieManager(
		jwtcookie.WithIssuer(issuer),
		jwtcookie.WithValidator(validator),
		jwtcookie.WithCookieName("__Host-Http-session"),
	)
	if err != nil {
		log.Fatal(err)
	}

	mw, err := jwtcookie.NewMiddleware(jwtcookie.MiddlewareConfig{
		Manager: manager,
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		_, err := manager.SetCookie(w, gojwt.IssueRequest{
			Subject: "user-123",
			Custom:  map[string]any{"role": "admin"},
		})
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		_ = manager.ClearCookie(w)
		w.WriteHeader(http.StatusNoContent)
	})

	mux.Handle("GET /protected", mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := gojwt.ClaimsFromContext(r.Context())
		fmt.Fprintf(w, "hello %s", claims.Subject)
	})))

	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

## Security Considerations

- **Dedicated `HeaderType` and `AllowedAlgorithms`**: When constructing your `gojwt.Issuer` and `gojwt.Validator` for cookies, configure a cookie-specific `HeaderType` (e.g., `"sess+jwt"`, distinct from bearer `"at+jwt"`) and restrict `ValidatorConfig.AllowedAlgorithms` to classical asymmetric algorithms (`EdDSA`, `ES256`, `ES384`, `ES512`, `RS256`) so bearer tokens or post-quantum `ML-DSA-*` tokens cannot be confused with session cookies.
- **Prefer `__Host-Http-` cookie names**: In production, name cookies with `__Host-Http-` (e.g., `"__Host-Http-session"`) to prevent sibling subdomains from tossing or shadowing session cookies.
- **CSRF protection**: `Middleware` authenticates requests via cookies and does not verify CSRF tokens. Even with `SameSite=Strict`, sibling subdomains are same-site; when using `SameSite=Lax`/`None` or operating with untrusted subdomains, pair state-changing routes with Go's `http.CrossOriginProtection` or synchronizer CSRF tokens.
- **Caching**: Wrapping applications should set `Cache-Control: no-store` on login/logout endpoints calling `SetCookie`/`ClearCookie`, and `Cache-Control: private, no-store` (or `Vary: Cookie`) on authenticated handlers behind `Middleware`.

## Migrating from v1

- **Module path**: update imports to `github.com/stfsy/go-jwt-cookie/v2`.
- **Asymmetric only**: HMAC (`HS*`), `RS384`/`RS512`, and `PS*` are removed in favor of `go-jwt`'s asymmetric algorithms (`EdDSA`, `ES256`, `ES384`, `ES512`, `RS256`).
- **Configuration**: pass `*gojwt.Issuer` (`WithIssuer`) and/or `*gojwt.Validator` (`WithValidator`) instead of raw signing/validation keys, leeway, and clock options.
- **Wire format**: tokens now include `typ`, `sub`, and `jti` per `go-jwt`. Existing v1 cookies will fail validation after upgrading.
- **Cookie prefixes**: conflicting options (e.g., `WithSecure(false)` with `__Secure-` or `WithHTTPOnly(false)` with `__Http-`) now fail fast at construction instead of being silently overridden.

## Testing & Linting

```bash
./test.sh
./fuzz.sh
./lint.sh
```

## License

MIT
