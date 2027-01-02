package jwtcookie

import (
	"net/http"

	gojwt "github.com/stfsy/go-jwt"
)

// Option configures a CookieManager.
type Option func(*CookieManager)

// WithIssuer attaches a go-jwt Issuer used by SetCookie to sign tokens.
// At least one of WithIssuer or WithValidator must be provided.
func WithIssuer(issuer *gojwt.Issuer) Option {
	return func(cm *CookieManager) {
		cm.issuer = issuer
	}
}

// WithValidator attaches a go-jwt Validator used by ValidateRequest to verify tokens.
// At least one of WithIssuer or WithValidator must be provided.
func WithValidator(validator *gojwt.Validator) Option {
	return func(cm *CookieManager) {
		cm.validator = validator
	}
}

// WithSecure sets the Secure attribute on cookies (defaults to true).
func WithSecure(secure bool) Option {
	return func(cm *CookieManager) {
		cm.secure = secure
	}
}

// WithHTTPOnly sets the HttpOnly attribute on cookies (defaults to true).
func WithHTTPOnly(httpOnly bool) Option {
	return func(cm *CookieManager) {
		cm.httpOnly = httpOnly
	}
}

// WithMaxAge sets the Max-Age attribute of cookies in seconds (defaults to DefaultMaxAge, 900s).
// Set to 0 to issue browser session cookies (omitting Max-Age). Negative values are rejected;
// use ClearCookie to expire an existing cookie.
func WithMaxAge(maxAge int) Option {
	return func(cm *CookieManager) {
		cm.maxAge = maxAge
		cm.maxAgeFromToken = false
	}
}

// WithMaxAgeFromToken derives each issued cookie's Max-Age directly from the signed JWT's
// lifetime (ExpiresAt - IssuedAt) so browser cookie expiration stays aligned with token TTL.
func WithMaxAgeFromToken() Option {
	return func(cm *CookieManager) {
		cm.maxAgeFromToken = true
	}
}

// WithSameSite sets the SameSite attribute on cookies (defaults to http.SameSiteStrictMode).
// Using http.SameSiteNoneMode requires Secure=true.
func WithSameSite(sameSite http.SameSite) Option {
	return func(cm *CookieManager) {
		cm.sameSite = sameSite
	}
}

// WithDomain sets the Domain attribute on cookies (defaults to empty, i.e. host-only).
// Prohibited when using __Host- or __Host-Http- cookie name prefixes.
func WithDomain(domain string) Option {
	return func(cm *CookieManager) {
		cm.domain = domain
	}
}

// WithPath sets the Path attribute on cookies (defaults to "/").
// Must be "/" when using __Host- or __Host-Http- cookie name prefixes.
func WithPath(path string) Option {
	return func(cm *CookieManager) {
		cm.path = path
	}
}

// WithCookieName sets the cookie name (defaults to DefaultCookieName).
// Cookie prefixes (__Host-, __Secure-, __Host-Http-, __Http-) are strictly validated.
func WithCookieName(name string) Option {
	return func(cm *CookieManager) {
		cm.cookieName = name
	}
}

// WithPartitioned sets the Partitioned (CHIPS) attribute on cookies (defaults to false).
// Requires Secure=true.
func WithPartitioned(partitioned bool) Option {
	return func(cm *CookieManager) {
		cm.partitioned = partitioned
	}
}
