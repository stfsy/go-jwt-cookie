package jwtcookie

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	gojwt "github.com/stfsy/go-jwt"
)

const (
	// DefaultCookieName is the default HTTP cookie name used when WithCookieName is not provided.
	// In production, prefer a __Host-Http- prefixed name (e.g. "__Host-Http-session") to prevent
	// subdomain cookie tossing.
	DefaultCookieName = "jwt_token"
	// DefaultMaxAge is the default cookie Max-Age in seconds (15 minutes, aligned with gojwt.DefaultTokenTTL).
	DefaultMaxAge = 900
	// MaxCookieBytes is the maximum permitted size of a serialized Set-Cookie header
	// or incoming cookie value, matching the RFC 6265 browser minimum of 4096 bytes.
	MaxCookieBytes = 4096
)

// CookieManager manages issuing, validating, and clearing JWT HTTP cookies
// using github.com/stfsy/go-jwt for all cryptographic and claims operations.
type CookieManager struct {
	issuer           *gojwt.Issuer
	validator        *gojwt.Validator
	secure           bool
	httpOnly         bool
	maxAge           int
	maxAgeFromToken  bool
	sameSite         http.SameSite
	domain           string
	path             string
	cookieName       string
	partitioned      bool
}

// NewCookieManager constructs a validated CookieManager with secure defaults:
// Secure=true, HttpOnly=true, SameSite=Strict, Path="/", MaxAge=900, Name="jwt_token".
//
// At least one of WithIssuer or WithValidator must be supplied.
func NewCookieManager(opts ...Option) (*CookieManager, error) {
	cm := &CookieManager{
		secure:     true,
		httpOnly:   true,
		maxAge:     DefaultMaxAge,
		sameSite:   http.SameSiteStrictMode,
		path:       "/",
		cookieName: DefaultCookieName,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(cm)
		}
	}

	if cm.issuer == nil && cm.validator == nil {
		return nil, fmt.Errorf("%w: at least one of issuer or validator must be configured", ErrInvalidConfig)
	}

	if cm.issuer != nil {
		alg := cm.issuer.Algorithm()
		if isOversizedCookieAlgorithm(alg) {
			return nil, fmt.Errorf("%w: %s signatures exceed browser 4096-byte cookie limits", ErrUnsupportedCookieAlgorithm, alg)
		}
	}

	if err := validateCookieName(cm.cookieName); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	if err := validateCookieAttrValue("domain", cm.domain); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if err := validateCookieAttrValue("path", cm.path); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if cm.path != "" && !strings.HasPrefix(cm.path, "/") {
		return nil, fmt.Errorf("%w: cookie path must start with '/'", ErrInvalidConfig)
	}
	if cm.maxAge < 0 {
		return nil, fmt.Errorf("%w: max age must not be negative (use ClearCookie to expire cookies)", ErrInvalidConfig)
	}
	switch cm.sameSite {
	case http.SameSiteDefaultMode, http.SameSiteLaxMode, http.SameSiteStrictMode, http.SameSiteNoneMode:
	default:
		return nil, fmt.Errorf("%w: invalid SameSite mode %d", ErrInvalidConfig, cm.sameSite)
	}

	if err := validateCookiePrefixes(cm); err != nil {
		return nil, err
	}

	if cm.sameSite == http.SameSiteNoneMode && !cm.secure {
		return nil, fmt.Errorf("%w: SameSite=None requires Secure=true", ErrInvalidConfig)
	}
	if cm.partitioned && !cm.secure {
		return nil, fmt.Errorf("%w: Partitioned cookies require Secure=true", ErrInvalidConfig)
	}

	probe := &http.Cookie{
		Name:        cm.cookieName,
		Path:        cm.path,
		Domain:      cm.domain,
		MaxAge:      cm.maxAge,
		Secure:      cm.secure,
		HttpOnly:    cm.httpOnly,
		SameSite:    cm.sameSite,
		Partitioned: cm.partitioned,
	}
	if err := probe.Valid(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if len(probe.String()) >= MaxCookieBytes {
		return nil, fmt.Errorf("%w: cookie attributes alone exceed %d bytes", ErrInvalidConfig, MaxCookieBytes)
	}

	return cm, nil
}

// SetCookie issues a signed JWT via the configured go-jwt Issuer and writes it as an HTTP cookie.
// If the serialized Set-Cookie header exceeds MaxCookieBytes, no cookie is written and ErrCookieTooLarge is returned.
func (cm *CookieManager) SetCookie(w http.ResponseWriter, req gojwt.IssueRequest) (*gojwt.IssuedToken, error) {
	if cm == nil || cm.issuer == nil {
		return nil, ErrIssuerNotConfigured
	}
	if w == nil {
		return nil, fmt.Errorf("%w: response writer must not be nil", ErrInvalidConfig)
	}

	issued, err := cm.issuer.Issue(req)
	if err != nil {
		return nil, fmt.Errorf("issue jwt for cookie: %w", err)
	}

	maxAge := cm.maxAge
	if cm.maxAgeFromToken && issued.Claims != nil {
		ttl := int(issued.Claims.ExpiresAt.Sub(issued.Claims.IssuedAt).Seconds())
		if ttl > 0 {
			maxAge = ttl
		}
	}

	cookie := &http.Cookie{
		Name:        cm.cookieName,
		Value:       issued.Token,
		Path:        cm.path,
		Domain:      cm.domain,
		MaxAge:      maxAge,
		Secure:      cm.secure,
		HttpOnly:    cm.httpOnly,
		SameSite:    cm.sameSite,
		Partitioned: cm.partitioned,
	}

	if len(cookie.String()) > MaxCookieBytes {
		return nil, fmt.Errorf("%w: serialized Set-Cookie header exceeds %d bytes", ErrCookieTooLarge, MaxCookieBytes)
	}

	http.SetCookie(w, cookie)
	return issued, nil
}

// ValidateRequest extracts the configured cookie from r, rejects duplicate or oversized cookies,
// and verifies the JWT using the configured go-jwt Validator.
func (cm *CookieManager) ValidateRequest(r *http.Request) (*gojwt.Claims, error) {
	if cm == nil || cm.validator == nil {
		return nil, ErrValidatorNotConfigured
	}
	if r == nil {
		return nil, fmt.Errorf("%w: request must not be nil", ErrInvalidConfig)
	}

	cookies := r.CookiesNamed(cm.cookieName)
	if len(cookies) == 0 {
		return nil, ErrMissingCookie
	}
	if len(cookies) > 1 {
		return nil, fmt.Errorf("%w: multiple %q cookies are not allowed", ErrDuplicateCookie, cm.cookieName)
	}

	rawToken := cookies[0].Value
	if rawToken == "" {
		return nil, ErrMissingCookie
	}
	if len(rawToken) > MaxCookieBytes {
		return nil, fmt.Errorf("%w: cookie value exceeds %d bytes", ErrCookieTooLarge, MaxCookieBytes)
	}
	if alg, ok := peekJWTAlgorithm(rawToken); ok && isOversizedCookieAlgorithm(alg) {
		return nil, fmt.Errorf("%w: %s is not permitted for HTTP cookies", ErrUnsupportedCookieAlgorithm, alg)
	}

	claims, err := cm.validator.ValidateToken(r.Context(), rawToken)
	if err != nil {
		return nil, fmt.Errorf("validate jwt cookie: %w", err)
	}
	return claims, nil
}

// ClearCookie writes an expired cookie with matching attributes (Name, Path, Domain, Secure,
// HttpOnly, SameSite, Partitioned) to instruct the browser to remove the session cookie.
func (cm *CookieManager) ClearCookie(w http.ResponseWriter) error {
	if cm == nil {
		return fmt.Errorf("%w: cookie manager is not initialized", ErrInvalidConfig)
	}
	if w == nil {
		return fmt.Errorf("%w: response writer must not be nil", ErrInvalidConfig)
	}

	cookie := &http.Cookie{
		Name:        cm.cookieName,
		Value:       "",
		Path:        cm.path,
		Domain:      cm.domain,
		MaxAge:      -1,
		Expires:     time.Unix(0, 0).UTC(),
		Secure:      cm.secure,
		HttpOnly:    cm.httpOnly,
		SameSite:    cm.sameSite,
		Partitioned: cm.partitioned,
	}

	http.SetCookie(w, cookie)
	return nil
}

// CookieName returns the configured cookie name.
func (cm *CookieManager) CookieName() string {
	if cm == nil {
		return ""
	}
	return cm.cookieName
}

func isOversizedCookieAlgorithm(alg string) bool {
	return strings.HasPrefix(alg, "ML-DSA-")
}

// peekJWTAlgorithm extracts the JOSE header "alg" claim from a compact JWT without verifying
// the signature, allowing ValidateRequest to enforce cookie-specific algorithm restrictions
// (such as rejecting ML-DSA-*) even when the underlying go-jwt Validator uses its default
// AllowedAlgorithms. Malformed tokens return ("", false) so go-jwt's Validator produces its
// standard error classification.
func peekJWTAlgorithm(rawToken string) (string, bool) {
	firstDot := strings.IndexByte(rawToken, '.')
	if firstDot <= 0 {
		return "", false
	}
	headerJSON, err := base64.RawURLEncoding.Strict().DecodeString(rawToken[:firstDot])
	if err != nil {
		return "", false
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerJSON, &hdr); err != nil || hdr.Alg == "" {
		return "", false
	}
	return hdr.Alg, true
}

func validateCookiePrefixes(cm *CookieManager) error {
	// Standard and draft cookie prefixes (matched ASCII case-insensitively per RFC 6265bis):
	// - __Host-: MUST have Secure=true, Path="/", and empty Domain
	// - __Host-Http-: __Host- rules + HttpOnly=true
	// - __Secure-: MUST have Secure=true
	// - __Http-: MUST have Secure=true and HttpOnly=true
	lower := strings.ToLower(cm.cookieName)
	if strings.HasPrefix(lower, "__host-") {
		if cm.domain != "" {
			return fmt.Errorf("%w: cookie name prefix __Host- prohibits setting Domain attribute", ErrInvalidConfig)
		}
		if !cm.secure {
			return fmt.Errorf("%w: cookie name prefix __Host- requires Secure attribute to be true", ErrInvalidConfig)
		}
		if cm.path != "/" {
			return fmt.Errorf("%w: cookie name prefix __Host- requires Path attribute to be \"/\"", ErrInvalidConfig)
		}
		if strings.HasPrefix(lower, "__host-http-") && !cm.httpOnly {
			return fmt.Errorf("%w: cookie name prefix __Host-Http- requires HttpOnly attribute to be true", ErrInvalidConfig)
		}
	}

	if strings.HasPrefix(lower, "__secure-") && !cm.secure {
		return fmt.Errorf("%w: cookie name prefix __Secure- requires Secure attribute to be true", ErrInvalidConfig)
	}

	if strings.HasPrefix(lower, "__http-") {
		if !cm.secure {
			return fmt.Errorf("%w: cookie name prefix __Http- requires Secure attribute to be true", ErrInvalidConfig)
		}
		if !cm.httpOnly {
			return fmt.Errorf("%w: cookie name prefix __Http- requires HttpOnly attribute to be true", ErrInvalidConfig)
		}
	}

	return nil
}

// validateCookieName verifies that name is a valid RFC 6265 / RFC 2616 HTTP token.
func validateCookieName(name string) error {
	if name == "" {
		return fmt.Errorf("cookie name must not be empty")
	}
	for i := range len(name) {
		c := name[i]
		if !isCookieTokenByte(c) {
			return fmt.Errorf("cookie name contains invalid character %q", c)
		}
	}
	return nil
}

func isCookieTokenByte(c byte) bool {
	if c <= 0x20 || c >= 0x7f {
		return false
	}
	switch c {
	case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
		return false
	default:
		return true
	}
}

func validateCookieAttrValue(attr, val string) error {
	for _, r := range val {
		if unicode.IsControl(r) || r == ';' {
			return fmt.Errorf("cookie %s must not contain control characters or ';'", attr)
		}
	}
	return nil
}
