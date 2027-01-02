package jwtcookie

import (
	"errors"

	gojwt "github.com/stfsy/go-jwt"
)

var (
	// ErrInvalidConfig indicates an invalid or inconsistent CookieManager configuration.
	ErrInvalidConfig = errors.New("invalid cookie manager config")
	// ErrUnsupportedCookieAlgorithm indicates the configured Issuer uses an algorithm
	// whose signatures cannot reliably fit within browser cookie size limits (e.g., ML-DSA).
	ErrUnsupportedCookieAlgorithm = errors.New("signing algorithm unsupported for HTTP cookies")
	// ErrIssuerNotConfigured is returned when SetCookie is called on a CookieManager without an Issuer.
	ErrIssuerNotConfigured = errors.New("jwt issuer is not configured")
	// ErrValidatorNotConfigured is returned when ValidateRequest is called on a CookieManager without a Validator.
	ErrValidatorNotConfigured = errors.New("jwt validator is not configured")
	// ErrMissingCookie indicates the configured JWT cookie is absent or empty on the request.
	ErrMissingCookie = errors.New("missing jwt cookie")
	// ErrDuplicateCookie indicates multiple cookies with the configured name were sent on the request.
	ErrDuplicateCookie = errors.New("duplicate jwt cookies")
	// ErrCookieTooLarge indicates the serialized Set-Cookie header or incoming cookie value exceeds MaxCookieBytes.
	ErrCookieTooLarge = errors.New("jwt cookie exceeds maximum size")
)

// ErrorType classifies cookie authentication failures for HTTP error formatting and troubleshooting logs.
type ErrorType string

const (
	// ErrorTypeMissingCookie indicates no JWT cookie was supplied.
	ErrorTypeMissingCookie ErrorType = "missing_cookie"
	// ErrorTypeDuplicateCookie indicates multiple cookies with the same name were supplied.
	ErrorTypeDuplicateCookie ErrorType = "duplicate_cookie"
	// ErrorTypeCookieTooLarge indicates the cookie value exceeded MaxCookieBytes.
	ErrorTypeCookieTooLarge ErrorType = "cookie_too_large"
	// ErrorTypeInternal indicates an uninitialized dependency or unexpected error.
	ErrorTypeInternal ErrorType = "internal"
)

// ClassifyError maps a cookie validation error to a stable ErrorType for logging and HTTP error formatting.
// Cookie-specific errors map to ErrorTypeMissingCookie, ErrorTypeDuplicateCookie, or ErrorTypeCookieTooLarge;
// underlying go-jwt validation errors forward their gojwt.ErrorType string value.
func ClassifyError(err error) ErrorType {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrMissingCookie):
		return ErrorTypeMissingCookie
	case errors.Is(err, ErrDuplicateCookie):
		return ErrorTypeDuplicateCookie
	case errors.Is(err, ErrCookieTooLarge):
		return ErrorTypeCookieTooLarge
	case errors.Is(err, ErrUnsupportedCookieAlgorithm):
		return ErrorType(gojwt.ErrorTypeInvalidAlgorithm)
	case errors.Is(err, ErrValidatorNotConfigured), errors.Is(err, ErrIssuerNotConfigured), errors.Is(err, ErrInvalidConfig):
		return ErrorTypeInternal
	default:
		if jwtType := gojwt.ClassifyError(err); jwtType != "" && jwtType != gojwt.ErrorTypeInternal {
			return ErrorType(jwtType)
		}
		return ErrorTypeInternal
	}
}
