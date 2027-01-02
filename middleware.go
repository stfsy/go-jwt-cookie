package jwtcookie

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"unicode"

	gojwt "github.com/stfsy/go-jwt"
)

// ErrorHandler formats and writes an HTTP error response when cookie JWT authentication fails.
// Security note: avoid writing errType or err.Error() directly to HTTP responses, as they may
// reveal internal validation details (such as expected header types or required claim names).
// Return a generic 401 Unauthorized response to clients and keep details in server-side logs.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, errType ErrorType, err error)

// MiddlewareConfig configures the cookie JWT authentication middleware.
type MiddlewareConfig struct {
	// Manager validates incoming JWT cookies (required; must have a Validator configured).
	Manager *CookieManager
	// Skip optionally bypasses cookie authentication for selected requests.
	// Prefer route-level wrapping with Wrap over a global Skip predicate.
	Skip func(r *http.Request) bool
	// ErrorHandler optionally customizes HTTP error responses on validation failure.
	// When nil, Middleware writes a 401 Unauthorized response with no body.
	ErrorHandler ErrorHandler
	// Logger optionally overrides the structured logger used to record authentication failures
	// (defaults to slog.Default()). Logs never include raw tokens, cookies, headers, or query parameters.
	Logger *slog.Logger
}

// Middleware validates JWT cookies on incoming HTTP requests, attaches validated *gojwt.Claims
// to the request context via gojwt.WithClaims, logs failures without sensitive data, and writes
// HTTP error responses on failure.
type Middleware struct {
	manager      *CookieManager
	skip         func(r *http.Request) bool
	errorHandler ErrorHandler
	logger       *slog.Logger
}

// NewMiddleware creates a new cookie JWT authentication Middleware.
func NewMiddleware(cfg MiddlewareConfig) (*Middleware, error) {
	if cfg.Manager == nil {
		return nil, fmt.Errorf("%w: cookie manager is required", ErrInvalidConfig)
	}
	if cfg.Manager.validator == nil {
		return nil, fmt.Errorf("%w: cookie manager must have a validator configured", ErrValidatorNotConfigured)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Middleware{
		manager:      cfg.Manager,
		skip:         cfg.Skip,
		errorHandler: cfg.ErrorHandler,
		logger:       logger,
	}, nil
}

// ServeHTTP enforces JWT cookie authentication and attaches validated *gojwt.Claims to r's context.
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	if w == nil {
		return
	}
	if m == nil || m.manager == nil {
		logAuthFailure(slog.Default(), r, ErrorTypeInternal, fmt.Errorf("jwt cookie middleware is not initialized"))
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if m.skip != nil && r != nil && r.URL != nil && m.skip(r) {
		if next != nil {
			next(w, r)
		}
		return
	}

	claims, err := m.manager.ValidateRequest(r)
	if err != nil {
		errType := ClassifyError(err)
		logger := m.logger
		if logger == nil {
			logger = slog.Default()
		}
		logAuthFailure(logger, r, errType, err)

		if m.errorHandler != nil {
			m.errorHandler(w, r, errType, err)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	if next != nil {
		ctx := gojwt.WithClaims(r.Context(), claims)
		next(w, r.WithContext(ctx))
	}
}

// Wrap adapts Middleware for use with standard net/http routers.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var nextFunc http.HandlerFunc
		if next != nil {
			nextFunc = next.ServeHTTP
		}
		m.ServeHTTP(w, r, nextFunc)
	})
}

const (
	maxLogMethodBytes = 16
	maxLogPathBytes   = 256
	maxLogErrBytes    = 512
)

func logAuthFailure(logger *slog.Logger, r *http.Request, errType ErrorType, err error) {
	if logger == nil {
		return
	}
	ctx := context.Background()
	method := ""
	path := ""
	if r != nil {
		ctx = r.Context()
		method = sanitizeLogValue(r.Method, maxLogMethodBytes)
		if r.URL != nil {
			path = sanitizeLogValue(r.URL.Path, maxLogPathBytes)
		}
	}
	errMsg := ""
	if err != nil {
		errMsg = sanitizeLogValue(err.Error(), maxLogErrBytes)
	}

	level := slog.LevelWarn
	if errType == ErrorTypeInternal {
		level = slog.LevelError
	}
	logger.Log(
		ctx,
		level,
		"jwt cookie authentication failed",
		slog.String("error_type", string(errType)),
		slog.String("error", errMsg),
		slog.String("method", method),
		slog.String("path", path),
	)
}

func sanitizeLogValue(s string, maxBytes int) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' ||
			(r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
			return -1
		}
		return r
	}, s)
	if maxBytes > 0 && len(cleaned) > maxBytes {
		return cleaned[:maxBytes]
	}
	return cleaned
}
