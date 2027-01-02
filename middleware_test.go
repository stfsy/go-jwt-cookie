package jwtcookie

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	gojwt "github.com/stfsy/go-jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testCtxKey struct{}

func TestMiddleware_Comprehensive(t *testing.T) {
	issuer, validator := newEd25519IssuerAndValidator(t, testNow)
	issuerOnlyCM, err := NewCookieManager(WithIssuer(issuer))
	require.NoError(t, err)

	_, err = NewMiddleware(MiddlewareConfig{})
	assert.ErrorIs(t, err, ErrInvalidConfig)

	_, err = NewMiddleware(MiddlewareConfig{Manager: issuerOnlyCM})
	assert.ErrorIs(t, err, ErrValidatorNotConfigured)

	cm, err := NewCookieManager(WithIssuer(issuer), WithValidator(validator))
	require.NoError(t, err)

	// Default Logger (nil) succeeds.
	mwDefaultLogger, err := NewMiddleware(MiddlewareConfig{Manager: cm})
	require.NoError(t, err)
	require.NotNil(t, mwDefaultLogger.logger)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	skipCalled := false
	mw, err := NewMiddleware(MiddlewareConfig{
		Manager: cm,
		Logger:  logger,
		Skip: func(r *http.Request) bool {
			skipCalled = true
			return r.Method == http.MethodGet && r.URL.Path == "/healthz"
		},
	})
	require.NoError(t, err)

	var gotClaims *gojwt.Claims
	var gotReqID any
	protected := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := gojwt.ClaimsFromContext(r.Context())
		gotClaims = c
		gotReqID = r.Context().Value(testCtxKey{})
		w.WriteHeader(http.StatusOK)
	}))

	// Skipped route bypasses auth.
	recSkip := httptest.NewRecorder()
	protected.ServeHTTP(recSkip, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	assert.Equal(t, http.StatusOK, recSkip.Code)
	assert.Nil(t, gotClaims)

	// Missing cookie -> 401 empty body, WARN level, safe log without query secrets, capped path, BiDi/control stripped.
	logBuf.Reset()
	longPath := "/" + strings.Repeat("a", 500) + "\u202e\u2028"
	reqMissing := httptest.NewRequest(http.MethodGet, longPath+"?secret=neverlog", nil)
	reqMissing.Method = strings.Repeat("G", 40) + "\u202e"
	recMissing := httptest.NewRecorder()
	protected.ServeHTTP(recMissing, reqMissing)
	assert.Equal(t, http.StatusUnauthorized, recMissing.Code)
	assert.Empty(t, recMissing.Body.Bytes())
	logStr := logBuf.String()
	assert.Contains(t, logStr, `"level":"WARN"`)
	assert.Contains(t, logStr, `"error_type":"missing_cookie"`)
	assert.NotContains(t, logStr, "neverlog")
	assert.NotContains(t, logStr, "\u202e")
	assert.NotContains(t, logStr, "\u2028")
	assert.NotContains(t, logStr, strings.Repeat("a", 300))
	assert.NotContains(t, logStr, strings.Repeat("G", 20))

	// Tampered cookie -> 401, raw token never logged.
	logBuf.Reset()
	wIss := httptest.NewRecorder()
	issued, err := cm.SetCookie(wIss, gojwt.IssueRequest{Subject: "user-99"})
	require.NoError(t, err)

	badTok := issued.Token[:len(issued.Token)-4] + "AAAA"
	reqBad := httptest.NewRequest(http.MethodGet, "/api", nil)
	reqBad.AddCookie(&http.Cookie{Name: DefaultCookieName, Value: badTok})
	recBad := httptest.NewRecorder()
	protected.ServeHTTP(recBad, reqBad)
	assert.Equal(t, http.StatusUnauthorized, recBad.Code)
	assert.NotContains(t, logBuf.String(), badTok)
	assert.Contains(t, logBuf.String(), `"error_type":"invalid_signature"`)

	// Valid cookie -> 200 with claims AND existing context values preserved.
	reqOK := httptest.NewRequest(http.MethodGet, "/api", nil)
	reqOK = reqOK.WithContext(context.WithValue(reqOK.Context(), testCtxKey{}, "req-42"))
	reqOK.AddCookie(wIss.Result().Cookies()[0])
	recOK := httptest.NewRecorder()
	protected.ServeHTTP(recOK, reqOK)
	assert.Equal(t, http.StatusOK, recOK.Code)
	require.NotNil(t, gotClaims)
	assert.Equal(t, "user-99", gotClaims.Subject)
	assert.Equal(t, "req-42", gotReqID)

	// Direct ServeHTTP(w, r, next) invocation.
	directCalled := false
	recDirect := httptest.NewRecorder()
	mw.ServeHTTP(recDirect, reqOK, func(w http.ResponseWriter, r *http.Request) {
		directCalled = true
		c, ok := gojwt.ClaimsFromContext(r.Context())
		assert.True(t, ok)
		assert.Equal(t, "user-99", c.Subject)
		w.WriteHeader(http.StatusAccepted)
	})
	assert.True(t, directCalled)
	assert.Equal(t, http.StatusAccepted, recDirect.Code)

	// r.URL == nil must NOT invoke Skip and must fail closed with 401.
	skipCalled = false
	reqNilURL := httptest.NewRequest(http.MethodGet, "/api", nil)
	reqNilURL.URL = nil
	recNilURL := httptest.NewRecorder()
	mw.ServeHTTP(recNilURL, reqNilURL, nil)
	assert.False(t, skipCalled, "Skip must not be called when r.URL is nil")
	assert.Equal(t, http.StatusUnauthorized, recNilURL.Code)

	// r == nil logs at ERROR level with internal error_type and returns 401.
	logBuf.Reset()
	recNilReq := httptest.NewRecorder()
	mw.ServeHTTP(recNilReq, nil, nil)
	assert.Equal(t, http.StatusUnauthorized, recNilReq.Code)
	assert.Contains(t, logBuf.String(), `"level":"ERROR"`)
	assert.Contains(t, logBuf.String(), `"error_type":"internal"`)

	// Defensive nil guards: w == nil, nil *Middleware, zero &Middleware{}, nil m.logger, Wrap(nil), next == nil.
	assert.NotPanics(t, func() {
		mw.ServeHTTP(nil, reqOK, nil)

		var nilMW *Middleware
		rec1 := httptest.NewRecorder()
		nilMW.ServeHTTP(rec1, reqOK, nil)
		assert.Equal(t, http.StatusUnauthorized, rec1.Code)

		zeroMW := &Middleware{}
		rec2 := httptest.NewRecorder()
		zeroMW.ServeHTTP(rec2, reqOK, nil)
		assert.Equal(t, http.StatusUnauthorized, rec2.Code)

		noLoggerMW := &Middleware{manager: cm}
		rec3 := httptest.NewRecorder()
		noLoggerMW.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/x", nil), nil)
		assert.Equal(t, http.StatusUnauthorized, rec3.Code)

		// Wrap(nil) on skipped and authenticated requests.
		rec4 := httptest.NewRecorder()
		mw.Wrap(nil).ServeHTTP(rec4, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		rec5 := httptest.NewRecorder()
		mw.Wrap(nil).ServeHTTP(rec5, reqOK)
	})

	// Custom ErrorHandler.
	var customType ErrorType
	mwCustom, err := NewMiddleware(MiddlewareConfig{
		Manager: cm,
		Logger:  logger,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, errType ErrorType, err error) {
			customType = errType
			http.Error(w, "denied", http.StatusForbidden)
		},
	})
	require.NoError(t, err)
	recCustom := httptest.NewRecorder()
	mwCustom.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(
		recCustom,
		httptest.NewRequest(http.MethodGet, "/api", nil),
	)
	assert.Equal(t, http.StatusForbidden, recCustom.Code)
	assert.Equal(t, ErrorTypeMissingCookie, customType)
}

func TestMiddleware_RevocationAndCanceledContext(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	issuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
		Issuer:     testIssuer,
		Audience:   testAudience,
		KeyID:      testKeyID,
		Signer:     priv,
		HeaderType: "sess+jwt",
	}, gojwt.WithIssuerClock(testNow))
	require.NoError(t, err)

	kp, err := gojwt.NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: pub})
	require.NoError(t, err)

	validator, err := gojwt.NewValidator(gojwt.ValidatorConfig{
		Issuer:            testIssuer,
		Audience:          testAudience,
		KeyProvider:       kp,
		HeaderType:        "sess+jwt",
		AllowedAlgorithms: []string{"EdDSA"},
		ClaimsChecker: func(ctx context.Context, claims *gojwt.Claims) error {
			if claims.Subject == "revoked-user" {
				return errors.New(strings.Repeat("revoked-", 100) + "\u202e")
			}
			return nil
		},
	}, gojwt.WithValidatorClock(testNow))
	require.NoError(t, err)

	cm, err := NewCookieManager(WithIssuer(issuer), WithValidator(validator))
	require.NoError(t, err)

	var logBuf bytes.Buffer
	mw, err := NewMiddleware(MiddlewareConfig{
		Manager: cm,
		Logger:  slog.New(slog.NewJSONHandler(&logBuf, nil)),
	})
	require.NoError(t, err)

	nextCalled := false
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	// Revoked user -> 401, next never called, long error message truncated and BiDi stripped.
	wRev := httptest.NewRecorder()
	_, err = cm.SetCookie(wRev, gojwt.IssueRequest{Subject: "revoked-user"})
	require.NoError(t, err)

	reqRev := httptest.NewRequest(http.MethodGet, "/api", nil)
	reqRev.AddCookie(wRev.Result().Cookies()[0])
	recRev := httptest.NewRecorder()
	h.ServeHTTP(recRev, reqRev)
	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusUnauthorized, recRev.Code)
	assert.NotContains(t, logBuf.String(), "\u202e")
	assert.NotContains(t, logBuf.String(), strings.Repeat("revoked-", 90))

	// Canceled request context -> 401, next never called.
	wOK := httptest.NewRecorder()
	_, err = cm.SetCookie(wOK, gojwt.IssueRequest{Subject: "good-user"})
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reqCanceled := httptest.NewRequest(http.MethodGet, "/api", nil).WithContext(ctx)
	reqCanceled.AddCookie(wOK.Result().Cookies()[0])
	recCanceled := httptest.NewRecorder()
	h.ServeHTTP(recCanceled, reqCanceled)
	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusUnauthorized, recCanceled.Code)
}
