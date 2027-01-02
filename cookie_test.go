package jwtcookie

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gojwt "github.com/stfsy/go-jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testIssuer   = "https://auth.example.com"
	testAudience = "example-web"
	testKeyID    = "key-2026-01"
)

func testNow() time.Time {
	return time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
}

func newEd25519IssuerAndValidator(t *testing.T, nowFn func() time.Time) (*gojwt.Issuer, *gojwt.Validator) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	issuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
		Issuer:     testIssuer,
		Audience:   testAudience,
		KeyID:      testKeyID,
		Signer:     priv,
		HeaderType: "sess+jwt",
	}, gojwt.WithIssuerClock(nowFn))
	require.NoError(t, err)

	kp, err := gojwt.NewStaticKeyProvider(map[string]crypto.PublicKey{
		testKeyID: pub,
	})
	require.NoError(t, err)

	validator, err := gojwt.NewValidator(gojwt.ValidatorConfig{
		Issuer:      testIssuer,
		Audience:    testAudience,
		KeyProvider: kp,
		HeaderType:  "sess+jwt",
	}, gojwt.WithValidatorClock(nowFn))
	require.NoError(t, err)

	return issuer, validator
}

func TestNewCookieManager_DefaultsAndValidation(t *testing.T) {
	issuer, validator := newEd25519IssuerAndValidator(t, testNow)

	t.Run("requires issuer or validator", func(t *testing.T) {
		_, err := NewCookieManager()
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidConfig)
	})

	t.Run("issuer only", func(t *testing.T) {
		cm, err := NewCookieManager(WithIssuer(issuer))
		require.NoError(t, err)
		assert.Equal(t, DefaultCookieName, cm.CookieName())

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		_, err = cm.ValidateRequest(req)
		assert.ErrorIs(t, err, ErrValidatorNotConfigured)
	})

	t.Run("validator only", func(t *testing.T) {
		cm, err := NewCookieManager(WithValidator(validator))
		require.NoError(t, err)

		w := httptest.NewRecorder()
		_, err = cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-1"})
		assert.ErrorIs(t, err, ErrIssuerNotConfigured)
	})

	t.Run("rejects negative max age", func(t *testing.T) {
		_, err := NewCookieManager(WithIssuer(issuer), WithMaxAge(-1))
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidConfig)
	})

	t.Run("allows zero max age for session cookies", func(t *testing.T) {
		cm, err := NewCookieManager(WithIssuer(issuer), WithMaxAge(0))
		require.NoError(t, err)

		w := httptest.NewRecorder()
		_, err = cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-1"})
		require.NoError(t, err)
		cookies := w.Result().Cookies()
		require.Len(t, cookies, 1)
		assert.Equal(t, 0, cookies[0].MaxAge)
	})

	t.Run("rejects SameSiteNone without Secure", func(t *testing.T) {
		_, err := NewCookieManager(
			WithIssuer(issuer),
			WithSameSite(http.SameSiteNoneMode),
			WithSecure(false),
		)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidConfig)
	})

	t.Run("rejects Partitioned without Secure", func(t *testing.T) {
		_, err := NewCookieManager(
			WithIssuer(issuer),
			WithPartitioned(true),
			WithSecure(false),
		)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrInvalidConfig)
	})

	t.Run("rejects invalid cookie names", func(t *testing.T) {
		for _, bad := range []string{"", "bad name", "bad;name", "bad=name", "bad\r\nname", "bad,name"} {
			_, err := NewCookieManager(WithIssuer(issuer), WithCookieName(bad))
			require.Error(t, err, "expected error for cookie name %q", bad)
			assert.ErrorIs(t, err, ErrInvalidConfig)
		}
	})

	t.Run("rejects control chars or semicolon in domain and path", func(t *testing.T) {
		_, err := NewCookieManager(WithIssuer(issuer), WithDomain("example.com;evil"))
		assert.ErrorIs(t, err, ErrInvalidConfig)

		_, err = NewCookieManager(WithIssuer(issuer), WithPath("/app\r\n"))
		assert.ErrorIs(t, err, ErrInvalidConfig)
	})

	t.Run("rejects relative path, invalid domain, invalid SameSite, and oversized attributes", func(t *testing.T) {
		_, err := NewCookieManager(WithIssuer(issuer), WithPath("api"))
		assert.ErrorIs(t, err, ErrInvalidConfig)

		_, err = NewCookieManager(WithIssuer(issuer), WithDomain("example.com:8080"))
		assert.ErrorIs(t, err, ErrInvalidConfig)

		_, err = NewCookieManager(WithIssuer(issuer), WithSameSite(http.SameSite(99)))
		assert.ErrorIs(t, err, ErrInvalidConfig)

		_, err = NewCookieManager(WithIssuer(issuer), WithCookieName(strings.Repeat("a", MaxCookieBytes)))
		assert.ErrorIs(t, err, ErrInvalidConfig)
	})

	t.Run("WithMaxAgeFromToken aligns cookie Max-Age with token TTL", func(t *testing.T) {
		cm, err := NewCookieManager(WithIssuer(issuer), WithMaxAgeFromToken())
		require.NoError(t, err)

		w := httptest.NewRecorder()
		_, err = cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-1", TTL: 30 * time.Minute})
		require.NoError(t, err)
		cookies := w.Result().Cookies()
		require.Len(t, cookies, 1)
		assert.Equal(t, 1800, cookies[0].MaxAge)
	})

	t.Run("rejects ML-DSA issuer for cookies", func(t *testing.T) {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)

		pqcIssuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
			Issuer:   testIssuer,
			Audience: testAudience,
			KeyID:    "pqc-1",
			Signer:   priv,
		})
		require.NoError(t, err)

		_, err = NewCookieManager(WithIssuer(pqcIssuer))
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrUnsupportedCookieAlgorithm)
	})
}

func TestCookieRoundTrip_Algorithms(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	cases := []struct {
		name   string
		signer crypto.Signer
		pub    crypto.PublicKey
	}{
		{"EdDSA", edPriv, edPub},
		{"ES256", ecPriv, &ecPriv.PublicKey},
		{"RS256", rsaPriv, &rsaPriv.PublicKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
				Issuer:     testIssuer,
				Audience:   testAudience,
				KeyID:      testKeyID,
				Signer:     tc.signer,
				HeaderType: "sess+jwt",
			}, gojwt.WithIssuerClock(testNow))
			require.NoError(t, err)

			kp, err := gojwt.NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: tc.pub})
			require.NoError(t, err)

			validator, err := gojwt.NewValidator(gojwt.ValidatorConfig{
				Issuer:      testIssuer,
				Audience:    testAudience,
				KeyProvider: kp,
				HeaderType:  "sess+jwt",
			}, gojwt.WithValidatorClock(testNow))
			require.NoError(t, err)

			cm, err := NewCookieManager(
				WithIssuer(issuer),
				WithValidator(validator),
				WithCookieName("__Host-session"),
				WithPartitioned(true),
			)
			require.NoError(t, err)

			w := httptest.NewRecorder()
			issued, err := cm.SetCookie(w, gojwt.IssueRequest{
				Subject: "user-42",
				Custom:  map[string]any{"role": "admin"},
			})
			require.NoError(t, err)
			require.NotNil(t, issued)
			assert.Equal(t, "user-42", issued.Claims.Subject)

			cookies := w.Result().Cookies()
			require.Len(t, cookies, 1)
			c := cookies[0]
			assert.Equal(t, "__Host-session", c.Name)
			assert.True(t, c.Secure)
			assert.True(t, c.HttpOnly)
			assert.True(t, c.Partitioned)
			assert.Equal(t, http.SameSiteStrictMode, c.SameSite)
			assert.Equal(t, "/", c.Path)
			assert.Equal(t, "", c.Domain)

			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			req.AddCookie(c)

			claims, err := cm.ValidateRequest(req)
			require.NoError(t, err)
			assert.Equal(t, "user-42", claims.Subject)
			assert.Equal(t, issued.Claims.ID, claims.ID)
			role, ok := claims.GetString("role")
			assert.True(t, ok)
			assert.Equal(t, "admin", role)
		})
	}
}

func TestValidateRequest_SecurityEdgeCases(t *testing.T) {
	issuer, validator := newEd25519IssuerAndValidator(t, testNow)
	cm, err := NewCookieManager(WithIssuer(issuer), WithValidator(validator))
	require.NoError(t, err)

	t.Run("missing cookie", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		_, err := cm.ValidateRequest(req)
		assert.ErrorIs(t, err, ErrMissingCookie)
		assert.Equal(t, ErrorTypeMissingCookie, ClassifyError(err))
	})

	t.Run("empty cookie value", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: DefaultCookieName, Value: ""})
		_, err := cm.ValidateRequest(req)
		assert.ErrorIs(t, err, ErrMissingCookie)
	})

	t.Run("duplicate cookie rejected", func(t *testing.T) {
		w := httptest.NewRecorder()
		issued, err := cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-1"})
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: DefaultCookieName, Value: issued.Token})
		req.AddCookie(&http.Cookie{Name: DefaultCookieName, Value: issued.Token})

		_, err = cm.ValidateRequest(req)
		assert.ErrorIs(t, err, ErrDuplicateCookie)
		assert.Equal(t, ErrorTypeDuplicateCookie, ClassifyError(err))
	})

	t.Run("oversized incoming cookie rejected before jwt parsing", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: DefaultCookieName, Value: strings.Repeat("a", MaxCookieBytes+1)})

		_, err := cm.ValidateRequest(req)
		assert.ErrorIs(t, err, ErrCookieTooLarge)
		assert.Equal(t, ErrorTypeCookieTooLarge, ClassifyError(err))
	})

	t.Run("oversized outgoing cookie rejected without writing header", func(t *testing.T) {
		w := httptest.NewRecorder()
		_, err := cm.SetCookie(w, gojwt.IssueRequest{
			Subject: "user-1",
			Custom:  map[string]any{"blob": strings.Repeat("x", MaxCookieBytes)},
		})
		assert.ErrorIs(t, err, ErrCookieTooLarge)
		assert.Empty(t, w.Result().Cookies())
	})

	t.Run("nil request and nil writer", func(t *testing.T) {
		_, err := cm.ValidateRequest(nil)
		assert.ErrorIs(t, err, ErrInvalidConfig)

		_, err = cm.SetCookie(nil, gojwt.IssueRequest{Subject: "user-1"})
		assert.ErrorIs(t, err, ErrInvalidConfig)

		err = cm.ClearCookie(nil)
		assert.ErrorIs(t, err, ErrInvalidConfig)
	})

	t.Run("SetCookie and ClearCookie ensure Cache-Control no-store", func(t *testing.T) {
		w := httptest.NewRecorder()
		_, err := cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-1"})
		require.NoError(t, err)
		assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))

		w2 := httptest.NewRecorder()
		w2.Header().Set("Cache-Control", "private")
		require.NoError(t, cm.ClearCookie(w2))
		assert.Equal(t, "private, no-store", w2.Header().Get("Cache-Control"))

		w3 := httptest.NewRecorder()
		w3.Header().Set("Cache-Control", "private, NO-STORE")
		require.NoError(t, cm.ClearCookie(w3))
		assert.Equal(t, "private, NO-STORE", w3.Header().Get("Cache-Control"))
	})

	t.Run("nil CookieManager receiver", func(t *testing.T) {
		var nilCM *CookieManager
		assert.Equal(t, "", nilCM.CookieName())

		_, err := nilCM.SetCookie(httptest.NewRecorder(), gojwt.IssueRequest{Subject: "u"})
		assert.ErrorIs(t, err, ErrIssuerNotConfigured)

		_, err = nilCM.ValidateRequest(httptest.NewRequest(http.MethodGet, "/", nil))
		assert.ErrorIs(t, err, ErrValidatorNotConfigured)

		err = nilCM.ClearCookie(httptest.NewRecorder())
		assert.ErrorIs(t, err, ErrInvalidConfig)
	})
}

func TestClearCookie(t *testing.T) {
	issuer, _ := newEd25519IssuerAndValidator(t, testNow)
	cm, err := NewCookieManager(
		WithIssuer(issuer),
		WithCookieName("__Host-Http-session"),
		WithPartitioned(true),
	)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	require.NoError(t, cm.ClearCookie(w))

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	c := cookies[0]
	assert.Equal(t, "__Host-Http-session", c.Name)
	assert.Equal(t, "", c.Value)
	assert.Equal(t, -1, c.MaxAge)
	assert.True(t, c.Expires.Equal(time.Unix(0, 0).UTC()))
	assert.True(t, c.Secure)
	assert.True(t, c.HttpOnly)
	assert.True(t, c.Partitioned)
	assert.Equal(t, "/", c.Path)
	assert.Equal(t, "", c.Domain)
}

func TestKeyRotation(t *testing.T) {
	pubOld, privOld, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubNew, privNew, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	oldIssuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
		Issuer:   testIssuer,
		Audience: testAudience,
		KeyID:    "key-old",
		Signer:   privOld,
	}, gojwt.WithIssuerClock(testNow))
	require.NoError(t, err)

	newIssuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
		Issuer:   testIssuer,
		Audience: testAudience,
		KeyID:    "key-new",
		Signer:   privNew,
	}, gojwt.WithIssuerClock(testNow))
	require.NoError(t, err)

	kp, err := gojwt.NewStaticKeyProvider(map[string]crypto.PublicKey{
		"key-old": pubOld,
		"key-new": pubNew,
	})
	require.NoError(t, err)

	validator, err := gojwt.NewValidator(gojwt.ValidatorConfig{
		Issuer:      testIssuer,
		Audience:    testAudience,
		KeyProvider: kp,
	}, gojwt.WithValidatorClock(testNow))
	require.NoError(t, err)

	oldCM, err := NewCookieManager(WithIssuer(oldIssuer))
	require.NoError(t, err)
	newCM, err := NewCookieManager(WithIssuer(newIssuer), WithValidator(validator))
	require.NoError(t, err)

	// Issue with old key, verify with rotated validator.
	wOld := httptest.NewRecorder()
	_, err = oldCM.SetCookie(wOld, gojwt.IssueRequest{Subject: "user-old"})
	require.NoError(t, err)

	reqOld := httptest.NewRequest(http.MethodGet, "/", nil)
	reqOld.AddCookie(wOld.Result().Cookies()[0])
	claimsOld, err := newCM.ValidateRequest(reqOld)
	require.NoError(t, err)
	assert.Equal(t, "user-old", claimsOld.Subject)

	// Issue with new key, verify with rotated validator.
	wNew := httptest.NewRecorder()
	_, err = newCM.SetCookie(wNew, gojwt.IssueRequest{Subject: "user-new"})
	require.NoError(t, err)

	reqNew := httptest.NewRequest(http.MethodGet, "/", nil)
	reqNew.AddCookie(wNew.Result().Cookies()[0])
	claimsNew, err := newCM.ValidateRequest(reqNew)
	require.NoError(t, err)
	assert.Equal(t, "user-new", claimsNew.Subject)
}

func TestMiddleware(t *testing.T) {
	issuer, validator := newEd25519IssuerAndValidator(t, testNow)
	issuerOnlyCM, err := NewCookieManager(WithIssuer(issuer))
	require.NoError(t, err)

	_, err = NewMiddleware(MiddlewareConfig{})
	assert.ErrorIs(t, err, ErrInvalidConfig)

	_, err = NewMiddleware(MiddlewareConfig{Manager: issuerOnlyCM})
	assert.ErrorIs(t, err, ErrValidatorNotConfigured)

	cm, err := NewCookieManager(WithIssuer(issuer), WithValidator(validator))
	require.NoError(t, err)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	mw, err := NewMiddleware(MiddlewareConfig{
		Manager: cm,
		Logger:  logger,
		Skip: func(r *http.Request) bool {
			return r.Method == http.MethodGet && r.URL.Path == "/healthz"
		},
	})
	require.NoError(t, err)

	var gotClaims *gojwt.Claims
	protected := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := gojwt.ClaimsFromContext(r.Context())
		gotClaims = c
		w.WriteHeader(http.StatusOK)
	}))

	// Skipped route bypasses auth.
	recSkip := httptest.NewRecorder()
	protected.ServeHTTP(recSkip, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	assert.Equal(t, http.StatusOK, recSkip.Code)
	assert.Nil(t, gotClaims)

	// Missing cookie -> 401 empty body, safe log without query secrets, capped path, BiDi/control chars stripped.
	longPath := "/" + strings.Repeat("a", 500) + "\u202e\u2028"
	recMissing := httptest.NewRecorder()
	protected.ServeHTTP(recMissing, httptest.NewRequest(http.MethodGet, longPath+"?secret=neverlog", nil))
	assert.Equal(t, http.StatusUnauthorized, recMissing.Code)
	assert.Empty(t, recMissing.Body.Bytes())
	assert.Contains(t, logBuf.String(), `"error_type":"missing_cookie"`)
	assert.NotContains(t, logBuf.String(), "neverlog")
	assert.NotContains(t, logBuf.String(), "\u202e")
	assert.NotContains(t, logBuf.String(), "\u2028")
	assert.NotContains(t, logBuf.String(), strings.Repeat("a", 300))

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

	// Valid cookie -> 200 with claims in context.
	reqOK := httptest.NewRequest(http.MethodGet, "/api", nil)
	reqOK.AddCookie(wIss.Result().Cookies()[0])
	recOK := httptest.NewRecorder()
	protected.ServeHTTP(recOK, reqOK)
	assert.Equal(t, http.StatusOK, recOK.Code)
	require.NotNil(t, gotClaims)
	assert.Equal(t, "user-99", gotClaims.Subject)

	// Custom ErrorHandler.
	var customType ErrorType
	mwCustom, err := NewMiddleware(MiddlewareConfig{
		Manager: cm,
		Logger:  logger,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, errType ErrorType, err error) {
			customType = errType
			http.Error(w, string(errType), http.StatusForbidden)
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

func TestClassifyError(t *testing.T) {
	assert.Equal(t, ErrorType(""), ClassifyError(nil))
	assert.Equal(t, ErrorTypeMissingCookie, ClassifyError(ErrMissingCookie))
	assert.Equal(t, ErrorTypeDuplicateCookie, ClassifyError(ErrDuplicateCookie))
	assert.Equal(t, ErrorTypeCookieTooLarge, ClassifyError(ErrCookieTooLarge))
	assert.Equal(t, ErrorTypeInternal, ClassifyError(ErrValidatorNotConfigured))
	assert.Equal(t, ErrorType(gojwt.ErrorTypeTokenExpired), ClassifyError(gojwt.ErrTokenExpired))
	assert.Equal(t, ErrorTypeInternal, ClassifyError(errors.New("unexpected")))
	assert.Equal(t, ErrorTypeInternal, ClassifyError(context.Canceled))
}
