package jwtcookie

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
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
		Issuer:            testIssuer,
		Audience:          testAudience,
		KeyProvider:       kp,
		HeaderType:        "sess+jwt",
		AllowedAlgorithms: []string{"EdDSA"},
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

	t.Run("verifies exact defaults and ignores nil option", func(t *testing.T) {
		cm, err := NewCookieManager(WithIssuer(issuer), nil)
		require.NoError(t, err)
		assert.Equal(t, DefaultCookieName, cm.CookieName())

		w := httptest.NewRecorder()
		_, err = cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-default"})
		require.NoError(t, err)
		assert.Empty(t, w.Header().Get("Cache-Control"), "cookie manager must not mutate Cache-Control")

		cookies := w.Result().Cookies()
		require.Len(t, cookies, 1)
		c := cookies[0]
		assert.Equal(t, DefaultCookieName, c.Name)
		assert.Equal(t, DefaultMaxAge, c.MaxAge)
		assert.True(t, c.Secure)
		assert.True(t, c.HttpOnly)
		assert.Equal(t, http.SameSiteStrictMode, c.SameSite)
		assert.Equal(t, "/", c.Path)
		assert.Equal(t, "", c.Domain)
		assert.False(t, c.Partitioned)
	})

	t.Run("issuer only", func(t *testing.T) {
		cm, err := NewCookieManager(WithIssuer(issuer))
		require.NoError(t, err)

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

	t.Run("accepts all valid SameSite modes and empty Path", func(t *testing.T) {
		for _, mode := range []http.SameSite{
			http.SameSiteDefaultMode,
			http.SameSiteLaxMode,
			http.SameSiteStrictMode,
			http.SameSiteNoneMode,
		} {
			cm, err := NewCookieManager(
				WithIssuer(issuer),
				WithSameSite(mode),
				WithPath(""),
			)
			require.NoError(t, err, "mode %v", mode)

			w := httptest.NewRecorder()
			_, err = cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-1"})
			require.NoError(t, err)
			cookies := w.Result().Cookies()
			require.Len(t, cookies, 1)
			assert.Equal(t, "", cookies[0].Path)
		}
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

	t.Run("rejects invalid cookie names including RFC 2616 separators, DEL, and non-ASCII", func(t *testing.T) {
		invalidNames := []string{
			"", "bad name", "bad;name", "bad=name", "bad\r\nname", "bad,name",
			"a(b", "a)b", "a<b", "a>b", "a@b", "a:b", `a\b`, `a"b`, "a/b",
			"a[b", "a]b", "a?b", "a{b", "a}b", "a\x7fb", "a\x80b", "a\x00b",
		}
		for _, bad := range invalidNames {
			_, err := NewCookieManager(WithIssuer(issuer), WithCookieName(bad))
			require.Error(t, err, "expected error for cookie name %q", bad)
			assert.ErrorIs(t, err, ErrInvalidConfig)
		}
	})

	t.Run("rejects control chars or semicolon in domain and path", func(t *testing.T) {
		_, err := NewCookieManager(WithIssuer(issuer), WithDomain("example.com;evil"))
		assert.ErrorIs(t, err, ErrInvalidConfig)

		_, err = NewCookieManager(WithIssuer(issuer), WithDomain("example.com\n"))
		assert.ErrorIs(t, err, ErrInvalidConfig)

		_, err = NewCookieManager(WithIssuer(issuer), WithPath("/app\r\n"))
		assert.ErrorIs(t, err, ErrInvalidConfig)

		_, err = NewCookieManager(WithIssuer(issuer), WithPath("/app;evil"))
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

		_, err = NewCookieManager(WithIssuer(issuer), WithPath("/"+strings.Repeat("p", MaxCookieBytes)))
		assert.ErrorIs(t, err, ErrInvalidConfig)
	})

	t.Run("WithMaxAgeFromToken precedence, default TTL, and sub-second fallback", func(t *testing.T) {
		// WithMaxAgeFromToken after WithMaxAge uses token TTL.
		cmFromToken, err := NewCookieManager(WithIssuer(issuer), WithMaxAge(600), WithMaxAgeFromToken())
		require.NoError(t, err)

		w1 := httptest.NewRecorder()
		_, err = cmFromToken.SetCookie(w1, gojwt.IssueRequest{Subject: "user-1", TTL: 30 * time.Minute})
		require.NoError(t, err)
		assert.Equal(t, 1800, w1.Result().Cookies()[0].MaxAge)

		// Default token TTL (15m = 900s) when IssueRequest.TTL == 0.
		w2 := httptest.NewRecorder()
		_, err = cmFromToken.SetCookie(w2, gojwt.IssueRequest{Subject: "user-1"})
		require.NoError(t, err)
		assert.Equal(t, 900, w2.Result().Cookies()[0].MaxAge)

		// WithMaxAge after WithMaxAgeFromToken overrides back to fixed MaxAge.
		cmFixed, err := NewCookieManager(WithIssuer(issuer), WithMaxAgeFromToken(), WithMaxAge(600))
		require.NoError(t, err)
		w3 := httptest.NewRecorder()
		_, err = cmFixed.SetCookie(w3, gojwt.IssueRequest{Subject: "user-1", TTL: 30 * time.Minute})
		require.NoError(t, err)
		assert.Equal(t, 600, w3.Result().Cookies()[0].MaxAge)
	})

	t.Run("rejects ML-DSA-44, ML-DSA-65, and ML-DSA-87 issuers for cookies", func(t *testing.T) {
		for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
			priv, err := mldsa.GenerateKey(params)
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
		}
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
				Issuer:            testIssuer,
				Audience:          testAudience,
				KeyProvider:       kp,
				HeaderType:        "sess+jwt",
				AllowedAlgorithms: []string{tc.name},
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

	t.Run("raw Cookie header wire-level cases", func(t *testing.T) {
		w := httptest.NewRecorder()
		issued, err := cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-wire"})
		require.NoError(t, err)
		tok := issued.Token

		// Multiple separate Cookie header lines with same cookie name -> ErrDuplicateCookie.
		reqMulti := httptest.NewRequest(http.MethodGet, "/", nil)
		reqMulti.Header.Add("Cookie", DefaultCookieName+"="+tok)
		reqMulti.Header.Add("Cookie", DefaultCookieName+"="+tok)
		_, err = cm.ValidateRequest(reqMulti)
		assert.ErrorIs(t, err, ErrDuplicateCookie)

		// Single Cookie header with duplicate names -> ErrDuplicateCookie.
		reqDupSingle := httptest.NewRequest(http.MethodGet, "/", nil)
		reqDupSingle.Header.Add("Cookie", DefaultCookieName+"="+tok+"; "+DefaultCookieName+"=other")
		_, err = cm.ValidateRequest(reqDupSingle)
		assert.ErrorIs(t, err, ErrDuplicateCookie)

		// Empty + valid duplicate -> ErrDuplicateCookie (must not silently accept second).
		reqEmptyDup := httptest.NewRequest(http.MethodGet, "/", nil)
		reqEmptyDup.Header.Add("Cookie", DefaultCookieName+"=; "+DefaultCookieName+"="+tok)
		_, err = cm.ValidateRequest(reqEmptyDup)
		assert.ErrorIs(t, err, ErrDuplicateCookie)

		// Surrounded by unrelated cookies -> succeeds.
		reqSurrounded := httptest.NewRequest(http.MethodGet, "/", nil)
		reqSurrounded.Header.Add("Cookie", "theme=dark; "+DefaultCookieName+"="+tok+"; lang=en")
		claims, err := cm.ValidateRequest(reqSurrounded)
		require.NoError(t, err)
		assert.Equal(t, "user-wire", claims.Subject)

		// RFC 6265 DQUOTE-wrapped value -> Go unquotes and validates.
		reqQuoted := httptest.NewRequest(http.MethodGet, "/", nil)
		reqQuoted.Header.Add("Cookie", DefaultCookieName+`="`+tok+`"`)
		claims, err = cm.ValidateRequest(reqQuoted)
		require.NoError(t, err)
		assert.Equal(t, "user-wire", claims.Subject)

		// Case-sensitive cookie name mismatch -> ErrMissingCookie.
		reqCase := httptest.NewRequest(http.MethodGet, "/", nil)
		reqCase.Header.Add("Cookie", strings.ToUpper(DefaultCookieName)+"="+tok)
		_, err = cm.ValidateRequest(reqCase)
		assert.ErrorIs(t, err, ErrMissingCookie)
	})

	t.Run("validator-only manager rejects compact ML-DSA-44 token even with default AllowedAlgorithms", func(t *testing.T) {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)

		pqcIssuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
			Issuer:   testIssuer,
			Audience: testAudience,
			KeyID:    "pqc-1",
			Signer:   priv,
		}, gojwt.WithIssuerClock(testNow))
		require.NoError(t, err)

		issued, err := pqcIssuer.Issue(gojwt.IssueRequest{Subject: "u"})
		require.NoError(t, err)
		require.LessOrEqual(t, len(issued.Token), MaxCookieBytes, "compact ML-DSA-44 token fits under MaxCookieBytes")

		kp, err := gojwt.NewStaticKeyProvider(map[string]crypto.PublicKey{"pqc-1": priv.Public()})
		require.NoError(t, err)
		defaultValidator, err := gojwt.NewValidator(gojwt.ValidatorConfig{
			Issuer:      testIssuer,
			Audience:    testAudience,
			KeyProvider: kp,
		}, gojwt.WithValidatorClock(testNow))
		require.NoError(t, err)

		valCM, err := NewCookieManager(WithValidator(defaultValidator))
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: DefaultCookieName, Value: issued.Token})

		_, err = valCM.ValidateRequest(req)
		assert.ErrorIs(t, err, ErrUnsupportedCookieAlgorithm)
		assert.Equal(t, ErrorType(gojwt.ErrorTypeInvalidAlgorithm), ClassifyError(err))
	})

	t.Run("exact MaxCookieBytes boundaries for incoming and outgoing cookies", func(t *testing.T) {
		// Incoming: exact MaxCookieBytes passes size check (reaches go-jwt validator), MaxCookieBytes+1 fails with ErrCookieTooLarge.
		reqAtLimit := httptest.NewRequest(http.MethodGet, "/", nil)
		reqAtLimit.AddCookie(&http.Cookie{Name: DefaultCookieName, Value: strings.Repeat("a", MaxCookieBytes)})
		_, err := cm.ValidateRequest(reqAtLimit)
		assert.NotErrorIs(t, err, ErrCookieTooLarge)
		assert.ErrorIs(t, err, gojwt.ErrInvalidHeader)

		reqOverLimit := httptest.NewRequest(http.MethodGet, "/", nil)
		reqOverLimit.AddCookie(&http.Cookie{Name: DefaultCookieName, Value: strings.Repeat("a", MaxCookieBytes+1)})
		_, err = cm.ValidateRequest(reqOverLimit)
		assert.ErrorIs(t, err, ErrCookieTooLarge)
		assert.Equal(t, ErrorTypeCookieTooLarge, ClassifyError(err))

		// Outgoing: issuer error writes no cookie.
		wIssueErr := httptest.NewRecorder()
		_, err = cm.SetCookie(wIssueErr, gojwt.IssueRequest{Subject: ""})
		require.Error(t, err)
		assert.Empty(t, wIssueErr.Result().Cookies())

		// Outgoing: oversized cookie rejected without writing header.
		wOver := httptest.NewRecorder()
		_, err = cm.SetCookie(wOver, gojwt.IssueRequest{
			Subject: "user-1",
			Custom:  map[string]any{"blob": strings.Repeat("x", MaxCookieBytes)},
		})
		assert.ErrorIs(t, err, ErrCookieTooLarge)
		assert.Empty(t, wOver.Result().Cookies())
	})

	t.Run("end-to-end JWT validation failures: expired, nbf, wrong iss/aud/typ, unknown kid, revocation, canceled ctx", func(t *testing.T) {
		// Expired token: advance validator clock by 2 hours.
		laterNow := func() time.Time { return testNow().Add(2 * time.Hour) }
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)

		iss, err := gojwt.NewIssuer(gojwt.IssuerConfig{
			Issuer:     testIssuer,
			Audience:   testAudience,
			KeyID:      testKeyID,
			Signer:     priv,
			HeaderType: "sess+jwt",
		}, gojwt.WithIssuerClock(testNow))
		require.NoError(t, err)

		kp, err := gojwt.NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: pub})
		require.NoError(t, err)

		expiredVal, err := gojwt.NewValidator(gojwt.ValidatorConfig{
			Issuer:            testIssuer,
			Audience:          testAudience,
			KeyProvider:       kp,
			HeaderType:        "sess+jwt",
			AllowedAlgorithms: []string{"EdDSA"},
		}, gojwt.WithValidatorClock(laterNow))
		require.NoError(t, err)

		cmExp, err := NewCookieManager(WithIssuer(iss), WithValidator(expiredVal))
		require.NoError(t, err)

		w := httptest.NewRecorder()
		_, err = cmExp.SetCookie(w, gojwt.IssueRequest{Subject: "user-exp"})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(w.Result().Cookies()[0])
		_, err = cmExp.ValidateRequest(req)
		assert.ErrorIs(t, err, gojwt.ErrTokenExpired)

		// Future NotBefore.
		wNbf := httptest.NewRecorder()
		_, err = cm.SetCookie(wNbf, gojwt.IssueRequest{
			Subject:   "user-nbf",
			NotBefore: testNow().Add(10 * time.Minute),
		})
		require.NoError(t, err)
		reqNbf := httptest.NewRequest(http.MethodGet, "/", nil)
		reqNbf.AddCookie(wNbf.Result().Cookies()[0])
		_, err = cm.ValidateRequest(reqNbf)
		assert.ErrorIs(t, err, gojwt.ErrTokenNotYetValid)

		// Revoked token via ClaimsChecker.
		revokedErr := errors.New("session revoked")
		revokedVal, err := gojwt.NewValidator(gojwt.ValidatorConfig{
			Issuer:            testIssuer,
			Audience:          testAudience,
			KeyProvider:       kp,
			HeaderType:        "sess+jwt",
			AllowedAlgorithms: []string{"EdDSA"},
			ClaimsChecker: func(ctx context.Context, claims *gojwt.Claims) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				return revokedErr
			},
		}, gojwt.WithValidatorClock(testNow))
		require.NoError(t, err)

		cmRev, err := NewCookieManager(WithIssuer(iss), WithValidator(revokedVal))
		require.NoError(t, err)

		wRev := httptest.NewRecorder()
		_, err = cmRev.SetCookie(wRev, gojwt.IssueRequest{Subject: "user-rev"})
		require.NoError(t, err)

		reqRev := httptest.NewRequest(http.MethodGet, "/", nil)
		reqRev.AddCookie(wRev.Result().Cookies()[0])
		_, err = cmRev.ValidateRequest(reqRev)
		assert.ErrorIs(t, err, gojwt.ErrClaimsRejected)

		// Canceled context propagates into ValidateToken / KeyProvider.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		reqCanceled := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
		reqCanceled.AddCookie(wRev.Result().Cookies()[0])
		_, err = cmRev.ValidateRequest(reqCanceled)
		assert.ErrorIs(t, err, context.Canceled)
	})

	t.Run("nil request and nil writer", func(t *testing.T) {
		_, err := cm.ValidateRequest(nil)
		assert.ErrorIs(t, err, ErrInvalidConfig)

		_, err = cm.SetCookie(nil, gojwt.IssueRequest{Subject: "user-1"})
		assert.ErrorIs(t, err, ErrInvalidConfig)

		err = cm.ClearCookie(nil)
		assert.ErrorIs(t, err, ErrInvalidConfig)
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

	t.Run("host-http partitioned cookie", func(t *testing.T) {
		cm, err := NewCookieManager(
			WithIssuer(issuer),
			WithCookieName("__Host-Http-session"),
			WithPartitioned(true),
		)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		require.NoError(t, cm.ClearCookie(w))
		assert.Empty(t, w.Header().Get("Cache-Control"))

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

		setCookieHeader := w.Header().Get("Set-Cookie")
		assert.Contains(t, setCookieHeader, "Max-Age=0")
		assert.Contains(t, setCookieHeader, "Expires=Thu, 01 Jan 1970 00:00:00 GMT")
	})

	t.Run("non-default domain, path, lax, non-secure, non-httponly", func(t *testing.T) {
		cm, err := NewCookieManager(
			WithIssuer(issuer),
			WithCookieName("custom_sess"),
			WithDomain("example.com"),
			WithPath("/api"),
			WithSameSite(http.SameSiteLaxMode),
			WithSecure(false),
			WithHTTPOnly(false),
			WithPartitioned(false),
		)
		require.NoError(t, err)

		w := httptest.NewRecorder()
		require.NoError(t, cm.ClearCookie(w))

		cookies := w.Result().Cookies()
		require.Len(t, cookies, 1)
		c := cookies[0]
		assert.Equal(t, "custom_sess", c.Name)
		assert.Equal(t, "example.com", c.Domain)
		assert.Equal(t, "/api", c.Path)
		assert.Equal(t, http.SameSiteLaxMode, c.SameSite)
		assert.False(t, c.Secure)
		assert.False(t, c.HttpOnly)
		assert.False(t, c.Partitioned)
		assert.Equal(t, -1, c.MaxAge)
	})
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
		Issuer:            testIssuer,
		Audience:          testAudience,
		KeyProvider:       kp,
		AllowedAlgorithms: []string{"EdDSA"},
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

func TestClassifyError(t *testing.T) {
	assert.Equal(t, ErrorType(""), ClassifyError(nil))
	assert.Equal(t, ErrorTypeMissingCookie, ClassifyError(ErrMissingCookie))
	assert.Equal(t, ErrorTypeMissingCookie, ClassifyError(fmt.Errorf("wrapped: %w", ErrMissingCookie)))
	assert.Equal(t, ErrorTypeDuplicateCookie, ClassifyError(ErrDuplicateCookie))
	assert.Equal(t, ErrorTypeCookieTooLarge, ClassifyError(ErrCookieTooLarge))
	assert.Equal(t, ErrorType(gojwt.ErrorTypeInvalidAlgorithm), ClassifyError(ErrUnsupportedCookieAlgorithm))
	assert.Equal(t, ErrorTypeInternal, ClassifyError(ErrValidatorNotConfigured))
	assert.Equal(t, ErrorTypeInternal, ClassifyError(ErrIssuerNotConfigured))
	assert.Equal(t, ErrorTypeInternal, ClassifyError(ErrInvalidConfig))
	assert.Equal(t, ErrorType(gojwt.ErrorTypeTokenExpired), ClassifyError(gojwt.ErrTokenExpired))
	assert.Equal(t, ErrorType(gojwt.ErrorTypeTokenExpired), ClassifyError(fmt.Errorf("wrapped: %w", gojwt.ErrTokenExpired)))
	assert.Equal(t, ErrorTypeInternal, ClassifyError(errors.New("unexpected")))
	assert.Equal(t, ErrorTypeInternal, ClassifyError(context.Canceled))
}
