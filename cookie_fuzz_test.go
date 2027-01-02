package jwtcookie

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"unicode/utf8"

	gojwt "github.com/stfsy/go-jwt"
)

func mustNewFuzzManager(f *testing.F) *CookieManager {
	f.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatalf("generate ed25519 key: %v", err)
	}
	issuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
		Issuer:   testIssuer,
		Audience: testAudience,
		KeyID:    testKeyID,
		Signer:   priv,
	}, gojwt.WithIssuerClock(testNow))
	if err != nil {
		f.Fatalf("new issuer: %v", err)
	}
	kp, err := gojwt.NewStaticKeyProvider(map[string]crypto.PublicKey{testKeyID: pub})
	if err != nil {
		f.Fatalf("new key provider: %v", err)
	}
	validator, err := gojwt.NewValidator(gojwt.ValidatorConfig{
		Issuer:      testIssuer,
		Audience:    testAudience,
		KeyProvider: kp,
	}, gojwt.WithValidatorClock(testNow))
	if err != nil {
		f.Fatalf("new validator: %v", err)
	}
	cm, err := NewCookieManager(WithIssuer(issuer), WithValidator(validator))
	if err != nil {
		f.Fatalf("new cookie manager: %v", err)
	}
	return cm
}

func FuzzSetCookie(f *testing.F) {
	f.Add("user-123", "role", "admin")
	f.Add("sub", "email", "test@example.com")
	f.Add("", "k", "v")

	cm := mustNewFuzzManager(f)

	f.Fuzz(func(t *testing.T, subject, key, val string) {
		if !utf8.ValidString(subject) || !utf8.ValidString(key) || !utf8.ValidString(val) {
			return
		}
		w := httptest.NewRecorder()
		custom := map[string]any{}
		if key != "" {
			custom[key] = val
		}
		_, err := cm.SetCookie(w, gojwt.IssueRequest{
			Subject: subject,
			Custom:  custom,
		})
		if err != nil {
			return
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}
		if len(cookies[0].String()) > MaxCookieBytes {
			t.Fatalf("cookie exceeded MaxCookieBytes: %d", len(cookies[0].String()))
		}
	})
}

func FuzzValidateRequest(f *testing.F) {
	f.Add("eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6ImtleS0xIn0.e30.sig")
	f.Add("invalid.token.value")
	f.Add("")

	cm := mustNewFuzzManager(f)

	f.Fuzz(func(t *testing.T, tokenValue string) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if tokenValue != "" {
			req.AddCookie(&http.Cookie{
				Name:  DefaultCookieName,
				Value: tokenValue,
			})
		}
		claims, err := cm.ValidateRequest(req)
		if err == nil && claims == nil {
			t.Fatal("ValidateRequest returned nil claims with nil error")
		}
	})
}

func FuzzRoundTrip(f *testing.F) {
	f.Add("user-1", "org", "acme")
	f.Add("user-2", "scope", "read")

	cm := mustNewFuzzManager(f)

	f.Fuzz(func(t *testing.T, subject, key, val string) {
		if !utf8.ValidString(subject) || !utf8.ValidString(key) || !utf8.ValidString(val) {
			return
		}
		w := httptest.NewRecorder()
		custom := map[string]any{}
		if key != "" {
			custom[key] = val
		}
		issued, err := cm.SetCookie(w, gojwt.IssueRequest{
			Subject: subject,
			Custom:  custom,
		})
		if err != nil {
			return
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(cookies[0])

		claims, err := cm.ValidateRequest(req)
		if err != nil {
			t.Fatalf("round-trip ValidateRequest failed: %v", err)
		}
		if claims.Subject != issued.Claims.Subject {
			t.Fatalf("subject mismatch: got %q, want %q", claims.Subject, issued.Claims.Subject)
		}
	})
}

func FuzzRawCookieHeader(f *testing.F) {
	f.Add("jwt_token=abc; jwt_token=def", "")
	f.Add("jwt_token=\"a.b.c\"", "jwt_token=x.y.z")
	f.Add("other=1; jwt_token=", "")

	cm := mustNewFuzzManager(f)

	f.Fuzz(func(t *testing.T, header1, header2 string) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if header1 != "" {
			req.Header.Add("Cookie", header1)
		}
		if header2 != "" {
			req.Header.Add("Cookie", header2)
		}
		claims, err := cm.ValidateRequest(req)
		if err == nil && claims == nil {
			t.Fatal("ValidateRequest returned nil claims with nil error")
		}
	})
}

func FuzzNewCookieManager(f *testing.F) {
	f.Add("__Host-session", "", "/", int(http.SameSiteStrictMode), 900, true, true, false)
	f.Add("__Secure-sess", "example.com", "/api", int(http.SameSiteLaxMode), 0, true, true, false)
	f.Add("bad;name", "example.com:8080", "relative", 99, -1, false, false, true)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatalf("generate ed25519 key: %v", err)
	}
	issuer, err := gojwt.NewIssuer(gojwt.IssuerConfig{
		Issuer:   testIssuer,
		Audience: testAudience,
		KeyID:    testKeyID,
		Signer:   priv,
	}, gojwt.WithIssuerClock(testNow))
	if err != nil {
		f.Fatalf("new issuer: %v", err)
	}
	_ = pub

	f.Fuzz(func(t *testing.T, name, domain, path string, sameSite, maxAge int, secure, httpOnly, partitioned bool) {
		cm, err := NewCookieManager(
			WithIssuer(issuer),
			WithCookieName(name),
			WithDomain(domain),
			WithPath(path),
			WithSameSite(http.SameSite(sameSite)),
			WithMaxAge(maxAge),
			WithSecure(secure),
			WithHTTPOnly(httpOnly),
			WithPartitioned(partitioned),
		)
		if err != nil {
			return
		}
		w := httptest.NewRecorder()
		_, err = cm.SetCookie(w, gojwt.IssueRequest{Subject: "fuzz-user"})
		if err != nil {
			return
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("expected 1 cookie, got %d", len(cookies))
		}
		if len(cookies[0].String()) > MaxCookieBytes {
			t.Fatalf("emitted cookie exceeded MaxCookieBytes: %d", len(cookies[0].String()))
		}
	})
}

func FuzzSanitizeLogValue(f *testing.F) {
	f.Add("normal/path", 256)
	f.Add("bad\r\n\u202e\u2028value", 16)
	f.Add("", 0)

	f.Fuzz(func(t *testing.T, s string, maxBytes int) {
		if maxBytes < 0 {
			maxBytes = 0
		}
		out := sanitizeLogValue(s, maxBytes)
		if maxBytes > 0 && len(out) > maxBytes {
			t.Fatalf("sanitized value exceeded maxBytes %d: got %d", maxBytes, len(out))
		}
	})
}
