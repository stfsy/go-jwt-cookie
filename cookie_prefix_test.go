package jwtcookie

import (
	"net/http/httptest"
	"testing"

	gojwt "github.com/stfsy/go-jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCookiePrefix_Host(t *testing.T) {
	issuer, _ := newEd25519IssuerAndValidator(t, testNow)

	cm, err := NewCookieManager(
		WithIssuer(issuer),
		WithCookieName("__Host-jwt"),
		WithHTTPOnly(false), // allowed by __Host- spec
	)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	_, err = cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-1"})
	require.NoError(t, err)

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	c := cookies[0]
	assert.Equal(t, "__Host-jwt", c.Name)
	assert.True(t, c.Secure)
	assert.False(t, c.HttpOnly)
	assert.Equal(t, "/", c.Path)
	assert.Equal(t, "", c.Domain)
}

func TestCookiePrefix_Host_FailFastConflicts(t *testing.T) {
	issuer, _ := newEd25519IssuerAndValidator(t, testNow)

	_, err := NewCookieManager(WithIssuer(issuer), WithCookieName("__Host-jwt"), WithDomain("example.com"))
	assert.ErrorIs(t, err, ErrInvalidConfig)
	assert.Contains(t, err.Error(), "Domain")

	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__Host-jwt"), WithSecure(false))
	assert.ErrorIs(t, err, ErrInvalidConfig)
	assert.Contains(t, err.Error(), "Secure")

	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__Host-jwt"), WithPath("/subpath"))
	assert.ErrorIs(t, err, ErrInvalidConfig)
	assert.Contains(t, err.Error(), "Path")
}

func TestCookiePrefix_HostHttp(t *testing.T) {
	issuer, _ := newEd25519IssuerAndValidator(t, testNow)

	cm, err := NewCookieManager(
		WithIssuer(issuer),
		WithCookieName("__Host-Http-session"),
	)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	_, err = cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-1"})
	require.NoError(t, err)

	c := w.Result().Cookies()[0]
	assert.Equal(t, "__Host-Http-session", c.Name)
	assert.True(t, c.HttpOnly)
	assert.True(t, c.Secure)
	assert.Equal(t, "/", c.Path)
	assert.Equal(t, "", c.Domain)

	// Fail fast on conflicts
	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__Host-Http-session"), WithHTTPOnly(false))
	assert.ErrorIs(t, err, ErrInvalidConfig)
	assert.Contains(t, err.Error(), "HttpOnly")

	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__Host-Http-session"), WithDomain("example.com"))
	assert.ErrorIs(t, err, ErrInvalidConfig)

	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__Host-Http-session"), WithSecure(false))
	assert.ErrorIs(t, err, ErrInvalidConfig)

	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__Host-Http-session"), WithPath("/sub"))
	assert.ErrorIs(t, err, ErrInvalidConfig)
}

func TestCookiePrefix_Secure(t *testing.T) {
	issuer, _ := newEd25519IssuerAndValidator(t, testNow)

	cm, err := NewCookieManager(
		WithIssuer(issuer),
		WithCookieName("__Secure-jwt"),
		WithDomain("example.com"),
		WithPath("/api"),
	)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	_, err = cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-1"})
	require.NoError(t, err)

	c := w.Result().Cookies()[0]
	assert.Equal(t, "__Secure-jwt", c.Name)
	assert.True(t, c.Secure)
	assert.Equal(t, "/api", c.Path)
	assert.Equal(t, "example.com", c.Domain)

	// Fail fast when Secure=false
	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__Secure-jwt"), WithSecure(false))
	assert.ErrorIs(t, err, ErrInvalidConfig)
	assert.Contains(t, err.Error(), "Secure")
}

func TestCookiePrefix_Http(t *testing.T) {
	issuer, _ := newEd25519IssuerAndValidator(t, testNow)

	cm, err := NewCookieManager(
		WithIssuer(issuer),
		WithCookieName("__Http-session"),
		WithDomain("example.com"),
		WithPath("/api"),
	)
	require.NoError(t, err)

	w := httptest.NewRecorder()
	_, err = cm.SetCookie(w, gojwt.IssueRequest{Subject: "user-1"})
	require.NoError(t, err)

	c := w.Result().Cookies()[0]
	assert.Equal(t, "__Http-session", c.Name)
	assert.True(t, c.HttpOnly)
	assert.True(t, c.Secure)
	assert.Equal(t, "/api", c.Path)
	assert.Equal(t, "example.com", c.Domain)

	// Fail fast when Secure=false or HttpOnly=false
	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__Http-session"), WithSecure(false))
	assert.ErrorIs(t, err, ErrInvalidConfig)

	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__Http-session"), WithHTTPOnly(false))
	assert.ErrorIs(t, err, ErrInvalidConfig)
}

func TestCookiePrefix_CaseInsensitiveEnforcement(t *testing.T) {
	issuer, _ := newEd25519IssuerAndValidator(t, testNow)

	_, err := NewCookieManager(WithIssuer(issuer), WithCookieName("__host-session"), WithDomain("example.com"))
	assert.ErrorIs(t, err, ErrInvalidConfig)

	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__HOST-session"), WithPath("/api"))
	assert.ErrorIs(t, err, ErrInvalidConfig)

	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__Host-HTTP-session"), WithHTTPOnly(false))
	assert.ErrorIs(t, err, ErrInvalidConfig)

	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__secure-session"), WithSecure(false))
	assert.ErrorIs(t, err, ErrInvalidConfig)

	_, err = NewCookieManager(WithIssuer(issuer), WithCookieName("__http-session"), WithHTTPOnly(false))
	assert.ErrorIs(t, err, ErrInvalidConfig)
}
