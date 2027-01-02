package jwtcookie

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	gojwt "github.com/stfsy/go-jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConcurrency_SharedManagerAndMiddleware(t *testing.T) {
	issuer, validator := newEd25519IssuerAndValidator(t, testNow)
	cm, err := NewCookieManager(
		WithIssuer(issuer),
		WithValidator(validator),
		WithCookieName("__Host-Http-session"),
	)
	require.NoError(t, err)

	mw, err := NewMiddleware(MiddlewareConfig{Manager: cm})
	require.NoError(t, err)

	protected := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := gojwt.ClaimsFromContext(r.Context())
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("X-Subject", claims.Subject)
		w.WriteHeader(http.StatusOK)
	}))

	const workers = 32
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := range workers {
		go func(id int) {
			defer wg.Done()
			sub := fmt.Sprintf("user-%d", id)

			wSet := httptest.NewRecorder()
			issued, setErr := cm.SetCookie(wSet, gojwt.IssueRequest{
				Subject: sub,
				Custom:  map[string]any{"worker": id},
			})
			assert.NoError(t, setErr)
			if setErr != nil {
				return
			}

			cookies := wSet.Result().Cookies()
			assert.Len(t, cookies, 1)
			if len(cookies) != 1 {
				return
			}

			// Direct ValidateRequest
			reqVal := httptest.NewRequest(http.MethodGet, "/direct", nil)
			reqVal.AddCookie(cookies[0])
			claims, valErr := cm.ValidateRequest(reqVal)
			assert.NoError(t, valErr)
			if claims != nil {
				assert.Equal(t, sub, claims.Subject)
				assert.Equal(t, issued.Claims.ID, claims.ID)
			}

			// Middleware request
			reqMW := httptest.NewRequest(http.MethodGet, "/mw", nil)
			reqMW.AddCookie(cookies[0])
			recMW := httptest.NewRecorder()
			protected.ServeHTTP(recMW, reqMW)
			assert.Equal(t, http.StatusOK, recMW.Code)
			assert.Equal(t, sub, recMW.Header().Get("X-Subject"))

			// ClearCookie
			wClear := httptest.NewRecorder()
			assert.NoError(t, cm.ClearCookie(wClear))
			assert.Len(t, wClear.Result().Cookies(), 1)
		}(i)
	}

	wg.Wait()
}
