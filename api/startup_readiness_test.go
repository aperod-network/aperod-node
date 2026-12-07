package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStartupReadinessMiddlewareBlocksPartialWalletState(t *testing.T) {
	s := &Server{syncing: 1}
	s.SetSyncProgress(100, 1000)
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})
	handler := s.startupReadinessMiddleware(next)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/address/test/utxos", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("wallet state during startup returned %d, want 503", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("Retry-After = %q, want 5", rec.Header().Get("Retry-After"))
	}
	if !strings.Contains(rec.Body.String(), "startup scan is still rebuilding") {
		t.Fatalf("startup response does not explain retry condition: %s", rec.Body.String())
	}
	if called {
		t.Fatal("partial wallet-state request reached the handler")
	}

	for _, request := range []struct {
		method string
		path   string
		body   string
	}{
		{method: http.MethodPost, path: "/", body: `{"jsonrpc":"2.0","method":"apr_walletBalance","id":1}`},
		{method: http.MethodGet, path: "/api/v1/wallet/history-transactions"},
	} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(request.method, request.path, strings.NewReader(request.body)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("wallet endpoint %s returned %d during startup, want 503", request.path, rec.Code)
		}
	}

	for _, path := range []string{"/api/v1/status", "/health", "/metrics"} {
		called = false
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if !called || rec.Code != http.StatusNoContent {
			t.Fatalf("safe startup endpoint %s was blocked: called=%v status=%d", path, called, rec.Code)
		}
	}

	called = false
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodOptions, "/api/v1/address/test/utxos", nil))
	if !called || rec.Code != http.StatusNoContent {
		t.Fatalf("CORS preflight was blocked: called=%v status=%d", called, rec.Code)
	}

	s.SetReady()
	called = false
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/address/test/utxos", nil))
	if !called || rec.Code != http.StatusNoContent {
		t.Fatalf("wallet-state request remained blocked after readiness: called=%v status=%d", called, rec.Code)
	}
}
