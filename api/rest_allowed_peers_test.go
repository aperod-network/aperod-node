package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestREST_NetworkAllowedPeers_CRUDAndPinProtection(t *testing.T) {
	pinned := strings.Repeat("1", 64)
	dynamic := strings.Repeat("2", 64)
	store := map[string]bool{pinned: true}

	srv := NewServer("127.0.0.1:0", nil, nil, nil, nil)
	srv.SetAPIKey("test-api-key")
	srv.SetAllowedPeersGetFunc(func() []string {
		out := make([]string, 0, len(store))
		for k := range store {
			out = append(out, k)
		}
		return out
	})
	srv.SetAllowedPeersAddFunc(func(fp string) error {
		store[fp] = true
		return nil
	})
	srv.SetAllowedPeersRemoveFunc(func(fp string) (bool, error) {
		if fp == pinned {
			return false, errors.New("cannot remove static pinned allowed_peer from node.yaml")
		}
		if !store[fp] {
			return false, nil
		}
		delete(store, fp)
		return true, nil
	})

	doReq := func(method, path string, body any, withKey bool) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Host = "127.0.0.1:8545"
		req.RemoteAddr = "127.0.0.1:54321"
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if withKey {
			req.Header.Set("X-API-Key", "test-api-key")
		}
		rec := httptest.NewRecorder()
		srv.mux.ServeHTTP(rec, req)
		return rec
	}

	// Unauthorized POST rejected (401 or 403).
	if rec := doReq(http.MethodPost, "/api/v1/network/allowed-peers", map[string]string{"fingerprint": dynamic}, false); rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("expected 401/403 without key, got %d", rec.Code)
	}

	// Invalid fingerprint rejected with 400.
	if rec := doReq(http.MethodPost, "/api/v1/network/allowed-peers", map[string]string{"fingerprint": "bad"}, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad fingerprint, got %d", rec.Code)
	}

	// Add dynamic fingerprint -> 201.
	if rec := doReq(http.MethodPost, "/api/v1/network/allowed-peers", map[string]string{"fingerprint": dynamic}, true); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on add, got %d: %s", rec.Code, rec.Body.String())
	}

	// GET lists both.
	rec := doReq(http.MethodGet, "/api/v1/network/allowed-peers", nil, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), dynamic) {
		t.Fatalf("expected 200 containing dynamic fp, got %d: %s", rec.Code, rec.Body.String())
	}

	// DELETE pinned -> 403.
	if rec := doReq(http.MethodDelete, "/api/v1/network/allowed-peers/"+pinned, nil, true); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for pinned peer, got %d: %s", rec.Code, rec.Body.String())
	}

	// DELETE dynamic -> 200, second DELETE -> 404.
	if rec := doReq(http.MethodDelete, "/api/v1/network/allowed-peers/"+dynamic, nil, true); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on remove, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/api/v1/network/allowed-peers/"+dynamic, nil, true); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on second remove, got %d", rec.Code)
	}
}
