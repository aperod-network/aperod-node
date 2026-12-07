package api

import (
	"net/http"
	"sync/atomic"
)

// startupReadinessMiddleware prevents clients from observing partial chain
// indexes while the startup scan is rebuilding them. Status, health, metrics,
// and CORS preflight remain available so operators can monitor progress.
func (s *Server) startupReadinessMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions ||
			r.URL.Path == "/health" ||
			r.URL.Path == "/metrics" ||
			r.URL.Path == "/api/v1/status" ||
			atomic.LoadInt32(&s.syncing) == 0 {
			next.ServeHTTP(w, r)
			return
		}

		w.Header().Set("Retry-After", "5")
		writeJSONError(
			w,
			http.StatusServiceUnavailable,
			"node startup scan is still rebuilding chain indexes; retry after /api/v1/status reports syncing=false",
		)
	})
}
