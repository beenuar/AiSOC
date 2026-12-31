package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/beenuar/aisoc/enrichment/internal/handler"
	"github.com/beenuar/aisoc/enrichment/internal/tenantauth"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/rs/zerolog/log"
)

// resolveCORSOrigins reads “AISOC_CORS_ORIGINS“ (canonical) / “CORS_ORIGINS“
// (legacy alias) so operators can lock the allow-list down per-deploy without
// shipping a new image. /enrich is back-end-to-back-end (services/api calls us),
// not browser-facing, so the default is conservative but not strict.
func resolveCORSOrigins() []string {
	// AISOC_PUBLIC_URL is the addresses people open the console at: the one
	// setting an install names its address in, used when no allow-list is
	// configured. A browser's Origin never ends in a slash, so one written
	// with it is trimmed or it would never match.
	for _, env := range []string{"AISOC_CORS_ORIGINS", "CORS_ORIGINS", "AISOC_PUBLIC_URL"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			parts := strings.Split(v, ",")
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				if s := strings.TrimRight(strings.TrimSpace(p), "/"); s != "" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return []string{
		"http://localhost:3000",
		"http://localhost:3001",
		"http://127.0.0.1:3000",
		"http://127.0.0.1:3001",
	}
}

// Server wraps the HTTP server for the enrichment service.
type Server struct {
	httpServer *http.Server
}

// New creates and configures the HTTP server.
func New(port string, h *handler.Handler) *Server {
	r := chi.NewRouter()
	metrics := newRequestMetrics()

	// Middlewares
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	// Outside the recoverer so a panic is counted as the 500 it becomes.
	r.Use(metrics.middleware)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(30 * time.Second))
	// /enrich is back-end-to-back-end; AllowCredentials stays false so wildcard
	// is technically safe, but we still resolve the allow-list from env so
	// production deploys can constrain it without code changes.
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   resolveCORSOrigins(),
		AllowedMethods:   []string{"GET", "POST", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-Request-ID"},
		ExposedHeaders:   []string{"X-Request-ID"},
		AllowCredentials: false,
		MaxAge:           300,
	}))

	// Routes. /health stays open — it carries no tenant data and the
	// compose healthcheck has no credential. The enrichment routes sit
	// behind tenant auth (GHSA-qf6m-hgwv-65f9): they used to authenticate
	// nobody, and the console's Next rewrites had made them same-origin
	// reachable from any browser that could reach the console, spending
	// the deployment's provider quota with no account at all. CORS is a
	// browser-origin policy, not authentication; the middleware resolves a
	// console session or a service token + declared tenant, and the
	// handlers key the rate limiter on that identity rather than on a
	// body field the caller invents.
	r.Get("/health", h.Health)
	// Bearer-gated by METRICS_TOKEN, open only in development.
	r.Get("/metrics", metrics.handler)
	r.Group(func(gr chi.Router) {
		gr.Use(tenantauth.Middleware)
		gr.Post("/enrich", h.EnrichIOC)
		gr.Post("/enrich/bulk", h.BulkEnrich)
	})

	return &Server{
		httpServer: &http.Server{
			Addr:         fmt.Sprintf(":%s", port),
			Handler:      r,
			ReadTimeout:  15 * time.Second,
			WriteTimeout: 60 * time.Second,
			IdleTimeout:  120 * time.Second,
		},
	}
}

// Start begins listening on the configured port.
func (s *Server) Start() error {
	log.Info().Str("addr", s.httpServer.Addr).Msg("Enrichment service listening")
	return s.httpServer.ListenAndServe()
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}
