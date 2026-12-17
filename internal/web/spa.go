package web

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/chitonscan/chitonscan/internal/config"
	"github.com/chitonscan/chitonscan/internal/problem"
)

// The built assets of the single-page application. A placeholder is committed, so that a Go build needs no Node.
//
//go:embed all:ui/dist
var assets embed.FS

// spa serves the assets, and index.html for any path that is not a file, so that a client-side route works on reload.
// Hashed asset names are cached for a year; index.html is not cached. When index.html is missing, because only the
// placeholder is there, the routes of the UI answer 503; /ui/api and /auth are not affected.
func (s *Server) spa() http.Handler {
	dist, err := fs.Sub(assets, "ui/dist")
	if err != nil {
		panic(err) // the directory is embedded
	}
	return spaOf(dist)
}

// spaOf serves the built application from dist.
func spaOf(dist fs.FS) http.Handler {
	files := http.FileServerFS(dist)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			problem.Write(w, problem.New(problem.NotFound), config.RetryAfter)
			return
		}
		if _, err := fs.Stat(dist, "index.html"); err != nil {
			problem.Write(w, problem.With(problem.DependencyUnavailable, "ui"), config.RetryAfter)
			return
		}
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if info, err := fs.Stat(dist, name); name != "" && err == nil && !info.IsDir() {
			if strings.HasPrefix(name, "assets/") { // names with a hash in them
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			files.ServeHTTP(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r2)
	})
}
