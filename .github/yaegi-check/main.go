// Command yaegi-check loads the plugin in the Yaegi interpreter, the way
// Traefik does, and sends it a few requests. Code that compiles with Go can
// still fail in Yaegi, and Traefik would then fail to load the middleware.
//
// Run it with `yaegi run` from a GOPATH that holds this repository at
// src/github.com/Vandebron/traefik-cloudflare-plugin (see
// .github/workflows/yaegi.yml). The directory starts with a dot, so
// `go test ./...`, `go vet ./...` and gosec skip it.
package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"

	plugin "github.com/Vandebron/traefik-cloudflare-plugin"
)

type request struct {
	name       string
	remoteAddr string
	headers    map[string]string
	wantCode   int
	wantRealIP string
}

func main() {
	// Count with integers: Yaegi v0.16.3 mishandles `x = f(...) || x` and can
	// stop main without an error.
	var total, failures int

	// The default configuration, as in .traefik.yml: no trusted CIDRs, so the
	// plugin trusts the Cloudflare ranges (the built-in fallback list until
	// the background refresh succeeds).
	defaultRequests := []request{
		{
			name:       "request from Cloudflare is passed on with the client IP",
			remoteAddr: "173.245.48.1:1234",
			headers:    map[string]string{"CF-Connecting-IP": "203.0.113.7"},
			wantCode:   http.StatusOK,
			wantRealIP: "203.0.113.7",
		},
		{
			name:       "request from outside Cloudflare is denied",
			remoteAddr: "198.51.100.1:1234",
			wantCode:   http.StatusForbidden,
		},
	}
	n, f := run("default config", plugin.CreateConfig(), defaultRequests)
	total += n
	failures += f

	staticCfg := plugin.CreateConfig()
	staticCfg.TrustedCIDRs = []string{"10.0.0.0/8"}

	staticRequests := []request{
		{
			name:       "request from a trusted CIDR is passed on with the client IP",
			remoteAddr: "10.1.2.3:1234",
			headers:    map[string]string{"CF-Connecting-IP": "203.0.113.7"},
			wantCode:   http.StatusOK,
			wantRealIP: "203.0.113.7",
		},
		{
			name:       "request from a trusted CIDR without CF-Connecting-IP is rejected",
			remoteAddr: "10.1.2.3:1234",
			wantCode:   http.StatusBadRequest,
		},
		{
			name:       "request with an invalid IP is rejected",
			remoteAddr: "not-an-ip",
			wantCode:   http.StatusBadRequest,
		},
	}
	n, f = run("static trusted CIDRs", staticCfg, staticRequests)
	total += n
	failures += f

	if failures > 0 {
		fmt.Printf("yaegi-check: %d of %d requests failed\n", failures, total)
		os.Exit(1)
	}

	// The workflow checks for this line, so an early silent exit fails CI.
	fmt.Printf("yaegi-check: all %d requests passed\n", total)
}

// run creates the middleware with cfg and sends it the requests. It returns
// the number of requests sent and the number that failed.
func run(name string, cfg *plugin.Config, requests []request) (int, int) {
	var gotRealIP string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRealIP = r.Header.Get("X-Real-Ip")
		w.WriteHeader(http.StatusOK)
	})

	handler, err := plugin.New(context.Background(), next, cfg, "yaegi-check")
	if err != nil {
		fmt.Printf("FAIL %s: New: %v\n", name, err)
		return len(requests), len(requests)
	}

	failures := 0
	for _, tc := range requests {
		gotRealIP = ""

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.remoteAddr
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		switch {
		case rec.Code != tc.wantCode:
			fmt.Printf("FAIL %s: %s: got status %d, want %d\n", name, tc.name, rec.Code, tc.wantCode)
			failures++
		case gotRealIP != tc.wantRealIP:
			fmt.Printf("FAIL %s: %s: got X-Real-Ip %q, want %q\n", name, tc.name, gotRealIP, tc.wantRealIP)
			failures++
		default:
			fmt.Printf("ok   %s: %s\n", name, tc.name)
		}
	}

	return len(requests), failures
}
