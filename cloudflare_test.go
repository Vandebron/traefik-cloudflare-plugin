package traefik_cloudflare_plugin_test

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cloudflare "github.com/Vandebron/traefik-cloudflare-plugin"
	"github.com/Vandebron/traefik-cloudflare-plugin/internal"
	"github.com/stretchr/testify/require"
)

func TestCloudflare(t *testing.T) {
	log.SetOutput(io.Discard)

	t.Run("automatic CIDRs", func(t *testing.T) {
		restore := useCloudflareAPI(t, `{"result":{"ipv4_cidrs":["172.16.0.0/12"],"ipv6_cidrs":["2001:db8:2::/47"],"etag":"ffffffffffffffffffffffffffffffff"},"success":true,"errors":[],"messages":[]}`)
		defer restore()

		cfg := cloudflare.CreateConfig()
		cfg.TrustedCIDRs = nil
		cfg.RefreshInterval = "0s"
		cfg.OverwriteRequestHeader = false
		cfg.Debug = true

		ctx := context.Background()
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

		handler, err := cloudflare.New(ctx, next, cfg, "cloudflare")
		require.NoError(t, err)

		// New only starts the fetch; the first request triggers nothing new.
		cloudflare.WaitRefresh()

		t.Run("allowed ipv4", func(t *testing.T) {
			require.Equal(t, http.StatusOK, serve(handler, "172.16.1.1:42"))
		})

		t.Run("disallowed ipv4", func(t *testing.T) {
			require.Equal(t, http.StatusForbidden, serve(handler, "172.15.1.1:42"))
		})

		t.Run("allowed ipv6", func(t *testing.T) {
			require.Equal(t, http.StatusOK, serve(handler, "[2001:db8:2:2::1]:42"))
		})

		t.Run("disallowed ipv6", func(t *testing.T) {
			require.Equal(t, http.StatusForbidden, serve(handler, "[2001:db8:1:2::1]:42"))
		})
	})

	t.Run("automatic CIDRs periodic update", func(t *testing.T) {
		restore := useCloudflareAPI(t, `{"result":{"ipv4_cidrs":["172.16.0.0/12"],"ipv6_cidrs":["2001:db8:2::/47"],"etag":"ffffffffffffffffffffffffffffffff"},"success":true,"errors":[],"messages":[]}`)
		defer restore()

		now := ptime(time.Date(2010, time.January, 1, 0, 0, 0, 0, time.UTC))
		origNow := internal.Now
		internal.Now = func() time.Time {
			return *now
		}
		defer func() { internal.Now = origNow }()

		cfg := cloudflare.CreateConfig()
		cfg.TrustedCIDRs = nil
		cfg.RefreshInterval = "5m"
		cfg.OverwriteRequestHeader = false
		cfg.Debug = true

		ctx := context.Background()
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

		handler, err := cloudflare.New(ctx, next, cfg, "cloudflare")
		require.NoError(t, err)
		cloudflare.WaitRefresh()

		t.Run("initially up-to-date", func(t *testing.T) {
			require.Equal(t, http.StatusOK, serve(handler, "172.16.1.1:42"))
		})

		t.Run("expired with error keeps cidrs", func(t *testing.T) {
			internal.HTTPClient = jsonClient(`{"result":null,"success":false,"errors":[{"code":1000,"message":"ERR"}],"messages":[]}`)
			now = ptime(now.Add(time.Hour))

			require.Equal(t, http.StatusOK, serve(handler, "172.16.1.1:42"))
			cloudflare.WaitRefresh()
			require.Equal(t, http.StatusOK, serve(handler, "172.16.1.1:42"))
		})

		t.Run("expired with empty cidrs keeps cidrs", func(t *testing.T) {
			internal.HTTPClient = jsonClient(`{"result":{"ipv4_cidrs":[],"ipv6_cidrs":[],"etag":"ffffffffffffffffffffffffffffffff"},"success":true,"errors":[],"messages":[]}`)
			now = ptime(now.Add(time.Hour))

			require.Equal(t, http.StatusOK, serve(handler, "172.16.1.1:42"))
			cloudflare.WaitRefresh()
			require.Equal(t, http.StatusOK, serve(handler, "172.16.1.1:42"))
		})

		t.Run("expired picks up new cidrs", func(t *testing.T) {
			internal.HTTPClient = jsonClient(`{"result":{"ipv4_cidrs":["10.0.0.0/8"],"ipv6_cidrs":[],"etag":"ffffffffffffffffffffffffffffffff"},"success":true,"errors":[],"messages":[]}`)
			now = ptime(now.Add(time.Hour))

			// Served from the old ranges while the refresh runs.
			require.Equal(t, http.StatusOK, serve(handler, "172.16.1.1:42"))
			cloudflare.WaitRefresh()
			require.Equal(t, http.StatusOK, serve(handler, "10.1.1.1:42"))
			require.Equal(t, http.StatusForbidden, serve(handler, "172.16.1.1:42"))
		})
	})

	t.Run("hanging Cloudflare API blocks neither New nor requests", func(t *testing.T) {
		release := make(chan struct{})
		orig := internal.HTTPClient
		internal.HTTPClient = &http.Client{Transport: &hangingTransport{release: release}}
		cloudflare.ResetSharedCheckers()
		defer func() {
			close(release)
			cloudflare.WaitRefresh()
			internal.HTTPClient = orig
		}()

		cfg := cloudflare.CreateConfig()
		cfg.TrustedCIDRs = nil
		cfg.OverwriteRequestHeader = false

		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

		done := make(chan struct{})
		var handler http.Handler
		go func() {
			defer close(done)
			var err error
			handler, err = cloudflare.New(context.Background(), next, cfg, "cloudflare")
			require.NoError(t, err)
		}()

		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("New blocked on the Cloudflare API")
		}

		// Answered from the fallback ranges while the refresh hangs.
		require.Equal(t, http.StatusOK, serve(handler, "173.245.48.1:42"))
		require.Equal(t, http.StatusForbidden, serve(handler, "172.15.1.1:42"))
	})

	t.Run("static CIDRs", func(t *testing.T) {
		cfg := cloudflare.CreateConfig()
		cfg.TrustedCIDRs = []string{"172.16.0.0/12", "2001:db8:2::/47"}
		cfg.OverwriteRequestHeader = false
		cfg.Debug = true

		ctx := context.Background()
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

		handler, err := cloudflare.New(ctx, next, cfg, "cloudflare")
		require.NoError(t, err)

		t.Run("allowed ipv4", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "172.16.1.1:42",
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			res := rr.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)
		})

		t.Run("disallowed ipv4", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "172.15.1.1:42",
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			res := rr.Result()
			require.Equal(t, http.StatusForbidden, res.StatusCode)
		})

		t.Run("allowed ipv6", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "[2001:db8:2:2::1]:42",
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			res := rr.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)
		})

		t.Run("disallowed ipv6", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "[2001:db8:1:2::1]:42",
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			res := rr.Result()
			require.Equal(t, http.StatusForbidden, res.StatusCode)

			body, err := io.ReadAll(res.Body)
			if err != nil {
				t.Error(err)
			}
			require.Equal(t, "cf:Forbidden\n", string(body))
		})

		t.Run("allowed ipv4 xff", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "10.10.10.10:42",
				Header: makeHeaders(map[string]string{
					"X-Forwarded-For": "172.16.1.1, 1.1.1.1",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			res := rr.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)
		})

		t.Run("disallowed ipv4 xff", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "10.10.10.10:42",
				Header: makeHeaders(map[string]string{
					"X-Forwarded-For": "172.15.1.1, 1.1.1.1",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			res := rr.Result()
			require.Equal(t, http.StatusForbidden, res.StatusCode)
		})

		t.Run("allowed ipv6 xff", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "10.10.10.10:42",
				Header: makeHeaders(map[string]string{
					"X-Forwarded-For": "2001:db8:2:2::1, 1.1.1.1",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			res := rr.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)
		})

		t.Run("disallowed ipv6 xff", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "10.10.10.10:42",
				Header: makeHeaders(map[string]string{
					"X-Forwarded-For": "2001:db8:1:2::1, 1.1.1.1",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			res := rr.Result()
			require.Equal(t, http.StatusForbidden, res.StatusCode)
		})
	})

	t.Run("overwrite header request", func(t *testing.T) {
		cfg := cloudflare.CreateConfig()
		cfg.TrustedCIDRs = []string{"0.0.0.0/0"}
		cfg.OverwriteRequestHeader = true
		cfg.Debug = true

		ctx := context.Background()
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

		handler, err := cloudflare.New(ctx, next, cfg, "cloudflare")
		require.NoError(t, err)

		t.Run("valid", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "172.16.1.1:42",
				Header: makeHeaders(map[string]string{
					"CF-Connecting-IP": "1.2.3.4",
					"CF-Visitor":       "{\"scheme\":\"https\"}",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			xff := strings.Join(req.Header.Values("X-Forwarded-For"), ",")
			require.Equal(t, "1.2.3.4", xff)

			xri := strings.Join(req.Header.Values("X-Real-Ip"), ",")
			require.Equal(t, "1.2.3.4", xri)

			xfp := strings.Join(req.Header.Values("X-Forwarded-Proto"), ",")
			require.Equal(t, "https", xfp)

			res := rr.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)
		})

		t.Run("overwrite", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "172.16.1.1:42",
				Header: makeHeaders(map[string]string{
					"CF-Connecting-IP": "1.2.3.4",
					"CF-Visitor":       "{\"scheme\":\"https\"}",
					"X-Forwarded-For":  "1.1.1.1, 2.2.2.2",
					"X-Real-Ip":        "172.16.1.1",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			xff := strings.Join(req.Header.Values("X-Forwarded-For"), ",")
			require.Equal(t, "1.2.3.4, 2.2.2.2", xff)

			xri := strings.Join(req.Header.Values("X-Real-Ip"), ",")
			require.Equal(t, "1.2.3.4", xri)

			xfp := strings.Join(req.Header.Values("X-Forwarded-Proto"), ",")
			require.Equal(t, "https", xfp)

			res := rr.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)
		})

		t.Run("missing header", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "172.16.1.1:42",
				Header: makeHeaders(map[string]string{
					"X-Forwarded-For": "2.2.2.2, 3.3.3.3",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			res := rr.Result()
			require.Equal(t, http.StatusBadRequest, res.StatusCode)

			body, err := io.ReadAll(res.Body)
			if err != nil {
				t.Error(err)
			}
			require.Equal(t, "cf:Bad Request\n", string(body))
		})
	})

	t.Run("overwrite header request with append xff", func(t *testing.T) {
		cfg := cloudflare.CreateConfig()
		cfg.TrustedCIDRs = []string{"0.0.0.0/0"}
		cfg.OverwriteRequestHeader = true
		cfg.AppendXForwardedFor = true
		cfg.Debug = true

		ctx := context.Background()
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

		handler, err := cloudflare.New(ctx, next, cfg, "cloudflare")
		require.NoError(t, err)

		t.Run("valid", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "172.16.1.1:42",
				Header: makeHeaders(map[string]string{
					"CF-Connecting-IP": "1.2.3.4",
					"CF-Visitor":       "{\"scheme\":\"https\"}",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			xff := strings.Join(req.Header.Values("X-Forwarded-For"), ",")
			require.Equal(t, "1.2.3.4", xff)

			xri := strings.Join(req.Header.Values("X-Real-Ip"), ",")
			require.Equal(t, "1.2.3.4", xri)

			xfp := strings.Join(req.Header.Values("X-Forwarded-Proto"), ",")
			require.Equal(t, "https", xfp)

			res := rr.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)
		})

		t.Run("overwrite", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "172.16.1.1:42",
				Header: makeHeaders(map[string]string{
					"CF-Connecting-IP": "1.2.3.4",
					"CF-Visitor":       "{\"scheme\":\"https\"}",
					"X-Forwarded-For":  "1.1.1.1, 2.2.2.2",
					"X-Real-Ip":        "172.16.1.1",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			xff := strings.Join(req.Header.Values("X-Forwarded-For"), ",")
			require.Equal(t, "1.2.3.4, 1.1.1.1, 2.2.2.2", xff)

			xri := strings.Join(req.Header.Values("X-Real-Ip"), ",")
			require.Equal(t, "1.2.3.4", xri)

			xfp := strings.Join(req.Header.Values("X-Forwarded-Proto"), ",")
			require.Equal(t, "https", xfp)

			res := rr.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)
		})
	})

	t.Run("no overwrite header request", func(t *testing.T) {
		cfg := cloudflare.CreateConfig()
		cfg.TrustedCIDRs = []string{"0.0.0.0/0"}
		cfg.OverwriteRequestHeader = false
		cfg.Debug = true

		ctx := context.Background()
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

		handler, err := cloudflare.New(ctx, next, cfg, "cloudflare")
		require.NoError(t, err)

		t.Run("valid", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "172.16.1.1:42",
				Header: makeHeaders(map[string]string{
					"CF-Connecting-IP":  "1.2.3.4",
					"CF-Visitor":        "{\"scheme\":\"https\"}",
					"X-Forwarded-For":   "2.2.2.2, 3.3.3.3",
					"X-Forwarded-Proto": "http",
					"X-Real-Ip":         "10.10.10.10",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			xff := strings.Join(req.Header.Values("X-Forwarded-For"), ",")
			require.Equal(t, "2.2.2.2, 3.3.3.3", xff)

			xri := strings.Join(req.Header.Values("X-Real-Ip"), ",")
			require.Equal(t, "10.10.10.10", xri)

			xfp := strings.Join(req.Header.Values("X-Forwarded-Proto"), ",")
			require.Equal(t, "http", xfp)

			res := rr.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)
		})
	})

	t.Run("no overwrite allowed header request", func(t *testing.T) {
		cfg := cloudflare.CreateConfig()
		cfg.TrustedCIDRs = []string{"1.1.1.1/24"}
		cfg.AllowedCIDRs = []string{"2.2.2.2/24"}
		cfg.OverwriteRequestHeader = true
		cfg.Debug = true

		ctx := context.Background()
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

		handler, err := cloudflare.New(ctx, next, cfg, "cloudflare")
		require.NoError(t, err)

		t.Run("valid", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "10.10.10.10:42",
				Header: makeHeaders(map[string]string{
					"CF-Connecting-IP":  "1.2.3.4",
					"CF-Visitor":        "{\"scheme\":\"https\"}",
					"X-Forwarded-For":   "2.2.2.2, 3.3.3.3",
					"X-Forwarded-Proto": "http",
					"X-Real-Ip":         "10.10.10.10",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			xff := strings.Join(req.Header.Values("X-Forwarded-For"), ",")
			require.Equal(t, "2.2.2.2, 3.3.3.3", xff)

			xri := strings.Join(req.Header.Values("X-Real-Ip"), ",")
			require.Equal(t, "10.10.10.10", xri)

			xfp := strings.Join(req.Header.Values("X-Forwarded-Proto"), ",")
			require.Equal(t, "http", xfp)

			res := rr.Result()
			require.Equal(t, http.StatusOK, res.StatusCode)
		})

		t.Run("invalid", func(t *testing.T) {
			req := &http.Request{
				RemoteAddr: "10.10.10.10:42",
				Header: makeHeaders(map[string]string{
					"CF-Connecting-IP":  "1.2.3.4",
					"CF-Visitor":        "{\"scheme\":\"https\"}",
					"X-Forwarded-For":   "3.3.3.3, 4.4.4.4",
					"X-Forwarded-Proto": "http",
					"X-Real-Ip":         "10.10.10.10",
				}),
			}

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			res := rr.Result()
			require.Equal(t, http.StatusForbidden, res.StatusCode)
		})
	})
}

func ptime(t time.Time) *time.Time {
	return &t
}

func makeHeaders(m map[string]string) http.Header {
	res := make(http.Header, len(m))

	for k, v := range m {
		res[http.CanonicalHeaderKey(k)] = []string{v}
	}

	return res
}

// useCloudflareAPI points the plugin at a fake Cloudflare API returning resp,
// with fresh shared checkers. Call the returned func to restore.
func useCloudflareAPI(t *testing.T, resp string) func() {
	t.Helper()

	orig := internal.HTTPClient
	internal.HTTPClient = jsonClient(resp)
	cloudflare.ResetSharedCheckers()

	return func() {
		cloudflare.WaitRefresh()
		internal.HTTPClient = orig
		cloudflare.ResetSharedCheckers()
	}
}

func jsonClient(resp string) *http.Client {
	return &http.Client{Transport: &staticJsonTransport{Response: resp}}
}

func serve(h http.Handler, remoteAddr string) int {
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, &http.Request{RemoteAddr: remoteAddr})

	return rr.Result().StatusCode
}

// hangingTransport never answers until release is closed or the request is cancelled.
type hangingTransport struct {
	release chan struct{}
}

func (t *hangingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	select {
	case <-t.release:
	case <-r.Context().Done():
	}

	return nil, r.Context().Err()
}

type staticJsonTransport struct {
	Response string
}

func (t *staticJsonTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		Status:     "200 OK",
		StatusCode: 200,
		Body:       io.NopCloser(bytes.NewBufferString(t.Response)),
		Request:    r,
	}, nil
}
