package traefik_cloudflare_plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Vandebron/traefik-cloudflare-plugin/internal"
)

var (
	// Fallback Cloudflare IPv4 ranges in case the API is unreachable.
	// https://api.cloudflare.com/client/v4/ips
	fallbackIPV4 = []string{
		"173.245.48.0/20",
		"103.21.244.0/22",
		"103.22.200.0/22",
		"103.31.4.0/22",
		"141.101.64.0/18",
		"108.162.192.0/18",
		"190.93.240.0/20",
		"188.114.96.0/20",
		"197.234.240.0/22",
		"198.41.128.0/17",
		"162.158.0.0/15",
		"104.16.0.0/13",
		"104.24.0.0/14",
		"172.64.0.0/13",
		"131.0.72.0/22",
	}
	// Fallback Cloudflare IPv6 ranges in case the API is unreachable.
	// https://api.cloudflare.com/client/v4/ips
	fallbackIPV6 = []string{
		"2400:cb00::/32",
		"2606:4700::/32",
		"2803:f800::/32",
		"2405:b500::/32",
		"2405:8100::/32",
		"2a06:98c0::/29",
		"2c0f:f248::/32",
	}
)

const (
	// refreshTimeout bounds one call to the Cloudflare API, so a stalled
	// connection can never hang a refresh.
	refreshTimeout = 10 * time.Second
	// retryAfterError is how long to wait before trying again after a failed refresh.
	retryAfterError = 5 * time.Minute
)

type cloudflareIPChecker struct {
	refreshInterval   time.Duration
	cloudflareBaseURL string

	// client overrides internal.HTTPClient when set.
	client *http.Client

	mu          sync.RWMutex
	cidrs       []*net.IPNet
	lastRefresh time.Time
	refreshing  bool
}

var (
	sharedCheckersMu sync.Mutex
	sharedCheckers   = map[time.Duration]*cloudflareIPChecker{}
)

// sharedCloudflareIPChecker returns one checker per refresh interval for the
// whole plugin. Traefik builds a middleware instance for every router on
// every configuration reload, so a checker per instance would call the
// Cloudflare API once per router per reload.
func sharedCloudflareIPChecker(refreshInterval time.Duration) *cloudflareIPChecker {
	sharedCheckersMu.Lock()
	defer sharedCheckersMu.Unlock()

	if c, ok := sharedCheckers[refreshInterval]; ok {
		return c
	}

	c := NewCloudflareIPChecker(withRefreshInterval(refreshInterval))
	sharedCheckers[refreshInterval] = c

	return c
}

type option func(*cloudflareIPChecker)

// withRefreshInterval sets the refresh interval for the Cloudflare IP checker.
func withRefreshInterval(t time.Duration) option {
	return func(c *cloudflareIPChecker) {
		c.refreshInterval = t
	}
}

// withBaseURL sets the Cloudflare API base URL for the Cloudflare IP checker.
func withBaseURL(url string) option {
	return func(c *cloudflareIPChecker) {
		c.cloudflareBaseURL = url
	}
}

// NewCloudflareIPChecker creates a new Cloudflare IP checker with the given options.
func NewCloudflareIPChecker(opts ...option) *cloudflareIPChecker {
	// We should always fallback to the hard coded IPs
	fallbackCIDRs := &cloudflareResponse{
		Success: true,
		Result: &cloudflareIPs{
			IPv4CIDRs: fallbackIPV4,
			IPv6CIDRs: fallbackIPV6,
		},
	}
	// set sensible defaults
	c := &cloudflareIPChecker{
		refreshInterval:   24 * time.Hour,
		cloudflareBaseURL: "https://api.cloudflare.com/client/v4/ips",
		cidrs:             fallbackCIDRs.Data(),
	}

	// overwrite defaults with options
	for _, opt := range opts {
		opt(c)
	}

	return c
}

type ipChecker interface {
	CheckIP(context.Context, net.IP) (bool, error)
}

type staticIPChecker struct {
	Cidrs []*net.IPNet
}

type cloudflareResponse struct {
	Success bool               `json:"success"`
	Errors  []*cloudflareError `json:"errors"`
	Result  *cloudflareIPs     `json:"result"`
}

type cloudflareIPs struct {
	IPv4CIDRs []string `json:"ipv4_cidrs"`
	IPv6CIDRs []string `json:"ipv6_cidrs"`
}

type cloudflareError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (c *staticIPChecker) CheckIP(ctx context.Context, ip net.IP) (bool, error) {
	for _, cidr := range c.Cidrs {
		if cidr.Contains(ip) {
			return true, nil
		}
	}

	return false, nil
}

// CheckIP checks if the given IP is within the Cloudflare IP ranges. It never
// blocks on the Cloudflare API: when the ranges are stale it starts a refresh
// in the background and answers from the current ranges.
func (c *cloudflareIPChecker) CheckIP(ctx context.Context, ip net.IP) (bool, error) {
	c.RefreshAsync()

	c.mu.RLock()
	cidrs := c.cidrs
	c.mu.RUnlock()

	for _, cidr := range cidrs {
		if cidr.Contains(ip) {
			return true, nil
		}
	}

	return false, nil
}

// RefreshAsync starts a background refresh when the ranges are stale and no
// refresh is running yet. With a refresh interval of 0 it fetches only once.
func (c *cloudflareIPChecker) RefreshAsync() {
	c.mu.Lock()
	stale := c.lastRefresh.IsZero() ||
		(c.refreshInterval > 0 && internal.Now().Sub(c.lastRefresh) > c.refreshInterval)
	if c.refreshing || !stale {
		c.mu.Unlock()
		return
	}
	c.refreshing = true
	c.mu.Unlock()

	go func() {
		defer func() {
			c.mu.Lock()
			c.refreshing = false
			c.mu.Unlock()
		}()

		// Not the request or middleware context: the refresh outlives both.
		ctx, cancel := context.WithTimeout(context.Background(), refreshTimeout)
		defer cancel()

		if err := c.Refresh(ctx); err != nil {
			slog.Error(fmt.Sprintf("warning: failed to refresh Cloudflare IPs: %s, keep current cidrs", err))
		}
	}()
}

// Refresh fetches the latest Cloudflare IP ranges from the Cloudflare API.
// On any failure it keeps the current ranges and retries after retryAfterError.
func (c *cloudflareIPChecker) Refresh(ctx context.Context) error {
	c.mu.Lock()
	c.lastRefresh = internal.Now().Add(retryAfterError - c.refreshInterval)
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx,
		http.MethodGet,
		c.cloudflareBaseURL,
		nil,
	)
	if err != nil {
		return err
	}

	client := c.client
	if client == nil {
		client = internal.HTTPClient
	}

	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to reach Cloudflare API: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("Cloudflare API returned non-2xx status code: %d", res.StatusCode)
	}

	var resp cloudflareResponse

	err = json.NewDecoder(res.Body).Decode(&resp)
	if err != nil {
		return err
	}

	cidrs := resp.Data()
	if len(cidrs) == 0 {
		return errors.New("Cloudflare API returned no IP ranges")
	}

	c.mu.Lock()
	c.cidrs = cidrs
	c.lastRefresh = internal.Now()
	c.mu.Unlock()

	return nil
}

func (r *cloudflareResponse) Data() []*net.IPNet {
	if !r.Success || r.Result == nil {
		for _, e := range r.Errors {
			err := e.Error()
			if err != nil {
				return nil
			}
		}

		return nil
	}

	res := make([]*net.IPNet, 0, len(r.Result.IPv4CIDRs)+len(r.Result.IPv6CIDRs))

	for _, c := range r.Result.IPv4CIDRs {
		_, cidr, err := net.ParseCIDR(c)
		if err != nil {
			return nil
		}

		res = append(res, cidr)
	}

	for _, c := range r.Result.IPv6CIDRs {
		_, cidr, err := net.ParseCIDR(c)
		if err != nil {
			return nil
		}

		res = append(res, cidr)
	}

	return res
}

func (e *cloudflareError) Error() error {
	if e == nil {
		return nil
	}

	return fmt.Errorf("error %d: %s", e.Code, e.Message)
}
