package traefik_cloudflare_plugin

import (
	"time"
)

// ResetSharedCheckers drops the shared checkers so each test starts clean.
func ResetSharedCheckers() {
	sharedCheckersMu.Lock()
	defer sharedCheckersMu.Unlock()

	sharedCheckers = map[time.Duration]*cloudflareIPChecker{}
}

// WaitRefresh blocks until no shared checker has a refresh running.
func WaitRefresh() {
	for {
		busy := false

		sharedCheckersMu.Lock()
		for _, c := range sharedCheckers {
			c.mu.RLock()
			busy = busy || c.refreshing
			c.mu.RUnlock()
		}
		sharedCheckersMu.Unlock()

		if !busy {
			return
		}

		time.Sleep(time.Millisecond)
	}
}
