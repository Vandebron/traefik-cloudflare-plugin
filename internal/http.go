package internal

import (
	"net/http"
	"time"
)

// HTTPClient is used for calls to the Cloudflare API. Its timeout guarantees a
// stalled connection can't hang a refresh forever (http.DefaultClient has none).
var HTTPClient = &http.Client{Timeout: 10 * time.Second}
