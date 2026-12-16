package transport

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/tinfoilsh/tinfoil-go/internal/cachesecret"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
)

// userCacheSecretTransport sets the cache secret and salt in request bodies
// on the way out, as cachesecret.Scope does with the client-level secret. It
// sits above the sealing transport (EHBP or pinned TLS), so the fields are
// set before the body is encrypted, and below the origin restriction.
type userCacheSecretTransport struct {
	secret    string
	transport http.RoundTripper
}

// WithCacheSecret sets the cache secret and salt in the bodies of the
// requests that carry them, as userCacheSecretTransport describes, before
// sending them over next. An empty secret returns next.
func WithCacheSecret(next http.RoundTripper, secret string) http.RoundTripper {
	if secret == "" {
		return next
	}
	return &userCacheSecretTransport{secret: secret, transport: next}
}

func (t *userCacheSecretTransport) CloseIdleConnections() {
	closeIdleConnections(t.transport)
}

func (t *userCacheSecretTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.secret == "" || !cachesecret.PathEligible(req) {
		return t.transport.RoundTrip(req)
	}

	raw, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		// The caller's body failed to read, which the HTTP stack would report
		// in its place: a network error, unless the caller cancelled.
		return nil, errs.Interrupted(req.Context(), err)
	}

	out := req.Clone(req.Context())
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		// Not a JSON object: forward the original bytes untouched.
		out.Body = io.NopCloser(bytes.NewReader(raw))
		return t.transport.RoundTrip(out)
	}
	if _, err := cachesecret.Scope(fields, t.secret); err != nil {
		return nil, err
	}
	// The values are kept as the caller wrote them, so every number keeps
	// its digits.
	newBody, err := json.Marshal(fields)
	if err != nil {
		return nil, errs.Configuration(err)
	}

	out.Body = io.NopCloser(bytes.NewReader(newBody))
	out.ContentLength = int64(len(newBody))
	out.Header.Set("Content-Length", strconv.Itoa(len(newBody)))
	// Retries below this layer (EHBP key rotation, redirects) must replay the
	// new body, not the caller's original.
	out.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(newBody)), nil
	}
	return t.transport.RoundTrip(out)
}
