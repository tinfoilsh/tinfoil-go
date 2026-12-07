// Package transport holds the http.RoundTrippers the routes stack in front of
// an enclave, one kind per file. Transport, built by TLS or WithEHBP, verifies
// an enclave and ties requests to the keys of its current verification; the
// With functions each layer one more round tripper onto another, and each
// route chooses which to stack, in what order.
package transport

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"golang.org/x/sync/singleflight"
)

// Transport verifies its enclave on first use, and again when the verification
// expires or is rejected, and sends each request over a round tripper tied to
// the keys of the current verification. It does no network I/O until then:
// the first request or EnsureVerified verifies, and concurrent callers share
// one verification. A key rejection invalidates the verification the request
// was sent under and is reported through IsKeyRejection; replaying the
// request is up to the caller.
type Transport struct {
	enclave *enclave.Enclave
	mode    mode
	// refreshes runs one refresh at a time for every caller that needs it.
	refreshes singleflight.Group

	// mu is held from a caller's check through its DoChan, so a refresh that
	// finishes after the check can't be followed by a redundant one.
	mu      sync.RWMutex
	current *state
	// last is the most recent attempt, whether it passed or failed.
	last *attempt
}

// A mode protects requests with the keys of one verification: TLS pins
// connections to its TLS key, and EHBP seals bodies to its HPKE key.
type mode interface {
	// validateRequest returns a configuration error for a request the mode
	// can't protect, before any network I/O.
	validateRequest(*http.Request) error
	// newRoundTripper returns a round tripper tied to v's keys. It marks an
	// error meaning the peer doesn't hold those keys, detected before the
	// application processes the request, with peerLacksKeyError.
	newRoundTripper(v *verify.VerifiedFacts) (http.RoundTripper, error)
}

// peerLacksKeyError is a mode's round tripper reporting that the peer doesn't
// hold the keys it was created for. Transport turns it into a
// keyRejectionError once it has invalidated the state. It is a separate type
// because IsKeyRejection promises that invalidation, which a mode's round
// tripper used alone can't make, so its errors mustn't make a caller replay.
type peerLacksKeyError struct{ error }

func (e *peerLacksKeyError) Unwrap() error { return e.error }

// Enclave returns the enclave the transport verifies.
func (t *Transport) Enclave() *enclave.Enclave {
	return t.enclave
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Validate first, so a request the mode can't protect never triggers a
	// verification.
	if err := t.mode.validateRequest(req); err != nil {
		closeRequestBody(req)
		return nil, err
	}
	s, err := t.verified(req.Context(), false, (*enclave.Enclave).Verify)
	if err != nil {
		closeRequestBody(req)
		return nil, err
	}
	resp, err := s.roundTripper.RoundTrip(req)
	var lacksKey *peerLacksKeyError
	if !errors.As(err, &lacksKey) {
		// A failure that the mode didn't classify, such as a refused
		// connection or a reset, is the HTTP stack's: a network error, unless
		// the caller cancelled.
		if err != nil {
			err = errs.Interrupted(req.Context(), err)
		} else {
			classifyBody(req.Context(), resp)
		}
		return resp, err
	}
	// Invalidate the state the request was sent under, not the current one,
	// so a late rejection can't retire a newer verification. A rotated key
	// that no replay recovers from is a network error, unless the rejection
	// already has a category, as a failed certificate check does.
	t.invalidate(s)
	return resp, &keyRejectionError{errs.WrapNetwork(err)}
}

// classifyBody wraps resp's body so that a read error that has no category,
// such as a connection reset or a truncated EHBP stream, is classified as
// errs.Interrupted classifies it under ctx. It leaves a body that the caller
// can write to, which a protocol switch returns, as it is.
func classifyBody(ctx context.Context, resp *http.Response) {
	if resp == nil || resp.Body == nil || resp.Body == http.NoBody {
		return
	}
	if _, ok := resp.Body.(io.Writer); ok {
		return
	}
	resp.Body = &interruptedBody{ReadCloser: resp.Body, ctx: ctx}
}

// interruptedBody is a response body that classifies its read errors, other
// than io.EOF, with errs.Interrupted, which leaves an error that already has a
// category as it is.
type interruptedBody struct {
	io.ReadCloser
	ctx context.Context
}

func (b *interruptedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = errs.Interrupted(b.ctx, err)
	}
	return n, err
}

func (t *Transport) CloseIdleConnections() {
	t.mu.RLock()
	s := t.current
	t.mu.RUnlock()
	if s != nil {
		closeIdleConnections(s.roundTripper)
	}
	// A mode whose round trippers share a transport closes it here, not when
	// a verification is replaced, since its connections aren't tied to keys.
	if m, ok := t.mode.(interface{ closeIdleConnections() }); ok {
		m.closeIdleConnections()
	}
}

// IsKeyRejection reports a key rejection before application processing. The
// affected state has already been invalidated. A caller may recover and replay
// once if its request body is replayable; the original cause is preserved.
func IsKeyRejection(err error) bool {
	var rejection interface{ KeyRejected() bool }
	return errors.As(err, &rejection) && rejection.KeyRejected()
}

type keyRejectionError struct{ error }

func (e *keyRejectionError) Unwrap() error     { return e.error }
func (e *keyRejectionError) KeyRejected() bool { return true }

func closeIdleConnections(transport http.RoundTripper) {
	if closer, ok := transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func closeRequestBody(req *http.Request) {
	if req.Body != nil {
		req.Body.Close()
	}
}
