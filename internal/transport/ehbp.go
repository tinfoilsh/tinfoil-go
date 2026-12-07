package transport

import (
	"errors"
	"fmt"
	"io"
	"net/http"

	ehbpclient "github.com/tinfoilsh/encrypted-http-body-protocol/client"
	ehbpidentity "github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	ehbpprotocol "github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/tlspolicy"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

var errEHBPTunnel = errors.New("EHBP seals only request and response bodies, so it can't protect a protocol upgrade, such as a WebSocket, or a CONNECT tunnel; use the TLS transport mode on a direct connection")

// WithEHBP returns a Transport that seals request and response bodies to the
// HPKE key e's current verification attests, and sends the sealed requests
// over next; nil next uses a transport from tlspolicy.NewTransport, so that
// the SDK's TLS policy applies to the connection to the enclave or the proxy.
// It refuses the requests CheckEHBP rejects.
func WithEHBP(next http.RoundTripper, e *enclave.Enclave) *Transport {
	if next == nil {
		next = tlspolicy.NewTransport()
	}
	return &Transport{enclave: e, mode: ehbpMode{next: next}}
}

// ehbpMode seals bodies to the attested HPKE key and sends them over next.
type ehbpMode struct{ next http.RoundTripper }

func (ehbpMode) validateRequest(req *http.Request) error { return CheckEHBP(req) }

// closeIdleConnections closes the idle connections of next, which every
// verification's round tripper sends over.
func (m ehbpMode) closeIdleConnections() { closeIdleConnections(m.next) }

func (m ehbpMode) newRoundTripper(v *verify.VerifiedFacts) (http.RoundTripper, error) {
	key, ok := v.HPKEPublicKey()
	if !ok {
		return nil, errs.Attestation(errors.New("document endorses no HPKE key; cannot use the EHBP transport mode (use the TLS transport mode)"))
	}
	identity, err := ehbpidentity.FromPublicKeyHex(key)
	if err != nil {
		return nil, errs.Attestation(fmt.Errorf("failed to parse HPKE public key: %w", err))
	}
	sealing, err := ehbpclient.NewTransportWithIdentity(identity, ehbpclient.WithHTTPClient(&http.Client{Transport: m.next}))
	if err != nil {
		return nil, errs.Attestation(fmt.Errorf("failed to create EHBP transport: %w", err))
	}
	return &ehbpRoundTripper{sealing: sealing}, nil
}

// ehbpRoundTripper seals requests to one attested HPKE key.
type ehbpRoundTripper struct {
	// sealing is an ehbpclient.Transport; the interface lets tests stand in.
	sealing http.RoundTripper
}

func (t *ehbpRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.sealing.RoundTrip(req)
	// The enclave answers a body sealed to a key it no longer holds with a
	// key config mismatch, which ehbpclient reports as a KeyConfigError.
	if ehbpidentity.IsKeyConfigError(err) {
		return resp, &peerLacksKeyError{err}
	}
	if err != nil {
		return resp, classifyEHBP(err)
	}
	if resp != nil && resp.Body != nil && resp.Body != http.NoBody {
		resp.Body = &ehbpBody{resp.Body}
	}
	return resp, nil
}

// classifyEHBP returns err as an attestation error when it reports that a
// response failed EHBP's authentication: a response nonce that is missing,
// repeated or invalid, or a chunk that doesn't decrypt or that breaks the
// framing's bounds. Such a response may not come from the attested key, so
// EHBP fails closed. Any other error, such as a body that ends early, which
// the network can cause, is returned as it is, so that Transport classifies it
// as it classifies other failures of the network.
func classifyEHBP(err error) error {
	switch ehbpprotocol.CodeOf(err) {
	case ehbpprotocol.MissingResponseNonce, ehbpprotocol.InvalidResponseNonce, ehbpprotocol.DuplicateResponseNonce,
		ehbpprotocol.AEADDecryptFailed, ehbpprotocol.ChunkTooLarge, ehbpprotocol.SequenceOverflow:
		return errs.Attestation(err)
	}
	return err
}

// ehbpBody is a response body that EHBP decrypts while it is read. It
// classifies the errors of its reads as classifyEHBP does.
type ehbpBody struct{ io.ReadCloser }

func (b *ehbpBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = classifyEHBP(err)
	}
	return n, err
}

// CheckEHBP returns a configuration error for a request whose traffic continues
// outside the bodies EHBP seals: a protocol upgrade, such as a WebSocket, or a
// CONNECT tunnel. Sending one would look protected while nothing after the
// handshake is. Other requests are allowed, with or without a body; like every
// EHBP request, their method, URL and headers aren't sealed.
func CheckEHBP(req *http.Request) error {
	if req.Method == http.MethodConnect || req.Header.Get("Upgrade") != "" {
		return errs.Configuration(errEHBPTunnel)
	}
	return nil
}
