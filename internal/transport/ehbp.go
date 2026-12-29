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
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

var errEHBPTunnel = errors.New("EHBP seals only request and response bodies, so it can't protect a protocol upgrade, such as a WebSocket, or a CONNECT tunnel; use the TLS transport mode on a direct connection")

// WithEHBP returns a Transport that seals request and response bodies to the
// HPKE key e's current verification attests, and sends the sealed requests
// over next; nil next uses http.DefaultTransport, as http.Client does. It
// refuses the requests CheckEHBP rejects.
func WithEHBP(next http.RoundTripper, e *enclave.Enclave) *Transport {
	return &Transport{enclave: e, mode: ehbpMode{next: next}}
}

// ehbpMode seals bodies to the attested HPKE key and sends them over next.
type ehbpMode struct {
	next http.RoundTripper
	// withoutMLKEM768X25519 stands in, in tests, for a platform that can't
	// implement MLKEM768-X25519. Go's crypto/hpke implements it on every
	// platform, so the SDK never sets it.
	withoutMLKEM768X25519 bool
}

func (ehbpMode) validateRequest(req *http.Request) error { return CheckEHBP(req) }

func (m ehbpMode) newRoundTripper(v *verify.VerifiedFacts) (http.RoundTripper, error) {
	key, format, ok := sealingKey(v, !m.withoutMLKEM768X25519)
	if !ok {
		return nil, errs.Attestation(errors.New("document endorses no HPKE key; cannot use the EHBP transport mode (use the TLS transport mode)"))
	}
	identity, err := attestedIdentity(key, format)
	if err != nil {
		return nil, errs.Attestation(err)
	}
	next := &sealedReplay{next: m.next, limit: maxReplayableSealedBody}
	sealing, err := ehbpclient.NewTransportWithIdentity(identity, ehbpclient.WithHTTPClient(&http.Client{Transport: next}))
	if err != nil {
		return nil, errs.Attestation(fmt.Errorf("failed to create EHBP transport: %w", err))
	}
	return &ehbpRoundTripper{sealing: sealing}, nil
}

// sealingKey returns the attested HPKE key that EHBP seals to, and its
// format: the hpke-pq key when the document endorses one and hybrid is true,
// meaning that the platform implements MLKEM768-X25519, and the hpke key
// otherwise. ok is false when the document endorses no hpke key, even if it
// endorses an hpke-pq key. The choice depends on the attested items alone; an
// hpke-pq key that later fails to parse is an error, and never a reason to
// fall back to the hpke key.
func sealingKey(v *verify.VerifiedFacts, hybrid bool) (key, format string, ok bool) {
	key, ok = v.HPKEPublicKey()
	if !ok {
		return "", "", false
	}
	format, _ = v.HPKEPublicKeyFormat()
	if hybrid {
		if pq, ok := v.HPKEPQPublicKey(); ok {
			return pq, document.KeyMLKEM768X25519HPKEV1Format, true
		}
	}
	return key, format, true
}

// hpkeKEMs maps each HPKE key format to the KEM that seals to its keys.
var hpkeKEMs = map[string]uint16{
	document.KeyX25519HPKEV1Format:         ehbpidentity.KEMX25519,
	document.KeyMLKEM768X25519HPKEV1Format: ehbpidentity.KEMMLKEM768X25519,
}

// attestedIdentity returns the EHBP identity that seals to key with the KEM
// that its format names. The attested format decides the KEM, and EHBP's key
// discovery is never consulted. Parsing a MLKEM768-X25519 key runs the
// encapsulation key check of FIPS 203 Section 7.2 on its ML-KEM-768 part, so
// a key that fails it is rejected here, before anything is sealed to it.
func attestedIdentity(key, format string) (*ehbpidentity.Identity, error) {
	kem, ok := hpkeKEMs[format]
	if !ok {
		return nil, fmt.Errorf("HPKE public key has unknown format %q", format)
	}
	identity, err := ehbpidentity.FromPublicKeyHex(key)
	if err != nil {
		return nil, fmt.Errorf("failed to parse HPKE public key in format %q: %w", format, err)
	}
	// EHBP chooses the KEM from the key's length, which the verifier checks
	// for each format; this keeps the format the authority if either changes.
	if got := identity.KEM().ID(); got != kem {
		return nil, fmt.Errorf("HPKE public key in format %q parses for KEM 0x%04x, want 0x%04x", format, got, kem)
	}
	return identity, nil
}

// ehbpRoundTripper seals requests to one attested HPKE key.
type ehbpRoundTripper struct {
	// sealing is an ehbpclient.Transport; the interface lets tests stand in.
	sealing http.RoundTripper
}

func (t *ehbpRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.sealing.RoundTrip(markReplayable(req))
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
