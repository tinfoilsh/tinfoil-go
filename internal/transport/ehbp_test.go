package transport

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	ehbpidentity "github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	ehbpprotocol "github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/internal/verifytest"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

func hpkeVerification(key string) *verify.VerifiedFacts {
	return verifytest.New(verifytest.Fields{CryptoMaterial: []document.CryptoMaterialItem{
		{ID: document.CryptoMaterialIDHPKE, Format: document.KeyX25519HPKEV1Format, Data: key},
	}})
}

func TestEHBPRequiresHPKEKey(t *testing.T) {
	sealing := ehbpMode{}
	_, err := sealing.newRoundTripper(&verify.VerifiedFacts{})
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.ErrorContains(t, err, "use the TLS transport mode")

	_, err = sealing.newRoundTripper(hpkeVerification(""))
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.ErrorContains(t, err, "HPKE public key")
}

func TestEHBPBuildsTransportForEachAttestedKey(t *testing.T) {
	for _, key := range []string{strings.Repeat("01", 32), strings.Repeat("02", 32)} {
		transport, err := ehbpMode{}.newRoundTripper(hpkeVerification(key))
		require.NoError(t, err)
		require.NotNil(t, transport)
	}
}

type closeTrackingBody struct{ closed bool }

func (*closeTrackingBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *closeTrackingBody) Close() error           { b.closed = true; return nil }

func newRequest(t *testing.T, method, url string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	require.NoError(t, err)
	return req
}

func websocketUpgrade(t *testing.T, url string) *http.Request {
	req := newRequest(t, http.MethodGet, url, nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	return req
}

func TestKeyTransportsRefuseRequestsTheyCantProtect(t *testing.T) {
	ehbp, tls := WithEHBP(nil, nil), TLS(nil)
	for _, tc := range []struct {
		name    string
		keyed   *Transport
		req     *http.Request
		refused error
	}{
		{"EHBP WebSocket upgrade", ehbp, websocketUpgrade(t, "https://enclave.example/v1/realtime"), errEHBPTunnel},
		{"EHBP CONNECT tunnel", ehbp, newRequest(t, http.MethodConnect, "https://enclave.example/", nil), errEHBPTunnel},
		{"EHBP request without a body", ehbp, newRequest(t, http.MethodGet, "https://enclave.example/v1/models", nil), nil},
		{"EHBP request with a body", ehbp, newRequest(t, http.MethodPost, "https://enclave.example/v1/chat/completions", strings.NewReader("{}")), nil},
		{"TLS WebSocket upgrade", tls, websocketUpgrade(t, "https://enclave.example/v1/realtime"), nil},
		{"TLS plaintext request", tls, newRequest(t, http.MethodGet, "http://enclave.example/v1/models", nil), errNoTLS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.keyed.mode.validateRequest(tc.req)
			if tc.refused == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, errs.ErrConfiguration)
			require.ErrorIs(t, err, tc.refused)
		})
	}
}

func TestTransportChecksBeforeVerifying(t *testing.T) {
	e := enclave.NewForTest("enclave.example", func() (*verify.VerificationReport, error) {
		t.Error("verified for a request the transport refuses")
		return nil, errors.New("unreachable")
	}, nil)
	for _, tc := range []struct {
		keyed   *Transport
		req     *http.Request
		refused error
	}{
		{WithEHBP(nil, e), websocketUpgrade(t, "https://enclave.example/v1/realtime"), errEHBPTunnel},
		{TLS(e), newRequest(t, http.MethodGet, "http://enclave.example/v1/models", nil), errNoTLS},
	} {
		body := &closeTrackingBody{}
		tc.req.Body = body
		_, err := tc.keyed.RoundTrip(tc.req)
		require.ErrorIs(t, err, tc.refused)
		require.True(t, body.closed, "a refused request's body is closed")
	}
}

func TestEHBPMarksKeyConfigErrors(t *testing.T) {
	for _, tc := range []struct {
		err      error
		lacksKey bool
	}{
		{ehbpidentity.NewKeyConfigError(errors.New("rotated")), true},
		{errors.New("connection reset"), false},
	} {
		bound := &ehbpRoundTripper{sealing: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, tc.err })}
		_, err := bound.RoundTrip(newRequest(t, http.MethodGet, "https://enclave.example/v1/models", nil))
		require.ErrorIs(t, err, tc.err)
		var lacksKey *peerLacksKeyError
		require.Equal(t, tc.lacksKey, errors.As(err, &lacksKey))
	}
}

func TestEHBPSendsOverNext(t *testing.T) {
	key := strings.Repeat("01", 32)
	var sent []string
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		sent = append(sent, req.URL.Path)
		return testResponse(), nil
	})
	sealing := newTestTransport(t, testState(time.Now().Add(time.Hour), key), nil, ehbpMode{next: next})
	resp, err := sealing.RoundTrip(newRequest(t, http.MethodGet, "https://enclave.example/v1/models", nil))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, []string{"/v1/models"}, sent)
}

func TestEHBPRefusesARedirectToASealedRequest(t *testing.T) {
	key := strings.Repeat("01", 32)
	for _, status := range []int{http.StatusMultipleChoices, http.StatusSeeOther, http.StatusTemporaryRedirect} {
		var sent []string
		next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			sent = append(sent, req.Method+" "+req.URL.Path)
			resp := testResponse()
			if req.URL.Path != "/followed" {
				resp.StatusCode = status
				resp.Header = http.Header{"Location": {"/followed"}}
				resp.Body = io.NopCloser(strings.NewReader("forged answer"))
			}
			return resp, nil
		})
		sealing := newTestTransport(t, testState(time.Now().Add(time.Hour), key), nil, ehbpMode{next: next})

		// The default client follows redirects.
		req := newRequest(t, http.MethodPost, "https://enclave.example/v1/chat/completions", strings.NewReader(`{"q":"secret"}`))
		resp, err := (&http.Client{Transport: sealing}).Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		require.Equal(t, ehbpprotocol.UnexpectedRedirect, ehbpprotocol.CodeOf(err), "status %d", status)
		require.Equal(t, []string{"POST /v1/chat/completions"}, sent, "status %d", status)
	}
}

// sealedResponse returns a response to a nonce-bearing request whose body is
// a single frame: a length prefix that announces 16 bytes, then frame.
func sealedResponse(frame string) *http.Response {
	resp := testResponse()
	resp.Header.Set(ehbpprotocol.ResponseNonceHeader, strings.Repeat("00", 32))
	resp.Body = io.NopCloser(strings.NewReader("\x00\x00\x00\x10" + frame))
	return resp
}

// A response that fails EHBP's authentication before its first chunk
// authenticates is an attestation error from the round trip, which returns no
// response: EHBP holds a response back until its first chunk authenticates.
func TestEHBPAuthenticationFailureIsAnAttestationError(t *testing.T) {
	key := strings.Repeat("01", 32)
	for name, respond := range map[string]func() *http.Response{
		"missing nonce":              testResponse,
		"chunk that doesn't decrypt": func() *http.Response { return sealedResponse(strings.Repeat("x", 16)) },
	} {
		t.Run(name, func(t *testing.T) {
			next := roundTripFunc(func(*http.Request) (*http.Response, error) { return respond(), nil })
			sealing := newTestTransport(t, testState(time.Now().Add(time.Hour), key), nil, ehbpMode{next: next})
			resp, err := sealing.RoundTrip(newRequest(t, http.MethodPost, "https://enclave.example/v1/chat/completions", strings.NewReader(`{}`)))
			require.Nil(t, resp)
			testutil.RequireCategory(t, err, errs.ErrAttestation)
		})
	}
}

// A response body that ends inside its first chunk, which the network can
// cause, is a network error from the round trip.
func TestEHBPTruncatedBodyIsANetworkError(t *testing.T) {
	key := strings.Repeat("01", 32)
	next := roundTripFunc(func(*http.Request) (*http.Response, error) { return sealedResponse("xx"), nil })
	sealing := newTestTransport(t, testState(time.Now().Add(time.Hour), key), nil, ehbpMode{next: next})
	resp, err := sealing.RoundTrip(newRequest(t, http.MethodPost, "https://enclave.example/v1/chat/completions", strings.NewReader(`{}`)))
	require.Nil(t, resp)
	testutil.RequireCategory(t, err, errs.ErrNetwork)
	require.Equal(t, ehbpprotocol.FramingTruncated, ehbpprotocol.CodeOf(err))
}

// appendedBody is a response body that reads body and then tail, and closes
// body.
type appendedBody struct {
	io.Reader
	body io.Closer
}

func (b *appendedBody) Close() error { return b.body.Close() }

// Once the first chunk authenticates, the round trip returns the response,
// and a later chunk's failure is returned by a read of the body, classified as
// it was before: an attestation error for a chunk that doesn't decrypt, and a
// network error for a body that ends inside a chunk.
func TestEHBPLaterChunkFailuresSurfaceWhileReading(t *testing.T) {
	id, err := ehbpidentity.NewIdentityForKEM(hpke.DHKEM(ecdh.X25519()))
	require.NoError(t, err)
	k := newKEMEnclave(t, id)
	for _, tc := range []struct {
		name     string
		tail     string
		category error
		code     ehbpprotocol.Code
	}{
		{"chunk that doesn't decrypt", "\x00\x00\x00\x10" + strings.Repeat("x", 16), errs.ErrAttestation, ehbpprotocol.AEADDecryptFailed},
		{"body that ends inside a chunk", "\x00\x00\x00\x10xx", errs.ErrNetwork, ehbpprotocol.FramingTruncated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				resp, err := http.DefaultTransport.RoundTrip(req)
				if err == nil {
					resp.Body = &appendedBody{io.MultiReader(resp.Body, strings.NewReader(tc.tail)), resp.Body}
				}
				return resp, err
			})
			tr := ehbpTransportForItems(ehbpMode{next: next}, document.CryptoMaterialItem{
				ID: document.CryptoMaterialIDHPKE, Format: document.KeyX25519HPKEV1Format, Data: id.MarshalPublicKeyHex(),
			})
			resp, err := postSealed(t, tr, k.URL)
			require.NoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.Equal(t, `{"ok":true}`, string(body), "the authenticated first chunk is read")
			testutil.RequireCategory(t, err, tc.category)
			require.Equal(t, tc.code, ehbpprotocol.CodeOf(err))
		})
	}
}
