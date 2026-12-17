package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	ehbpidentity "github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

// transportReadBytes is the largest buffer that Go's HTTP/2 transport reads
// a request body of unknown length into.
const transportReadBytes = 512 << 10

// countingBody is a request body that counts the bytes that were read from
// it and how often it was closed.
type countingBody struct {
	io.Reader
	read, closed int
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}

func (b *countingBody) Close() error {
	b.closed++
	return nil
}

// sealingTo returns an EHBP Transport that seals to k's identity and sends
// what it sealed over next.
func sealingTo(t *testing.T, k *kemEnclave, next http.RoundTripper) *Transport {
	t.Helper()
	return ehbpTransportForItems(ehbpMode{next: next}, document.CryptoMaterialItem{
		ID: document.CryptoMaterialIDHPKE, Format: document.KeyMLKEM768X25519HPKEV1Format, Data: k.identity.MarshalPublicKeyHex(),
	})
}

// frameLengths returns the length of each frame of a sealed body: a frame is
// a length of four bytes and that many sealed bytes.
func frameLengths(t *testing.T, sealed []byte) []int {
	t.Helper()
	var lengths []int
	for len(sealed) > 0 {
		require.GreaterOrEqual(t, len(sealed), 4)
		n := int(binary.BigEndian.Uint32(sealed))
		require.GreaterOrEqual(t, len(sealed)-4, n)
		lengths = append(lengths, n)
		sealed = sealed[4+n:]
	}
	return lengths
}

// A request whose body the caller can send again is as replayable once it is
// sealed: below the sealing layer it has its length and a GetBody that
// returns the same sealed bytes. An HTTP transport that sends those bytes
// again, as Go's does for a stream that a closing connection refused, gets a
// response that opens as the response to the first attempt would.
func TestASealedRequestCanBeSentAgainByTheHTTPTransport(t *testing.T) {
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	k := newKEMEnclave(t, id)
	const plain = `{"model":"m","messages":[{"role":"user","content":"hello"}]}`
	var sent *http.Request
	var first, again []byte
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		sent = req
		var err error
		first, err = io.ReadAll(req.Body)
		require.NoError(t, err)
		require.NoError(t, req.Body.Close())
		// An attempt whose response never arrives, then the same bytes again.
		lost := req.Clone(req.Context())
		lost.Body = io.NopCloser(bytes.NewReader(first))
		resp, err := http.DefaultTransport.RoundTrip(lost)
		require.NoError(t, err)
		resp.Body.Close()
		require.NotNil(t, req.GetBody, "the sealed request can be sent again")
		body, err := req.GetBody()
		require.NoError(t, err)
		again, err = io.ReadAll(body)
		require.NoError(t, err)
		replay := req.Clone(req.Context())
		replay.Body = io.NopCloser(bytes.NewReader(again))
		return http.DefaultTransport.RoundTrip(replay)
	})

	// What a caller, or a layer that rewrote the body, may have left on the
	// request about the framing of the body before it was sealed.
	req := newRequest(t, http.MethodPost, k.URL+"/v1/chat/completions", strings.NewReader(plain))
	req.Header.Set("Content-Length", strconv.Itoa(len(plain)))
	req.TransferEncoding = []string{"chunked"}
	resp, err := sealingTo(t, k, next).RoundTrip(req)
	require.NoError(t, err)
	answer, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.JSONEq(t, `{"ok":true}`, string(answer), "the response to the second attempt opens under the seal of the first")

	require.Equal(t, int64(len(first)), sent.ContentLength, "the sealed request declares its length")
	require.Empty(t, sent.Header.Values("Transfer-Encoding"), "and no transfer encoding with it")
	require.Empty(t, sent.TransferEncoding)
	require.Empty(t, sent.Header.Values("Content-Length"), "nor the length of the body before it was sealed")
	require.Equal(t, first, again, "the same sealed bytes")
	require.NotContains(t, string(first), "hello", "the body is sealed")
	require.Equal(t, []string{plain, plain}, k.opened, "the enclave opens both attempts to the caller's body")
}

// A body that the caller streams is sealed as the HTTP transport reads it:
// nothing of it is read before the transport asks, and the sealed request is
// a stream that is sent once.
func TestAStreamedBodyIsSealedAsTheTransportReadsIt(t *testing.T) {
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	k := newKEMEnclave(t, id)
	plain := strings.Repeat("streamed ", 4096)
	body := &countingBody{Reader: strings.NewReader(plain)}
	readBefore := -1
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		readBefore = body.read
		require.Equal(t, int64(-1), req.ContentLength)
		require.Nil(t, req.GetBody)
		return http.DefaultTransport.RoundTrip(req)
	})

	req := newRequest(t, http.MethodPost, k.URL+"/v1/audio/transcriptions", body)
	req.ContentLength = int64(len(plain))
	resp, err := sealingTo(t, k, next).RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Zero(t, readBefore, "the body is not read ahead of the transport")
	require.Equal(t, []string{plain}, k.opened)
}

// sealedStream returns a request as the sealing layer hands it down for a
// body of length bytes that the caller can send again, or of no declared
// length when length is not positive: a stream of unknown length, marked as
// replayable.
func sealedStream(t *testing.T, body io.ReadCloser, length int64) *http.Request {
	t.Helper()
	ctx := context.WithValue(t.Context(), replayableBodyKey{}, length)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://enclave.example/v1/files", body)
	require.NoError(t, err)
	req.ContentLength = -1
	req.Header.Set("Transfer-Encoding", "chunked")
	return req
}

// A sealed body of exactly the bound is kept and can be sent again.
func TestASealedBodyAtTheBoundIsReplayable(t *testing.T) {
	const limit = 3*sealedReadBytes + 100
	sealed := bytes.Repeat([]byte("s"), limit)
	body := &countingBody{Reader: bytes.NewReader(sealed)}
	var got, again []byte
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		require.Equal(t, int64(limit), req.ContentLength)
		require.NotNil(t, req.GetBody)
		var err error
		got, err = io.ReadAll(req.Body)
		require.NoError(t, err)
		replay, err := req.GetBody()
		require.NoError(t, err)
		again, err = io.ReadAll(replay)
		require.NoError(t, err)
		return testResponse(), nil
	})
	resp, err := (&sealedReplay{next: next, limit: limit}).RoundTrip(sealedStream(t, body, -1))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, sealed, got)
	require.Equal(t, sealed, again)
	require.Equal(t, 1, body.closed, "the stream that was read into memory is closed")
}

// A sealed body over the bound is sent once as a stream, and all of it
// arrives in order. When the caller's body declared no length, no more of
// the sealed body than the bound and one read is held when the transport
// starts, and the rest is read as the transport sends it. When the caller's
// body declared more than the bound, nothing is read ahead.
func TestASealedBodyOverTheBoundIsStreamedOnce(t *testing.T) {
	const limit = 3*sealedReadBytes + 100
	sealed := make([]byte, limit+4*sealedReadBytes+1)
	for i := range sealed {
		sealed[i] = byte(i % 251)
	}
	for name, declared := range map[string]int64{"no declared length": -1, "a declared length": int64(limit) + 1} {
		t.Run(name, func(t *testing.T) {
			body := &countingBody{Reader: bytes.NewReader(sealed)}
			readBefore := -1
			var got []byte
			next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				readBefore = body.read
				require.Equal(t, int64(-1), req.ContentLength)
				require.Nil(t, req.GetBody, "a stream is sent once")
				require.Equal(t, []string{"chunked"}, req.Header.Values("Transfer-Encoding"))
				var err error
				got, err = io.ReadAll(req.Body)
				require.NoError(t, err)
				require.NoError(t, req.Body.Close())
				return testResponse(), nil
			})
			resp, err := (&sealedReplay{next: next, limit: limit}).RoundTrip(sealedStream(t, body, declared))
			require.NoError(t, err)
			resp.Body.Close()
			if declared > 0 {
				require.Zero(t, readBefore, "a body that declares more than the bound is not read ahead")
			} else {
				require.Greater(t, readBefore, limit, "the bound was read before the body proved longer")
				require.LessOrEqual(t, readBefore, limit+sealedReadBytes, "and no more than one read past it")
			}
			require.Equal(t, sealed, got)
			require.Equal(t, 1, body.closed)
		})
	}
}

// Reading a sealed body into memory leaves its frames as they are: the same
// frames that the sealing yields to the reads of an HTTP transport, which
// the enclave opens to the caller's body.
func TestASealedBodyKeepsTheFramesThatTheTransportWouldRead(t *testing.T) {
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	k := newKEMEnclave(t, id)
	plain := strings.Repeat("0123456789", 2500)
	var sealed []byte
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var err error
		sealed, err = io.ReadAll(req.Body)
		require.NoError(t, err)
		forward := req.Clone(req.Context())
		forward.Body = io.NopCloser(bytes.NewReader(sealed))
		return http.DefaultTransport.RoundTrip(forward)
	})
	resp, err := sealingTo(t, k, next).RoundTrip(newRequest(t, http.MethodPost, k.URL+"/v1/chat/completions", strings.NewReader(plain)))
	require.NoError(t, err)
	resp.Body.Close()

	// The same body sealed by the library alone and read as the HTTP/2
	// transport reads a body of unknown length.
	reference := newRequest(t, http.MethodPost, k.URL+"/v1/chat/completions", strings.NewReader(plain))
	sender, err := ehbpidentity.FromPublicKeyHex(id.MarshalPublicKeyHex())
	require.NoError(t, err)
	_, err = sender.EncryptRequestWithContext(reference)
	require.NoError(t, err)
	var streamed []byte
	read := make([]byte, transportReadBytes)
	for {
		n, err := reference.Body.Read(read)
		streamed = append(streamed, read[:n]...)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
	}

	frames := frameLengths(t, sealed)
	require.Greater(t, len(frames), 1, "a body of several frames")
	require.Equal(t, frameLengths(t, streamed), frames)
	require.Equal(t, []string{plain}, k.opened)
}
