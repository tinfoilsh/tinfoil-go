package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	slowBodyPieces    = 10
	slowBodyPieceSize = 16 << 10
	slowBodyGap       = 50 * time.Millisecond
)

// slowBody hands a request body over piece by piece, with a gap between
// pieces, and counts the bytes that it has handed over.
type slowBody struct{ sent atomic.Int64 }

func (b *slowBody) Read(p []byte) (int, error) {
	sent := b.sent.Load()
	if sent >= slowBodyPieces*slowBodyPieceSize {
		return 0, io.EOF
	}
	if sent > 0 {
		time.Sleep(slowBodyGap)
	}
	n := min(slowBodyPieceSize, len(p))
	b.sent.Add(int64(n))
	return n, nil
}

func (b *slowBody) Close() error { return nil }

// A gateway answers a seal mismatch from the request's headers and gives the
// connection up, so the 412 reaches the client while it still sends the
// body. The client stops sending, and follows the redirect as it follows one
// that arrives after the body.
func TestSealRedirectThatArrivesWhileTheBodyIsSent(t *testing.T) {
	const total = slowBodyPieces * slowBodyPieceSize
	var received atomic.Int64
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Values("Expect"), "the client asks for no leave to send its body")
		if r.Header.Get(sealHeader) == sealTestInitial {
			w.Header().Set("Connection", "close")
			w.Header().Set(sealHeader, "next.example")
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		n, _ := io.Copy(io.Discard, r.Body)
		received.Store(n)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer gateway.Close()
	target, err := url.Parse(gateway.URL)
	require.NoError(t, err)
	seal := sealTestTransport(func(string) (http.RoundTripper, error) {
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			out := req.Clone(req.Context())
			out.URL.Scheme, out.URL.Host, out.Host = target.Scheme, target.Host, ""
			return http.DefaultTransport.RoundTrip(out)
		}), nil
	})

	first := &slowBody{}
	var sentBeforeTheRedirect int64
	req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/audio/transcriptions", first)
	require.NoError(t, err)
	req.ContentLength = total
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(modelHeader, sealTestModel)
	req.GetBody = func() (io.ReadCloser, error) {
		sentBeforeTheRedirect = first.sent.Load()
		return &slowBody{}, nil
	}
	resp, err := seal.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.EqualValues(t, total, received.Load(), "the replica that the gateway named receives the whole body")
	require.Less(t, sentBeforeTheRedirect, int64(total), "the first body is given up when the redirect arrives, not sent to its end")
}
