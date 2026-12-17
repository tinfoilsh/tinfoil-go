package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	ehbpidentity "github.com/tinfoilsh/encrypted-http-body-protocol/identity"

	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/internal/verifytest"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

// What a refusing connection of a drainingGateway reads and writes of
// HTTP/2 (RFC 9113): the client's preface, the header of a frame, and the
// types and the flag of the frames that it tells apart.
const (
	http2ClientPreface   = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	http2FrameHeaderSize = 9
	http2FrameHeaders    = 0x1
	http2FrameSettings   = 0x4
	http2FrameGoAway     = 0x7
	http2FlagAck         = 0x1
	// refusingConnectionLimit bounds how long a refusing connection waits for
	// the client to close it.
	refusingConnectionLimit = 10 * time.Second
)

// drainingGateway is an HTTPS gateway over HTTP/2 with one replica behind
// it, which opens sealed requests with an EHBP identity. On demand, it
// answers the first request on its next connection as a server that is
// shutting down answers a request that crosses its GOAWAY: with a GOAWAY
// that leaves the request's stream unprocessed.
type drainingGateway struct {
	*httptest.Server
	identity    *ehbpidentity.Identity
	refuseNext  atomic.Bool
	refused     atomic.Int32
	connections atomic.Int32

	mu     sync.Mutex
	asked  []string
	opened []string
}

// refusingListener hands a connection to its gateway's HTTP server, or to
// the gateway to refuse the first request on it.
type refusingListener struct {
	net.Listener
	gateway *drainingGateway
}

func (l refusingListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.gateway.connections.Add(1)
		if !l.gateway.refuseNext.CompareAndSwap(true, false) {
			return conn, nil
		}
		go l.gateway.refuse(tls.Server(conn, l.gateway.TLS))
	}
}

func http2Frame(kind, flags byte, payload []byte) []byte {
	frame := make([]byte, http2FrameHeaderSize, http2FrameHeaderSize+len(payload))
	frame[0], frame[1], frame[2] = byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload))
	frame[3], frame[4] = kind, flags
	return append(frame, payload...)
}

// refuse speaks HTTP/2 on conn until the client closes it. It answers the
// first HEADERS frame, which opens the client's first stream, with a GOAWAY
// whose last stream is 0 and whose error is NO_ERROR: no stream was
// processed.
func (g *drainingGateway) refuse(conn *tls.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(refusingConnectionLimit))
	if _, err := io.CopyN(io.Discard, conn, int64(len(http2ClientPreface))); err != nil {
		return
	}
	if _, err := conn.Write(http2Frame(http2FrameSettings, 0, nil)); err != nil {
		return
	}
	header := make([]byte, http2FrameHeaderSize)
	refused := false
	for {
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		length := int64(header[0])<<16 | int64(header[1])<<8 | int64(header[2])
		if _, err := io.CopyN(io.Discard, conn, length); err != nil {
			return
		}
		var answer []byte
		switch kind, flags := header[3], header[4]; {
		case kind == http2FrameSettings && flags&http2FlagAck == 0:
			answer = http2Frame(http2FrameSettings, http2FlagAck, nil)
		case kind == http2FrameHeaders && !refused:
			refused = true
			g.refused.Add(1)
			answer = http2Frame(http2FrameGoAway, 0, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 0), 0))
		}
		if _, err := conn.Write(answer); err != nil {
			return
		}
	}
}

func newDrainingGateway(t *testing.T) *drainingGateway {
	t.Helper()
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	g := &drainingGateway{identity: id}
	replica := id.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plain, err := io.ReadAll(r.Body)
		if err != nil { // a handler can't stop the test, so it fails the request
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		g.mu.Lock()
		g.opened = append(g.opened, string(plain))
		g.mu.Unlock()
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	g.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.asked = append(g.asked, r.Method+" "+r.URL.Path)
		g.mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/"+replicaAttestationPath) {
			w.Header().Set(sealHeader, "replica.example")
			w.Header().Set(repoHeader, "tinfoilsh/test")
			_, _ = io.WriteString(w, "document")
			return
		}
		replica.ServeHTTP(w, r)
	}))
	g.EnableHTTP2 = true
	g.Listener = refusingListener{g.Listener, g}
	g.StartTLS()
	t.Cleanup(g.Close)
	roots := x509.NewCertPool()
	roots.AddCert(g.Certificate())
	testutil.TrustInDefaultTransport(t, roots)
	return g
}

// client returns a client of g that seals to the replica's identity, which
// its verification of the replica attests.
func (g *drainingGateway) client() *Transport {
	return &Transport{
		policy: sealTestPolicy,
		secret: hintsTestSecret,
		ask: func(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (string, CatalogEntry, []byte, error) {
			return fetchReplica(ctx, g.URL, c, nonce, exclude, verified)
		},
		build: func(r replica) (*verifiedReplicaTransport, error) {
			e := enclave.NewForTest(r.host, func() (*verify.VerificationReport, error) {
				return verifytest.NewReport(verifytest.Fields{
					FreshnessExpiresAt: time.Now().Add(time.Hour),
					CryptoMaterial: []document.CryptoMaterialItem{
						{ID: document.CryptoMaterialIDHPKE, Format: document.KeyMLKEM768X25519HPKEV1Format, Data: g.identity.MarshalPublicKeyHex()},
					},
				}), nil
			}, nil)
			keyed := transport.WithEHBP(nil, e)
			return newReplicaTransport(replicaChain(keyed, e.Host(), g.URL), keyed), nil
		},
	}
}

// A sealed request whose stream a connection that is closing refuses, with a
// GOAWAY below it, is sent again on a new connection by the HTTP transport,
// and the caller gets its response: the replica opens the request once, and
// the response opens under the request's seal.
func TestASealedRequestSurvivesAConnectionThatIsClosing(t *testing.T) {
	g := newDrainingGateway(t)
	client := &http.Client{Transport: g.client()}
	const body = `{"model":"` + sealTestModel + `","messages":[{"role":"user","content":"hello"}]}`
	post := func() string {
		resp, err := client.Post(g.URL+"/v1/chat/completions", "application/json", strings.NewReader(body))
		require.NoError(t, err)
		answer, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		return string(answer)
	}

	require.JSONEq(t, `{"ok":true}`, post())
	// The next request opens a connection, which refuses its stream.
	http.DefaultTransport.(*http.Transport).CloseIdleConnections()
	connections := g.connections.Load()
	g.refuseNext.Store(true)
	require.JSONEq(t, `{"ok":true}`, post(), "the request that crossed the GOAWAY is answered")

	require.Equal(t, int32(1), g.refused.Load(), "one stream was refused")
	require.Equal(t, connections+2, g.connections.Load(), "the connection that refused, and the one that the request was sent again on")
	g.mu.Lock()
	defer g.mu.Unlock()
	sealed := "POST /v1/chat/completions"
	require.Equal(t, []string{"GET /" + timestampedReplicaAttestationPath, sealed, sealed}, g.asked, "the refused attempt reached no handler")
	require.Len(t, g.opened, 2)
	require.Equal(t, g.opened[0], g.opened[1], "the replica opens the same body from the request that was sent again")
	require.Contains(t, g.opened[1], `"hello"`)
}
