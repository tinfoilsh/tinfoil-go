package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/internal/verifytest"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

func TestTLSBoundRoundTripperRejectsPinnedMismatchThroughHTTPSProxy(t *testing.T) {
	var reached atomic.Bool
	target := newECDSATLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Store(true)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	proxy := newConnectProxy()
	defer proxy.Close()
	withDefaultProxyTransport(t, target, proxy)

	bound, err := newTLSBoundRoundTripper("not-the-attested-key")
	require.NoError(t, err)
	client := &http.Client{Transport: bound}
	resp, err := client.Get(target.URL)
	if resp != nil {
		resp.Body.Close()
	}

	require.Error(t, err)
	require.True(t, errors.Is(err, errCertMismatch), "got %v", err)
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.True(t, isCertificateError(err), "typed errors must preserve TLS recovery")
	var lacksKey *peerLacksKeyError
	require.ErrorAs(t, err, &lacksKey, "a pin mismatch must reach Transport as a key rejection")
	require.False(t, reached.Load(), "request must not reach the server after a pin mismatch")
}

func TestTLSBoundRoundTripperAllowsPinnedHTTPSThroughProxy(t *testing.T) {
	var reached atomic.Bool
	target := newECDSATLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Store(true)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	proxy := newConnectProxy()
	defer proxy.Close()
	withDefaultProxyTransport(t, target, proxy)

	certFP, err := verify.CertPubkeyFP(target.Certificate())
	require.NoError(t, err)

	bound, err := newTLSBoundRoundTripper(certFP)
	require.NoError(t, err)
	client := &http.Client{Transport: bound}
	resp, err := client.Get(target.URL)
	require.NoError(t, err)
	defer resp.Body.Close()

	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.True(t, reached.Load())
}

func withDefaultProxyTransport(t *testing.T, target *httptest.Server, proxy *httptest.Server) {
	t.Helper()

	proxyURL, err := url.Parse(proxy.URL)
	require.NoError(t, err)
	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(target.Certificate())

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(proxyURL)
	transport.TLSClientConfig = &tls.Config{RootCAs: rootCAs}

	original := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() {
		http.DefaultTransport = original
	})
}

func newECDSATLSServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  privateKey,
			Leaf:        leaf,
		}},
	}
	server.StartTLS()
	return server
}

func newConnectProxy() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}

		targetConn, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}

		hijacker, ok := w.(http.Hijacker)
		if !ok {
			targetConn.Close()
			http.Error(w, "hijacking unavailable", http.StatusInternalServerError)
			return
		}
		proxyConn, _, err := hijacker.Hijack()
		if err != nil {
			targetConn.Close()
			return
		}

		if _, err := proxyConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			proxyConn.Close()
			targetConn.Close()
			return
		}

		go tunnel(proxyConn, targetConn)
		go tunnel(targetConn, proxyConn)
	}))
}

func tunnel(dst net.Conn, src net.Conn) {
	defer dst.Close()
	defer src.Close()
	_, _ = io.Copy(dst, src)
}

func TestTLSPinsAttestedKey(t *testing.T) {
	key := strings.Repeat("ab", 32)
	pinning := tlsMode{}
	transport, err := pinning.newRoundTripper(verifytest.New(verifytest.Fields{CryptoMaterial: []document.CryptoMaterialItem{
		{ID: document.CryptoMaterialIDTLS, Format: document.KeySPKIFPSHA256V1Format, Data: key},
	}}))
	require.NoError(t, err)
	pinned, ok := transport.(*TLSBoundRoundTripper)
	require.True(t, ok)
	require.Equal(t, key, pinned.key)

	_, err = pinning.newRoundTripper(&verify.VerifiedFacts{})
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.ErrorIs(t, err, errNoTLSKey)
}

func TestTLSUnsupportedDefaultTransport(t *testing.T) {
	// DefaultTransport is the configuration under test; keep this test serial.
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for _, transport := range []http.RoundTripper{roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unsupported transport must not send the request")
		return nil, nil
	}), (*http.Transport)(nil)} {
		http.DefaultTransport = transport
		pinning := newTestTransport(t, nil, func() (*verify.VerificationReport, error) {
			return testState(time.Now().Add(time.Hour), "key"), nil
		}, tlsMode{})
		req, err := http.NewRequest(http.MethodGet, "https://enclave.example", nil)
		require.NoError(t, err)
		_, err = pinning.RoundTrip(req)
		require.ErrorIs(t, err, errs.ErrConfiguration)
		pinning.CloseIdleConnections()
	}
}

func TestTLSClientPreservesTLSCategory(t *testing.T) {
	for _, trustCertificate := range []bool{true, false} {
		name := "untrusted certificate"
		if trustCertificate {
			name = "pin mismatch"
		}
		t.Run(name, func(t *testing.T) {
			server := newECDSATLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("TLS rejection must precede sending the request")
			}))
			defer server.Close()
			original := http.DefaultTransport
			transport := &http.Transport{}
			roots := x509.NewCertPool()
			if trustCertificate {
				roots.AddCert(server.Certificate())
			}
			transport.TLSClientConfig = &tls.Config{RootCAs: roots}
			http.DefaultTransport = transport
			t.Cleanup(func() { http.DefaultTransport = original; transport.CloseIdleConnections() })
			var refreshes int
			pinning := newTestTransport(t, testState(time.Now().Add(time.Hour), "wrong-pin"), func() (*verify.VerificationReport, error) {
				refreshes++
				return testState(time.Now().Add(time.Hour), "wrong-pin"), nil
			}, tlsMode{})
			_, err := (&http.Client{Transport: pinning}).Get(server.URL)
			require.ErrorIs(t, err, errs.ErrAttestation)
			var httpError *url.Error
			require.ErrorAs(t, err, &httpError)
			require.Zero(t, refreshes, "standalone clients report rejection without replay")
			require.True(t, IsKeyRejection(err))
			if trustCertificate {
				require.ErrorIs(t, err, errCertMismatch)
			} else {
				var certificateError *tls.CertificateVerificationError
				require.ErrorAs(t, err, &certificateError)
			}
		})
	}
}

func TestTLSRefusesCustomTLSDialers(t *testing.T) {
	var received atomic.Int32
	server := newECDSATLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received.Add(1) }))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&tls.Dialer{Config: &tls.Config{RootCAs: roots}}).DialContext(ctx, network, addr)
	}
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for name, transport := range map[string]*http.Transport{
		"DialTLSContext": {TLSClientConfig: &tls.Config{RootCAs: roots}, DialTLSContext: dial},
		"DialTLS": {TLSClientConfig: &tls.Config{RootCAs: roots}, DialTLS: func(network, addr string) (net.Conn, error) {
			return dial(context.Background(), network, addr)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			http.DefaultTransport = transport
			// No certificate matches the pin, so only a skipped pin reaches
			// the server.
			pinning := newTestTransport(t, nil, func() (*verify.VerificationReport, error) {
				return testState(time.Now().Add(time.Hour), "wrong-pin"), nil
			}, tlsMode{})
			_, err := (&http.Client{Transport: pinning}).Post(server.URL, "text/plain", strings.NewReader("plaintext"))
			require.ErrorIs(t, err, errCustomTLSDialer)
			require.ErrorIs(t, err, errs.ErrConfiguration)
			require.Zero(t, received.Load(), "the request never reaches the server")
		})
	}
}

func TestTLSRefusesKeyLog(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{KeyLogWriter: io.Discard}}
	_, err := newTLSBoundRoundTripper("key")
	require.ErrorIs(t, err, errKeyLog)
	require.ErrorIs(t, err, errs.ErrConfiguration)
}

// TestPinnedTransportCopiesOnlyItsAllowlist sets every http.Transport field
// pinnedTransport doesn't refuse, and checks that only the allowlisted ones
// carry over. A field a Go release adds fails it until it is classified.
func TestPinnedTransportCopiesOnlyItsAllowlist(t *testing.T) {
	copied := map[string]bool{
		"Proxy": true, "OnProxyConnectResponse": true, "ProxyConnectHeader": true, "GetProxyConnectHeader": true,
		"DialContext": true, "Dial": true, "TLSHandshakeTimeout": true, "DisableKeepAlives": true,
		"DisableCompression": true, "MaxIdleConns": true, "MaxIdleConnsPerHost": true, "MaxConnsPerHost": true,
		"IdleConnTimeout": true, "ResponseHeaderTimeout": true, "ExpectContinueTimeout": true,
		"MaxResponseHeaderBytes": true, "WriteBufferSize": true, "ReadBufferSize": true,
		"ForceAttemptHTTP2": true, "HTTP2": true, "Protocols": true,
	}
	// pinnedTransport refuses the TLS dialers, builds its own TLSClientConfig,
	// and keeps TLSNextProto only as the empty map that turns off HTTP/2.
	refused := map[string]bool{"DialTLSContext": true, "DialTLS": true}
	built := map[string]bool{"TLSClientConfig": true, "TLSNextProto": true}

	base := reflect.ValueOf(&http.Transport{}).Elem()
	for _, field := range reflect.VisibleFields(base.Type()) {
		if !field.IsExported() {
			continue
		}
		name := field.Name
		require.True(t, copied[name] || refused[name] || built[name], "classify http.Transport.%s", name)
		if !refused[name] && !built[name] {
			base.FieldByIndex(field.Index).Set(nonZero(t, field.Type))
		}
	}
	caller := func(tls.ConnectionState) error { return nil }
	callerPeer := func([][]byte, [][]*x509.Certificate) error { return nil }
	roots := x509.NewCertPool()
	transport := base.Addr().Interface().(*http.Transport)
	transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{"h2": nil}
	transport.TLSClientConfig = &tls.Config{
		RootCAs: roots, VerifyConnection: caller, VerifyPeerCertificate: callerPeer,
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, ServerName: "elsewhere.example",
		NextProtos: []string{"custom"}, ClientSessionCache: tls.NewLRUClientSessionCache(1),
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}, Rand: strings.NewReader(""),
		Time: time.Now, Certificates: []tls.Certificate{{}},
	}

	pinned, err := pinnedTransport(transport, "key")
	require.NoError(t, err)
	got := reflect.ValueOf(pinned).Elem()
	for name := range copied {
		require.False(t, got.FieldByName(name).IsZero(), "http.Transport.%s is copied", name)
	}
	require.Nil(t, pinned.TLSNextProto, "an installed protocol isn't copied")

	// The TLS config sets only its own fields and the caller's roots and
	// checks, whatever else the caller's config sets.
	config := reflect.ValueOf(pinned.TLSClientConfig).Elem()
	for _, field := range reflect.VisibleFields(config.Type()) {
		switch field.Name {
		case "MinVersion", "MaxVersion", "CurvePreferences", "RootCAs", "VerifyConnection", "VerifyPeerCertificate":
			require.False(t, config.FieldByIndex(field.Index).IsZero(), "tls.Config.%s is set", field.Name)
		default:
			if field.IsExported() {
				require.True(t, config.FieldByIndex(field.Index).IsZero(), "tls.Config.%s isn't inherited", field.Name)
			}
		}
	}
	require.Equal(t, uint16(tls.VersionTLS13), pinned.TLSClientConfig.MinVersion)
	require.Equal(t, uint16(tls.VersionTLS13), pinned.TLSClientConfig.MaxVersion)
	require.Equal(t, []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}, pinned.TLSClientConfig.CurvePreferences)
	require.Same(t, roots, pinned.TLSClientConfig.RootCAs)
}

func TestPinnedTransportRunsTheCallersChecks(t *testing.T) {
	server := newECDSATLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the caller's rejection must precede sending the request")
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	key, err := verify.CertPubkeyFP(server.Certificate())
	require.NoError(t, err)
	cause := errors.New("rejected by the caller")
	// A category in the check's error must not add to the attestation error.
	rejection := errs.Network(cause)
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for name, config := range map[string]*tls.Config{
		"VerifyConnection":      {RootCAs: roots, VerifyConnection: func(tls.ConnectionState) error { return rejection }},
		"VerifyPeerCertificate": {RootCAs: roots, VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error { return rejection }},
	} {
		t.Run(name, func(t *testing.T) {
			http.DefaultTransport = &http.Transport{TLSClientConfig: config}
			bound, err := newTLSBoundRoundTripper(key)
			require.NoError(t, err)
			defer bound.CloseIdleConnections()
			_, err = (&http.Client{Transport: bound}).Get(server.URL)
			require.ErrorIs(t, err, cause, "the pin matches, so only the caller's check rejects")
			testutil.RequireCategory(t, err, errs.ErrAttestation)
		})
	}
}

func TestPinnedTransportKeepsHTTP2Off(t *testing.T) {
	pinned, err := pinnedTransport(&http.Transport{TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}, "key")
	require.NoError(t, err)
	require.NotNil(t, pinned.TLSNextProto)
	require.Empty(t, pinned.TLSNextProto)
}

// nonZero returns a non-zero value of typ, for the kinds of field
// http.Transport has.
func nonZero(t *testing.T, typ reflect.Type) reflect.Value {
	t.Helper()
	switch typ.Kind() {
	case reflect.Bool:
		return reflect.ValueOf(true).Convert(typ)
	case reflect.Int, reflect.Int64:
		v := reflect.New(typ).Elem()
		v.SetInt(1)
		return v
	case reflect.Func:
		return reflect.MakeFunc(typ, func([]reflect.Value) []reflect.Value {
			out := make([]reflect.Value, typ.NumOut())
			for i := range out {
				out[i] = reflect.Zero(typ.Out(i))
			}
			return out
		})
	case reflect.Pointer:
		return reflect.New(typ.Elem())
	case reflect.Map:
		m := reflect.MakeMap(typ)
		m.SetMapIndex(reflect.New(typ.Key()).Elem(), nonZero(t, typ.Elem()))
		return m
	case reflect.Slice:
		return reflect.MakeSlice(typ, 1, 1)
	}
	t.Fatalf("no non-zero value for %s", typ)
	return reflect.Value{}
}

// pinnedClient returns a client whose Transport pins server's key in TLS mode.
func pinnedClient(t *testing.T, server *httptest.Server) *http.Client {
	t.Helper()
	original := http.DefaultTransport
	base := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}
	base.TLSClientConfig.RootCAs.AddCert(server.Certificate())
	http.DefaultTransport = base
	t.Cleanup(func() { http.DefaultTransport = original; base.CloseIdleConnections() })
	certFP, err := verify.CertPubkeyFP(server.Certificate())
	require.NoError(t, err)
	return &http.Client{Transport: newTestTransport(t, testState(time.Now().Add(time.Hour), certFP), nil, tlsMode{})}
}

// A response body that fails while the caller reads it is a network error,
// unless the caller cancelled.
func TestTLSBodyReadErrors(t *testing.T) {
	t.Run("connection reset mid-body", func(t *testing.T) {
		server := newECDSATLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, "partial")
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.(*tls.Conn).NetConn().(*net.TCPConn).SetLinger(0)
			_ = conn.Close()
		}))
		defer server.Close()
		resp, err := pinnedClient(t, server).Get(server.URL)
		require.NoError(t, err)
		defer resp.Body.Close()
		_, err = io.ReadAll(resp.Body)
		testutil.RequireCategory(t, err, errs.ErrNetwork)
	})
	t.Run("caller cancellation", func(t *testing.T) {
		server := newECDSATLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "partial")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		}))
		defer server.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		require.NoError(t, err)
		resp, err := pinnedClient(t, server).Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		_, err = resp.Body.Read(make([]byte, 1))
		require.NoError(t, err)
		cancel()
		_, err = io.ReadAll(resp.Body)
		testutil.RequireCategory(t, err, nil)
		require.ErrorIs(t, err, context.Canceled)
	})
	t.Run("end of body", func(t *testing.T) {
		server := newECDSATLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "complete")
		}))
		defer server.Close()
		resp, err := pinnedClient(t, server).Get(server.URL)
		require.NoError(t, err)
		defer resp.Body.Close()
		body := make([]byte, 64)
		n, err := io.ReadAtLeast(resp.Body, body, len("complete"))
		require.NoError(t, err)
		require.Equal(t, "complete", string(body[:n]))
		_, err = resp.Body.Read(body)
		require.Same(t, io.EOF, err)
	})
}

// A protocol switch's body stays writable.
func TestTLSProtocolSwitchBodyIsWritable(t *testing.T) {
	server := newECDSATLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: test\r\nConnection: Upgrade\r\n\r\n")
		_ = buf.Flush()
	}))
	defer server.Close()
	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Upgrade", "test")
	req.Header.Set("Connection", "Upgrade")
	resp, err := pinnedClient(t, server).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
	require.Implements(t, (*io.Writer)(nil), resp.Body)
}

// switchProtocols answers a WebSocket upgrade with 101 Switching Protocols, and
// any other request with "ok".
var switchProtocols = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Upgrade") == "" {
		_, _ = io.WriteString(w, "ok")
		return
	}
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
})

// Pinned requests and WebSocket upgrades connect with TLS 1.3 and a hybrid key
// exchange, whatever http.DefaultTransport allows. A server
// without them fails the handshake with a network error, which is not a key
// rejection, so it neither triggers re-verification nor invalidates the
// verification.
func TestTLSPolicy(t *testing.T) {
	for _, tc := range testutil.TLSServerCases {
		for _, path := range []string{"pinned", "WebSocket"} {
			t.Run(tc.Name+"/"+path, func(t *testing.T) {
				server := testutil.NewTLSServer(t, tc.Configure, switchProtocols)
				testutil.WeakenDefaultTransport(t, server.Roots())
				certFP, err := verify.CertPubkeyFP(server.Certificate())
				require.NoError(t, err)
				reverify := func() (*verify.VerificationReport, error) {
					t.Error("a failed handshake doesn't re-verify")
					return nil, errors.New("unreachable")
				}
				var keyed *Transport
				req := newRequest(t, http.MethodGet, server.URL, nil)
				switch path {
				case "pinned":
					keyed = newTestTransport(t, testState(time.Now().Add(time.Hour), certFP), reverify, tlsMode{})
				case "WebSocket":
					keyed = newTestTransport(t, testState(time.Now().Add(time.Hour), certFP), reverify, tlsMode{})
					req = websocketUpgrade(t, server.URL)
				}
				defer keyed.CloseIdleConnections()

				resp, err := keyed.RoundTrip(req)
				if resp != nil {
					resp.Body.Close()
				}
				if !tc.Accepted {
					testutil.RequireCategory(t, err, errs.ErrNetwork)
					require.False(t, IsKeyRejection(err))
					require.True(t, currentValid(keyed), "the verification still holds")
					require.Empty(t, server.States(), "no request is sent")
					return
				}
				require.NoError(t, err)
				if path == "WebSocket" {
					require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
				}
				require.Len(t, server.States(), 1)
				testutil.RequireHybridTLS13(t, server.States()[0])
			})
		}
	}
}

// EHBP requests aren't pinned, so they keep Go's default TLS settings: they
// reach a server that accepts only TLS 1.2 or only classical key exchange
// groups, and still negotiate X25519MLKEM768 with a server that offers it.
func TestEHBPKeepsDefaultTLSSettings(t *testing.T) {
	hpkeKey := strings.Repeat("01", 32)
	for _, tc := range testutil.TLSServerCases {
		t.Run(tc.Name, func(t *testing.T) {
			server := testutil.NewTLSServer(t, tc.Configure, nil)
			testutil.TrustInDefaultTransport(t, server.Roots())
			keyed := newTestTransport(t, testState(time.Now().Add(time.Hour), hpkeKey), func() (*verify.VerificationReport, error) {
				return nil, errors.New("no re-verification in this test")
			}, WithEHBP(nil, nil).mode)
			defer keyed.CloseIdleConnections()

			resp, err := keyed.RoundTrip(newRequest(t, http.MethodPost, server.URL, strings.NewReader("{}")))
			if resp != nil {
				resp.Body.Close()
			}
			// The server doesn't speak EHBP, so its response fails closed once
			// the request has reached it.
			testutil.RequireCategory(t, err, errs.ErrAttestation)
			require.Len(t, server.States(), 1, "the request reaches the server")
			if tc.Accepted {
				testutil.RequireHybridTLS13(t, server.States()[0])
			}
		})
	}
}
