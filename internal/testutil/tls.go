package testutil

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// TLSServer is an HTTPS test server that records the TLS state of each
// request that reaches it.
type TLSServer struct {
	*httptest.Server
	mu     sync.Mutex
	states []tls.ConnectionState
}

// States returns the TLS state of each request that reached s, in order.
func (s *TLSServer) States() []tls.ConnectionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]tls.ConnectionState(nil), s.states...)
}

// Roots returns a pool that trusts s's certificate.
func (s *TLSServer) Roots() *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return roots
}

// TLSServerCase is a server's TLS configuration and whether the TLS policy of
// pinned connections accepts it. Every other connection accepts all of them.
type TLSServerCase struct {
	Name string
	// Configure changes the server's TLS config.
	Configure func(*tls.Config)
	// Accepted is true for a server that accepts TLS 1.3 with X25519MLKEM768.
	Accepted bool
}

// TLSServerCases are a server that pinned connections accept, one that
// accepts only TLS 1.2 and one that accepts TLS 1.3 with only classical key
// exchange groups.
var TLSServerCases = []TLSServerCase{
	{Name: "TLS 1.3 with X25519MLKEM768", Configure: func(*tls.Config) {}, Accepted: true},
	{Name: "TLS 1.2 only", Configure: func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }},
	{Name: "classical groups only", Configure: func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	}},
}

// NewTLSServer starts an HTTPS server, which configure changes the TLS config
// of, that answers each request with handler, or with "ok" when handler is
// nil, and closes it when the test ends. It serves HTTP/1.1, so that it can
// answer a protocol upgrade.
func NewTLSServer(t testing.TB, configure func(*tls.Config), handler http.Handler) *TLSServer {
	t.Helper()
	if handler == nil {
		handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	}
	s := &TLSServer{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.states = append(s.states, *r.TLS)
		s.mu.Unlock()
		handler.ServeHTTP(w, r)
	}))
	// A failed handshake is what some tests expect.
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{}
	configure(s.TLS)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// WeakenDefaultTransport replaces http.DefaultTransport until the test ends
// with one that trusts roots and allows TLS 1.2 and classical key exchange
// groups, as an application might, which the SDK's connections must not
// inherit.
func WeakenDefaultTransport(t testing.TB, roots *x509.CertPool) {
	t.Helper()
	original := http.DefaultTransport
	weak := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}}
	http.DefaultTransport = weak
	t.Cleanup(func() {
		weak.CloseIdleConnections()
		http.DefaultTransport = original
	})
}

// TrustInDefaultTransport replaces http.DefaultTransport until the test ends
// with a clone of it that also trusts roots, and changes no other TLS setting,
// so that its connections keep Go's default TLS versions and key exchange
// groups.
func TrustInDefaultTransport(t testing.TB, roots *x509.CertPool) {
	t.Helper()
	original := http.DefaultTransport
	trusting := original.(*http.Transport).Clone()
	trusting.TLSClientConfig = &tls.Config{RootCAs: roots}
	http.DefaultTransport = trusting
	t.Cleanup(func() {
		trusting.CloseIdleConnections()
		http.DefaultTransport = original
	})
}

// RequireHybridTLS13 fails t unless state is a TLS 1.3 connection that
// negotiated X25519MLKEM768.
func RequireHybridTLS13(t testing.TB, state tls.ConnectionState) {
	t.Helper()
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated %s with %v, want TLS 1.3 with X25519MLKEM768", tls.VersionName(state.Version), state.CurveID)
	}
}
