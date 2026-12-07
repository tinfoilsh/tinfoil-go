package tlspolicy_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/internal/tlspolicy"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var hybrids = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

func requirePolicy(t *testing.T, c *tls.Config) {
	t.Helper()
	require.Equal(t, uint16(tls.VersionTLS13), c.MinVersion)
	require.Equal(t, uint16(tls.VersionTLS13), c.MaxVersion)
	require.Equal(t, hybrids, c.CurvePreferences)
}

func TestConfig(t *testing.T) {
	c := tlspolicy.Config()
	requirePolicy(t, c)
	c.CurvePreferences[0] = tls.X25519
	requirePolicy(t, tlspolicy.Config())
}

// The application's TLS settings on http.DefaultTransport don't reach the
// SDK's transport, except its roots.
func TestNewTransportTakesOnlyRootsFromTheDefaultTLSConfig(t *testing.T) {
	server := testutil.NewTLSServer(t, func(*tls.Config) {}, nil)
	roots := server.Roots()
	testutil.WeakenDefaultTransport(t, roots)
	dt := http.DefaultTransport.(*http.Transport)
	dt.TLSClientConfig.InsecureSkipVerify = true
	dt.TLSClientConfig.KeyLogWriter = io.Discard
	dt.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("the SDK's transport makes its own TLS handshakes")
	}

	transport, ok := tlspolicy.NewTransport().(*http.Transport)
	require.True(t, ok)
	requirePolicy(t, transport.TLSClientConfig)
	require.Same(t, roots, transport.TLSClientConfig.RootCAs)
	require.False(t, transport.TLSClientConfig.InsecureSkipVerify)
	require.Nil(t, transport.TLSClientConfig.KeyLogWriter)
	require.Nil(t, transport.DialTLSContext)
}

// A default transport that isn't an *http.Transport can't carry the policy, so
// the SDK's transport starts from net/http's defaults and never calls it.
func TestNewTransportReplacesADefaultThatIsNotAnHTTPTransport(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for _, dt := range []http.RoundTripper{roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("the SDK's requests must not go through a transport that it can't configure")
		return nil, errors.New("unreachable")
	}), (*http.Transport)(nil)} {
		http.DefaultTransport = dt
		transport, ok := tlspolicy.NewTransport().(*http.Transport)
		require.True(t, ok)
		requirePolicy(t, transport.TLSClientConfig)
		require.NotNil(t, transport.Proxy, "net/http's default proxy settings apply")
		require.NotNil(t, transport.DialContext)
		require.True(t, transport.ForceAttemptHTTP2)
	}
}

func TestNewTransportHandshakes(t *testing.T) {
	for _, tc := range testutil.TLSServerCases {
		t.Run(tc.Name, func(t *testing.T) {
			server := testutil.NewTLSServer(t, tc.Configure, nil)
			testutil.WeakenDefaultTransport(t, server.Roots())
			transport := tlspolicy.NewTransport()
			defer transport.(*http.Transport).CloseIdleConnections()
			resp, err := (&http.Client{Transport: transport}).Get(server.URL)
			if !tc.Accepted {
				require.Error(t, err)
				require.Empty(t, server.States(), "no request is sent")
				return
			}
			require.NoError(t, err)
			defer resp.Body.Close()
			testutil.RequireHybridTLS13(t, *resp.TLS)
			testutil.RequireHybridTLS13(t, server.States()[0])
		})
	}
}

func TestReplaceTransportForTesting(t *testing.T) {
	stub := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("stub") })
	restore := tlspolicy.ReplaceTransportForTesting(stub)
	t.Cleanup(restore)
	_, err := tlspolicy.NewTransport().RoundTrip(nil)
	require.EqualError(t, err, "stub")
	restore()
	_, ok := tlspolicy.NewTransport().(*http.Transport)
	require.True(t, ok)
}
