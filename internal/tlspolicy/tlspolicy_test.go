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

// The TLS settings of the base transport don't reach the transport that
// FromTransport returns, except its roots.
func TestFromTransportTakesOnlyRootsFromTheTLSConfig(t *testing.T) {
	server := testutil.NewTLSServer(t, func(*tls.Config) {}, nil)
	roots := server.Roots()
	testutil.WeakenDefaultTransport(t, roots)
	dt := http.DefaultTransport.(*http.Transport)
	dt.TLSClientConfig.InsecureSkipVerify = true
	dt.TLSClientConfig.KeyLogWriter = io.Discard
	dt.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("the transport makes its own TLS handshakes")
	}

	transport := tlspolicy.FromTransport(dt)
	requirePolicy(t, transport.TLSClientConfig)
	require.Same(t, roots, transport.TLSClientConfig.RootCAs)
	require.False(t, transport.TLSClientConfig.InsecureSkipVerify)
	require.Nil(t, transport.TLSClientConfig.KeyLogWriter)
	require.Nil(t, transport.DialTLSContext)
}

func TestFromTransportHandshakes(t *testing.T) {
	for _, tc := range testutil.TLSServerCases {
		t.Run(tc.Name, func(t *testing.T) {
			server := testutil.NewTLSServer(t, tc.Configure, nil)
			testutil.WeakenDefaultTransport(t, server.Roots())
			transport := tlspolicy.FromTransport(http.DefaultTransport.(*http.Transport))
			defer transport.CloseIdleConnections()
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
