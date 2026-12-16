package gateway

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/sdkinfo"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
)

func TestReadCatalogRejectsOversizedCatalog(t *testing.T) {
	entry := `{"m":{"repo":"tinfoilsh/m","hosts":["a.example"]}}`
	maximal := entry + strings.Repeat(" ", maxCatalogBytes-len(entry))
	catalog, err := readCatalog(context.Background(), strings.NewReader(maximal))
	require.NoError(t, err)
	require.Contains(t, catalog, "m")

	_, err = readCatalog(context.Background(), strings.NewReader(maximal+" "))
	require.ErrorIs(t, err, errs.ErrNetwork)
	require.ErrorContains(t, err, "exceeds")
}

func TestReadCatalogKeepsOnlyTrustedEntries(t *testing.T) {
	catalog, err := readCatalog(context.Background(), strings.NewReader(`{
		"ok": {"repo": "tinfoilsh/ok", "hosts": ["a.example"]},
		"tagged": {"repo": "tinfoilsh/ok@v1", "hosts": ["a.example"]},
		"other": {"repo": "acme/ok", "hosts": ["a.example"]},
		"empty": {"repo": "tinfoilsh/empty", "hosts": []},
		"project": {"project": "tinfoil-inference/ok", "hosts": ["a.example"]},
		"revision": {"project": "tinfoil-inference/ok@v1", "hosts": ["a.example"]},
		"other project": {"project": "acme/ok", "hosts": ["a.example"]},
		"empty project": {"project": "tinfoil-inference/empty", "hosts": []}
	}`))
	require.NoError(t, err)
	require.Equal(t, Catalog{
		"ok":      {Repo: "tinfoilsh/ok", Hosts: []string{"a.example"}},
		"project": {Project: "tinfoil-inference/ok", Hosts: []string{"a.example"}},
	}, catalog)
}

func TestFetchCatalogJoinsUnderTheGatewayURL(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for gatewayURL, want := range map[string]string{
		"https://gateway.example":         "https://gateway.example/catalog",
		"https://gateway.example/":        "https://gateway.example/catalog",
		"https://gateway.example/mount":   "https://gateway.example/mount/catalog",
		"https://gateway.example/mount/":  "https://gateway.example/mount/catalog",
		"https://gateway.example:8443/a/": "https://gateway.example:8443/a/catalog",
	} {
		var fetched []string
		http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			fetched = append(fetched, req.URL.String())
			require.Equal(t, []string{sdkinfo.Name, sdkinfo.Version()}, []string{req.Header.Get("Tinfoil-SDK"), req.Header.Get("Tinfoil-SDK-Version")}, "the gateway is told the SDK's name and version")
			return newResponse(http.StatusOK, `{}`), nil
		})
		_, err := FetchCatalog(context.Background(), gatewayURL)
		require.NoError(t, err, gatewayURL)
		require.Equal(t, []string{want}, fetched, "the catalog joins under the gateway's path, as for %s", gatewayURL)
	}
}

func TestFetchCatalogRefusesInsecureRedirects(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for _, tc := range []struct {
		location string
		refused  bool
	}{
		{"https://mirror.example/catalog", false},
		{"http://mirror.example/catalog", true},
	} {
		t.Run(tc.location, func(t *testing.T) {
			http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() == "https://gateway.example/catalog" {
					return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {tc.location}}, Body: http.NoBody}, nil
				}
				return newResponse(http.StatusOK, `{"m": {"repo": "tinfoilsh/m", "hosts": ["a.example"]}}`), nil
			})
			catalog, err := FetchCatalog(context.Background(), "https://gateway.example")
			if tc.refused {
				require.ErrorContains(t, err, "refusing redirect to non-HTTPS URL")
				return
			}
			require.NoError(t, err)
			require.Contains(t, catalog, "m")
		})
	}
}

// The catalog fetch and a gateway's request for the model list aren't pinned,
// so they keep Go's default TLS settings: they reach a gateway that accepts
// only TLS 1.2 or only classical key exchange groups, and still negotiate
// X25519MLKEM768 with one that offers it.
func TestFetchCatalogKeepsDefaultTLSSettings(t *testing.T) {
	for _, tc := range testutil.TLSServerCases {
		t.Run(tc.Name, func(t *testing.T) {
			server := testutil.NewTLSServer(t, tc.Configure, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{}`)
			}))
			testutil.TrustInDefaultTransport(t, server.Roots())
			gateway, err := NewTransport(Config{BaseURL: server.URL})
			require.NoError(t, err)
			_, err = FetchCatalog(t.Context(), server.URL)
			require.NoError(t, err)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/v1/models", nil)
			require.NoError(t, err)
			resp, err := gateway.RoundTrip(req)
			require.NoError(t, err)
			resp.Body.Close()
			require.Len(t, server.States(), 2)
			if tc.Accepted {
				for _, state := range server.States() {
					testutil.RequireHybridTLS13(t, state)
				}
			}
		})
	}
}
