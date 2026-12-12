package gateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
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

func TestCatalogCacheFetchesOnFirstUseAndKeepsSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("gateway unavailable")
		release := make(chan struct{})
		var fetches int
		lazy := &catalogCache{fetch: func(context.Context) (Catalog, error) {
			fetches++
			<-release
			if fetches == 1 {
				return nil, failure
			}
			return Catalog{"m": {Repo: "tinfoilsh/m", Hosts: []string{"a.example"}}}, nil
		}}
		results := make(chan error, 3)
		for range cap(results) {
			go func() { _, err := lazy.get(context.Background()); results <- err }()
		}
		canceled, cancel := context.WithCancel(context.Background())
		waiter := make(chan error, 1)
		go func() { _, err := lazy.get(canceled); waiter <- err }()
		synctest.Wait()
		cancel()
		require.ErrorIs(t, <-waiter, context.Canceled, "a waiter's cancellation returns without the shared fetch")
		close(release)
		for range cap(results) {
			require.ErrorIs(t, <-results, failure)
		}
		require.Equal(t, 1, fetches, "concurrent first uses share one fetch")

		catalog, err := lazy.get(context.Background())
		require.NoError(t, err, "a failed fetch is retried on the next use")
		require.Contains(t, catalog, "m")
		_, err = lazy.get(context.Background())
		require.NoError(t, err)
		require.Equal(t, 2, fetches, "a fetched catalog is kept")
	})
}

func TestCatalogCacheRefreshesWithoutBlocking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		catalogs := []Catalog{{"old": {Repo: "tinfoilsh/old", Hosts: []string{"a.example"}}}, nil, {"new": {Repo: "tinfoilsh/new", Hosts: []string{"b.example"}}}}
		release := make(chan struct{}, len(catalogs))
		var fetches int
		cache := &catalogCache{fetch: func(context.Context) (Catalog, error) {
			fetches++
			n := fetches
			<-release
			if catalog := catalogs[n-1]; catalog != nil {
				return catalog, nil
			}
			time.Sleep(catalogRefreshInterval) // fails slowly, as a fetch that times out does
			return nil, errors.New("gateway unavailable")
		}}
		release <- struct{}{}
		get := func() Catalog {
			catalog, err := cache.get(context.Background())
			require.NoError(t, err)
			return catalog
		}
		require.Contains(t, get(), "old")

		time.Sleep(catalogRefreshInterval - time.Nanosecond)
		require.Contains(t, get(), "old")
		synctest.Wait()
		require.Equal(t, 1, fetches, "a catalog is kept for the refresh interval")

		time.Sleep(time.Nanosecond)
		require.Contains(t, get(), "old", "a stale catalog is returned while it refreshes")
		require.True(t, time.Now().Before(cache.refreshAt), "starting a refresh moves refreshAt ahead, so later callers don't join it")
		require.Contains(t, get(), "old")
		synctest.Wait()
		require.Equal(t, 2, fetches, "a use during a refresh starts no second fetch")
		release <- struct{}{}
		time.Sleep(catalogRefreshInterval + time.Nanosecond)
		require.Contains(t, get(), "old", "a failed refresh keeps the last catalog")
		synctest.Wait()
		require.Equal(t, 2, fetches, "a failed refresh waits another interval after it finishes")

		time.Sleep(catalogRefreshInterval)
		require.Contains(t, get(), "old")
		release <- struct{}{}
		synctest.Wait()
		require.Contains(t, get(), "new")
		require.Equal(t, 3, fetches)
	})
}

func TestTransportRefreshesFetchedCatalog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		served := `{"old": {"repo": "tinfoilsh/old", "hosts": ["a.example"]}}`
		original := http.DefaultTransport
		defer func() { http.DefaultTransport = original }()
		http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			require.Equal(t, "https://gateway.example/catalog", req.URL.String())
			return newResponse(http.StatusOK, served), nil
		})
		pins := map[string]ModelPin{"old": {Repo: "tinfoilsh/old"}, "new": {Repo: "tinfoilsh/new"}}
		tr, err := NewTransport(Config{ModelPins: pins, BaseURL: "https://gateway.example/"})
		require.NoError(t, err)
		models := func() []string {
			models, err := tr.Models(context.Background())
			require.NoError(t, err)
			return models
		}
		require.Equal(t, []string{"old"}, models())
		served = `{"new": {"repo": "tinfoilsh/new", "hosts": ["b.example"]}, "added": {"repo": "tinfoilsh/added", "hosts": ["c.example"]}}`
		time.Sleep(catalogRefreshInterval)
		require.Equal(t, []string{"old"}, models())
		synctest.Wait()
		require.Equal(t, []string{"new"}, models(), "the gateway's catalog is refreshed, and a model that it adds is not served unless it is pinned")
		_, err = tr.EnsureVerified(context.Background(), "added")
		require.ErrorIs(t, err, errs.ErrConfiguration, "a model that a refresh adds is refused without contacting a replica")
	})
}

func TestTransportSealsWithinTheCatalogOfARequestsCaller(t *testing.T) {
	const reserving, other = "Bearer reserving-key", "Bearer other-key"
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	fetches := map[string]int{}
	http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		require.Equal(t, "https://gateway.example/catalog", req.URL.String())
		authorization := req.Header.Get("Authorization")
		fetches[authorization]++
		host := "shared.example"
		if authorization == reserving {
			host = "own.example"
		}
		return newResponse(http.StatusOK, `{"`+sealTestModel+`": {"repo": "tinfoilsh/test", "hosts": ["`+host+`"]}}`), nil
	})
	tr, err := NewTransport(Config{ModelPins: map[string]ModelPin{sealTestModel: {Repo: "tinfoilsh/test"}}, BaseURL: "https://gateway.example/"})
	require.NoError(t, err)
	tr.build = sealTestTransport(func(string) (http.RoundTripper, error) {
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			resp := newResponse(http.StatusNoContent, "")
			resp.Header.Set(sealHeader, req.Header.Get(sealHeader))
			return resp, nil
		}), nil
	}).build
	sealedTo := func(authorization string) string {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/models", nil)
		require.NoError(t, err)
		req.Header.Set(modelHeader, sealTestModel)
		req.Header.Set("Authorization", authorization)
		resp, err := tr.RoundTrip(req)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.Header.Get(sealHeader)
	}

	_, err = tr.Models(context.Background())
	require.NoError(t, err)
	require.Equal(t, map[string]int{"": 1}, fetches, "without a request there is no caller to ask for")
	for range 2 {
		require.Equal(t, "own.example", sealedTo(reserving), "a caller with replicas of its own is sealed to them")
		require.Equal(t, "shared.example", sealedTo(other))
	}
	require.Equal(t, map[string]int{"": 1, reserving: 1, other: 1}, fetches, "each credential's catalog is fetched once and kept")
}

func TestAFullTableOfCallerCatalogsForgetsOneForANewCredential(t *testing.T) {
	fetches := 0
	catalogs := &callerCatalogs{fetch: func(context.Context, string) (Catalog, error) {
		fetches++
		return Catalog{}, nil
	}}
	get := func(credential int) {
		_, err := catalogs.get(context.Background(), strconv.Itoa(credential))
		require.NoError(t, err)
	}
	for credential := range maxCallerCatalogs {
		get(credential)
	}
	get(0)
	require.Equal(t, maxCallerCatalogs, fetches, "a kept catalog is not fetched again")
	get(maxCallerCatalogs)
	require.Equal(t, maxCallerCatalogs+1, fetches)
	require.Len(t, catalogs.caches, maxCallerCatalogs, "a new credential takes the place of one other, not of all")
	require.Contains(t, catalogs.caches, strconv.Itoa(maxCallerCatalogs))
}

// The catalog fetch, alone or a gateway's, isn't pinned, so it keeps Go's
// default TLS settings: it reaches a gateway that accepts only TLS 1.2 or only
// classical key exchange groups, and still negotiates X25519MLKEM768 with one
// that offers it.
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
			_, err = gateway.catalog(t.Context())
			require.NoError(t, err)
			require.Len(t, server.States(), 2)
			if tc.Accepted {
				for _, state := range server.States() {
					testutil.RequireHybridTLS13(t, state)
				}
			}
		})
	}
}
