package tinfoil

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/fetch"
	"github.com/tinfoilsh/tinfoil-go/internal/router"
	"github.com/tinfoilsh/tinfoil-go/internal/sdkinfo"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

// refuseDirectFetches fails the test if anything is fetched with the default
// HTTP client or transport, which every direct fetch uses. A request whose
// context is already done sends nothing, so it only fails.
func refuseDirectFetches(t *testing.T) {
	t.Helper()
	refuseFetchesExcept(t, "")
}

// refuseFetchesExcept fails the test if anything is fetched with the default
// HTTP client or transport from another origin than allowed, such as a test
// server's, and sends requests to allowed as the default transport would.
func refuseFetchesExcept(t *testing.T, allowed string) {
	t.Helper()
	testutil.SendSDKRequestsToDefaultTransport(t)
	client, transport := http.DefaultClient, http.DefaultTransport
	t.Cleanup(func() { http.DefaultClient, http.DefaultTransport = client, transport })
	refuse := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if allowed != "" && req.URL.Scheme+"://"+req.URL.Host == allowed {
			return transport.RoundTrip(req)
		}
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		t.Errorf("nothing is fetched directly, but %s was", req.URL)
		return nil, errors.New("no network in this test")
	})
	http.DefaultClient = &http.Client{Transport: refuse}
	http.DefaultTransport = refuse
}

// fetchCall is one call to a recordingFetcher.
type fetchCall struct {
	host  string
	nonce []byte
}

// recordingFetcher records each call and returns its result.
type recordingFetcher struct {
	mu     sync.Mutex
	calls  []fetchCall
	result func(ctx context.Context, host string, nonce []byte) ([]byte, error)
}

func (f *recordingFetcher) FetchAttestation(ctx context.Context, host string, nonce []byte) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fetchCall{host, nonce})
	f.mu.Unlock()
	return f.result(ctx, host, nonce)
}

func (f *recordingFetcher) hosts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var hosts []string
	for _, c := range f.calls {
		hosts = append(hosts, c.host)
	}
	return hosts
}

func TestFetcherOptionsAreCheckedBeforeNetworkIO(t *testing.T) {
	refuseDirectFetches(t)
	// A done context makes discovery itself fail, so only a check made before
	// discovery reports ErrConfiguration.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	invalid := map[string]struct {
		attestation AttestationFetcher
		router      RouterAttestationFetcher
	}{
		"empty URL":                 {AttestationRelay{}, RouterAttestationRelay{}},
		"plaintext remote URL":      {AttestationRelay{URL: "http://app.example/tinfoil"}, RouterAttestationRelay{URL: "http://app.example/tinfoil"}},
		"relative URL":              {AttestationRelay{URL: "/tinfoil"}, RouterAttestationRelay{URL: "/tinfoil"}},
		"other scheme":              {AttestationRelay{URL: "ftp://app.example"}, RouterAttestationRelay{URL: "ftp://app.example"}},
		"user information":          {AttestationRelay{URL: "https://user:pass@app.example"}, RouterAttestationRelay{URL: "https://user:pass@app.example"}},
		"empty query":               {AttestationRelay{URL: "https://app.example/?"}, RouterAttestationRelay{URL: "https://app.example/?"}},
		"query":                     {AttestationRelay{URL: "https://app.example/?a=1"}, RouterAttestationRelay{URL: "https://app.example/?a=1"}},
		"empty fragment":            {AttestationRelay{URL: "https://app.example/#"}, RouterAttestationRelay{URL: "https://app.example/#"}},
		"pointer to an invalid URL": {&AttestationRelay{URL: "http://app.example"}, &RouterAttestationRelay{URL: "http://app.example"}},
		"nil pointer":               {(*AttestationRelay)(nil), (*RouterAttestationRelay)(nil)},
		"nil function":              {AttestationFetcherFunc(nil), RouterAttestationFetcherFunc(nil)},
	}
	for name, tc := range invalid {
		t.Run(name, func(t *testing.T) {
			_, err := unverifiedEnclaveHTTPClient("enclave.example", RepoPin{Repo: "org/repo"}, &EnclaveOptions{FetchAttestation: tc.attestation})
			require.ErrorIs(t, err, ErrConfiguration)
			c, err := NewEnclaveHTTPClient(ctx, "enclave.example", RepoPin{Repo: "org/repo"}, &EnclaveOptions{FetchAttestation: tc.attestation})
			require.Nil(t, c)
			require.ErrorIs(t, err, ErrConfiguration)
			r, err := NewRouterHTTPClient(ctx, &RouterOptions{FetchAttestation: tc.attestation})
			require.Nil(t, r)
			require.ErrorIs(t, err, ErrConfiguration)
			r, err = NewRouterHTTPClient(ctx, &RouterOptions{FetchRouterAttestation: tc.router})
			require.Nil(t, r)
			require.ErrorIs(t, err, ErrConfiguration)
		})
	}
	for _, url := range []string{"https://app.example", "https://app.example/tinfoil/", "http://localhost:8080/tinfoil", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		_, err := unverifiedEnclaveHTTPClient("enclave.example", RepoPin{Repo: "org/repo"}, &EnclaveOptions{FetchAttestation: AttestationRelay{URL: url}})
		require.NoError(t, err, url)
		_, err = NewRouterHTTPClient(ctx, &RouterOptions{FetchAttestation: &AttestationRelay{URL: url}, FetchRouterAttestation: RouterAttestationRelay{URL: url}})
		require.ErrorIs(t, err, context.Canceled, "%s passes the checks and reaches discovery", url)
	}
}

func TestAttestationRelayRequest(t *testing.T) {
	requests := make(chan *http.Request, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Clone(context.Background())
		_, _ = io.WriteString(w, "document")
	}))
	t.Cleanup(server.Close)
	nonce := make([]byte, document.NonceSize)
	nonce[0] = 0xAB
	for mount, path := range map[string]string{
		"":          "/.well-known/tinfoil-attestation",
		"/":         "/.well-known/tinfoil-attestation",
		"/tinfoil":  "/tinfoil/.well-known/tinfoil-attestation",
		"/tinfoil/": "/tinfoil/.well-known/tinfoil-attestation",
	} {
		body, err := AttestationRelay{URL: server.URL + mount}.FetchAttestation(t.Context(), "enclave.example:8443", nonce)
		require.NoError(t, err, mount)
		require.Equal(t, "document", string(body))
		r := <-requests
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, path, r.URL.Path, "mounted at %q", mount)
		require.Equal(t, "nonce="+hex.EncodeToString(nonce)+"&enclave=enclave.example%3A8443", r.URL.RawQuery)
		require.Equal(t, sdkinfo.Name, r.Header.Get("Tinfoil-SDK"))
		require.Equal(t, sdkinfo.Version(), r.Header.Get("Tinfoil-SDK-Version"))
	}
}

func TestAttestationRelayAppliesTheFetchRules(t *testing.T) {
	var status int
	var location string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if location != "" {
			http.Redirect(w, r, location, http.StatusFound)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	relay := AttestationRelay{URL: server.URL}
	nonce := make([]byte, document.NonceSize)

	status = http.StatusBadGateway
	_, err := relay.FetchAttestation(t.Context(), "enclave.example", nonce)
	require.ErrorIs(t, err, ErrNetwork, "an error status")

	status, location = http.StatusOK, server.URL+"/elsewhere"
	_, err = relay.FetchAttestation(t.Context(), "enclave.example", nonce)
	require.ErrorIs(t, err, ErrNetwork)
	require.ErrorContains(t, err, "refusing redirect to non-HTTPS URL")

	// An AttestationRelay that a caller embeds in its own type isn't checked
	// at construction, so the relay checks its URL itself.
	_, err = AttestationRelay{URL: "http://app.example"}.FetchAttestation(t.Context(), "enclave.example", nonce)
	require.ErrorIs(t, err, ErrConfiguration)
}

// routerRelayServer is a router attestation relay that answers each request with the
// result of respond, and records each request.
type routerRelayServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []*http.Request
}

func newRouterRelayServer(t *testing.T, respond func(w http.ResponseWriter, r *http.Request)) *routerRelayServer {
	t.Helper()
	s := &routerRelayServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.Clone(context.Background()))
		s.mu.Unlock()
		respond(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestRouterRelayRequest(t *testing.T) {
	server := newRouterRelayServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Tinfoil-Router-Host", "router.example:8443")
		_, _ = io.WriteString(w, "document")
	})
	nonce := make([]byte, document.NonceSize)
	nonce[0] = 0xAB
	for mount, path := range map[string]string{"": "/router-attestation", "/": "/router-attestation", "/tinfoil": "/tinfoil/router-attestation", "/tinfoil/": "/tinfoil/router-attestation"} {
		server.requests = nil
		host, doc, err := RouterAttestationRelay{URL: server.URL + mount}.FetchRouterAttestation(t.Context(), nonce, nil)
		require.NoError(t, err)
		require.Equal(t, "router.example:8443", host)
		require.Equal(t, "document", string(doc))
		r := server.requests[0]
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, path, r.URL.Path, "mounted at %q", mount)
		require.Equal(t, "nonce="+hex.EncodeToString(nonce), r.URL.RawQuery, "only the nonce when nothing is excluded")
		require.Equal(t, sdkinfo.Name, r.Header.Get("Tinfoil-SDK"))
		require.Equal(t, sdkinfo.Version(), r.Header.Get("Tinfoil-SDK-Version"))
		require.Empty(t, r.Header.Get("Authorization"))
	}
	server.requests = nil
	_, _, err := RouterAttestationRelay{URL: server.URL}.FetchRouterAttestation(t.Context(), nonce, []string{"a.example", "b.example:8443"})
	require.NoError(t, err)
	require.Equal(t, "nonce="+hex.EncodeToString(nonce)+"&exclude=a.example,b.example%3A8443", server.requests[0].URL.RawQuery)
}

func TestRouterRelayAppliesTheFetchRules(t *testing.T) {
	nonce := make([]byte, document.NonceSize)
	for name, respond := range map[string]func(w http.ResponseWriter, r *http.Request){
		"error status": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Tinfoil-Router-Host", "router.example")
			w.WriteHeader(http.StatusServiceUnavailable)
		},
		"oversized body": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Tinfoil-Router-Host", "router.example")
			_, _ = io.WriteString(w, strings.Repeat("a", 32<<20+1))
		},
		"missing host": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "document") },
		"invalid host": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Tinfoil-Router-Host", "https://router.example/")
			_, _ = io.WriteString(w, "document")
		},
		"insecure redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://"+r.Host+"/elsewhere", http.StatusFound)
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := newRouterRelayServer(t, respond)
			_, _, err := RouterAttestationRelay{URL: server.URL}.FetchRouterAttestation(t.Context(), nonce, nil)
			require.ErrorIs(t, err, ErrNetwork)
		})
	}
	// A RouterAttestationRelay that a caller embeds in its own type isn't checked at
	// construction, so the relay checks its URL itself.
	_, _, err := RouterAttestationRelay{URL: "http://app.example"}.FetchRouterAttestation(t.Context(), nonce, nil)
	require.ErrorIs(t, err, ErrConfiguration)
}

// buildDocument returns a document that answers nonce, which the verifier
// rejects only at a step after it has checked the nonce.
func buildDocument(nonce []byte) ([]byte, error) {
	return document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: collateral.FormatV3}, func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("quote"), nil
	})
}

// Candidates from a router attestation relay go through discovery as Tinfoil's do: a
// rejected one is excluded from the next fetch, and a failed fetch falls back
// to inference.tinfoil.sh, whose document comes through FetchAttestation.
func TestRouterClientDiscoversThroughARouterRelay(t *testing.T) {
	server := newRouterRelayServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("exclude") {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		// The handler runs on the server's goroutine, so it reports a failure
		// as a status, which the assertions below catch, rather than with
		// require.
		nonce, err := hex.DecodeString(r.URL.Query().Get("nonce"))
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		doc, err := buildDocument(nonce)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Tinfoil-Router-Host", "a.example")
		_, _ = w.Write(doc)
	})
	refuseFetchesExcept(t, server.URL)
	fetcher := &recordingFetcher{result: func(context.Context, string, []byte) ([]byte, error) { return nil, errors.New("unreachable") }}
	var attempts []string
	_, err := NewRouterHTTPClient(t.Context(), &RouterOptions{
		FetchAttestation:       fetcher,
		FetchRouterAttestation: RouterAttestationRelay{URL: server.URL},
		OnVerificationAttempt:  func(host string, _ *verify.VerificationReport, _ error) { attempts = append(attempts, host) },
	})
	require.ErrorIs(t, err, ErrNetwork, "the fallback can't be verified")
	require.Len(t, server.requests, 2)
	require.Equal(t, "a.example", server.requests[1].URL.Query().Get("exclude"))
	require.NotEqual(t, server.requests[0].URL.Query().Get("nonce"), server.requests[1].URL.Query().Get("nonce"))
	require.Equal(t, []string{"inference.tinfoil.sh", "inference.tinfoil.sh"}, fetcher.hosts(), "only the fallback, with its retry, comes through FetchAttestation")
	require.Equal(t, []string{"a.example", "inference.tinfoil.sh", "inference.tinfoil.sh"}, attempts)
}

// With an EHBP proxy and both relays, discovery still runs, and every fetch
// goes to the relays.
func TestRouterClientWithAProxyAndBothRelays(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	refuseFetchesExcept(t, server.URL)
	origin := server.URL + "/tinfoil"
	_, err := NewRouterHTTPClient(t.Context(), &RouterOptions{
		Transport:              EHBP{ProxyURL: origin},
		FetchAttestation:       AttestationRelay{URL: origin},
		FetchRouterAttestation: RouterAttestationRelay{URL: origin},
	})
	require.ErrorIs(t, err, ErrNetwork)
	require.Equal(t, []string{
		"/tinfoil/router-attestation",
		"/tinfoil/.well-known/tinfoil-attestation",
		"/tinfoil/.well-known/tinfoil-attestation",
	}, paths, "discovery, then the fallback with its retry")
}

// A caller's FetchRouterAttestation error is a failed fetch: discovery falls back
// without contacting Tinfoil's endpoint.
func TestAFetchRouterErrorFallsBack(t *testing.T) {
	refuseDirectFetches(t)
	var calls int
	var attempts []string
	fetcher := &recordingFetcher{result: func(context.Context, string, []byte) ([]byte, error) { return nil, errors.New("unreachable") }}
	_, err := NewRouterHTTPClient(t.Context(), &RouterOptions{
		FetchAttestation: fetcher,
		FetchRouterAttestation: RouterAttestationFetcherFunc(func(context.Context, []byte, []string) (string, []byte, error) {
			calls++
			return "", nil, fetchErr(ErrConfiguration, errors.New("relay misconfigured"))
		}),
		OnVerificationAttempt: func(host string, _ *verify.VerificationReport, _ error) { attempts = append(attempts, host) },
	})
	require.ErrorIs(t, err, ErrNetwork, "the fallback's error, not the fetcher's")
	require.NotErrorIs(t, err, ErrConfiguration)
	require.Equal(t, 1, calls)
	require.Equal(t, []string{"inference.tinfoil.sh", "inference.tinfoil.sh"}, attempts)
}

func TestAttestationFetcherServesEveryVerification(t *testing.T) {
	refuseDirectFetches(t)
	synctest.Test(t, func(t *testing.T) {
		fetcher := &recordingFetcher{result: func(context.Context, string, []byte) ([]byte, error) { return []byte("{}"), nil }}
		_, err := NewEnclaveHTTPClient(context.Background(), "enclave.example", RepoPin{Repo: "org/repo"}, &EnclaveOptions{FetchAttestation: fetcher})
		require.ErrorIs(t, err, ErrAttestation, "the document is verified")
		require.NotErrorIs(t, err, ErrNetwork)
		require.Equal(t, []string{"enclave.example", "enclave.example"}, fetcher.hosts(), "initial verification, with its retry")
		require.Len(t, fetcher.calls[0].nonce, document.NonceSize)
		require.NotEqual(t, fetcher.calls[0].nonce, fetcher.calls[1].nonce, "each attempt has a fresh nonce")

		c, err := unverifiedEnclaveHTTPClient("enclave.example", RepoPin{Repo: "org/repo"}, &EnclaveOptions{FetchAttestation: AttestationFetcherFunc(fetcher.FetchAttestation)})
		require.NoError(t, err)
		_, err = c.Reverify(context.Background())
		require.ErrorIs(t, err, ErrAttestation)
		_, err = c.EnsureVerified(context.Background())
		require.ErrorIs(t, err, ErrAttestation)
		require.Len(t, fetcher.hosts(), 6, "re-verification uses the fetcher too")

		fetcher.calls = nil
		_, err = NewRouterHTTPClient(context.Background(), &RouterOptions{
			FetchAttestation: fetcher,
			FetchRouterAttestation: RouterAttestationFetcherFunc(func(_ context.Context, nonce []byte, exclude []string) (string, []byte, error) {
				if len(exclude) == 2 {
					return "", nil, errors.New("no router left")
				}
				return []string{"a.example", "b.example"}[len(exclude)], []byte("{}"), nil
			}),
		})
		require.ErrorIs(t, err, ErrAttestation)
		require.Equal(t, []string{"inference.tinfoil.sh", "inference.tinfoil.sh"}, fetcher.hosts(), "only the fallback; candidates' documents come from FetchRouterAttestation")
	})
}

func TestAttestationFetcherErrors(t *testing.T) {
	refuseDirectFetches(t)
	cause := errors.New("relay unavailable")
	for name, tc := range map[string]struct {
		err   error
		is    error
		calls int
	}{
		"plain error":         {cause, ErrNetwork, 2},
		"network error":       {fetchErr(ErrNetwork, cause), ErrNetwork, 2},
		"attestation error":   {fetchErr(ErrAttestation, cause), ErrAttestation, 2},
		"configuration error": {fetchErr(ErrConfiguration, cause), ErrConfiguration, 1},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				fetcher := &recordingFetcher{result: func(context.Context, string, []byte) ([]byte, error) { return nil, tc.err }}
				_, err := NewEnclaveHTTPClient(context.Background(), "enclave.example", RepoPin{Repo: "org/repo"}, &EnclaveOptions{FetchAttestation: fetcher})
				require.ErrorIs(t, err, tc.is)
				require.ErrorIs(t, err, cause)
				for _, other := range []error{ErrNetwork, ErrAttestation, ErrConfiguration} {
					if other != tc.is {
						require.NotErrorIs(t, err, other, "an SDK category is kept, not wrapped")
					}
				}
				require.Len(t, fetcher.calls, tc.calls, "a configuration error isn't retried")
			})
		})
	}
}

// fetchErr returns cause in the SDK category, as a caller's fetcher that
// calls a relay would.
func fetchErr(category, cause error) error {
	switch category {
	case ErrNetwork:
		return errs.Network(cause)
	case ErrAttestation:
		return errs.Attestation(cause)
	default:
		return errs.Configuration(cause)
	}
}

func TestCancellationPassesThroughAFetcher(t *testing.T) {
	refuseDirectFetches(t)
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		fetcher := &recordingFetcher{result: func(ctx context.Context, _ string, _ []byte) ([]byte, error) {
			select {
			case <-release:
				return nil, errors.New("released")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := NewEnclaveHTTPClient(ctx, "enclave.example", RepoPin{Repo: "org/repo"}, &EnclaveOptions{FetchAttestation: fetcher})
			done <- err
		}()
		synctest.Wait()
		cancel()
		err := <-done
		require.Equal(t, context.Canceled, err, "the caller's cancellation, unwrapped")

		ctx, cancel = context.WithCancel(context.Background())
		go func() {
			_, err := NewRouterHTTPClient(ctx, &RouterOptions{
				FetchAttestation: fetcher,
				FetchRouterAttestation: RouterAttestationFetcherFunc(func(ctx context.Context, _ []byte, _ []string) (string, []byte, error) {
					<-ctx.Done()
					return "", nil, ctx.Err()
				}),
			})
			done <- err
		}()
		synctest.Wait()
		cancel()
		require.Equal(t, context.Canceled, <-done, "discovery fails with the caller's cancellation, not a fallback")
		close(release)
		time.Sleep(time.Minute) // let the abandoned verifications finish their retries
	})
}

func TestARelayPointerIsCopied(t *testing.T) {
	var hosts []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosts = append(hosts, r.URL.Query().Get("enclave"))
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	relay := &AttestationRelay{URL: server.URL}
	c, err := unverifiedEnclaveHTTPClient("enclave.example", RepoPin{Repo: "org/repo"}, &EnclaveOptions{FetchAttestation: relay})
	require.NoError(t, err)
	relay.URL = "http://app.example"
	_, err = c.attestedClient.keyed.Reverify(t.Context())
	require.ErrorIs(t, err, ErrNetwork)
	require.Equal(t, []string{"enclave.example", "enclave.example"}, hosts, "the client keeps the relay that it checked, for the attempt and its retry")
}

func TestLiveAttestationFetcher(t *testing.T) {
	testutil.RequireLive(t, "TINFOIL_ENCLAVE", "TINFOIL_REPO")
	host, trust := os.Getenv("TINFOIL_ENCLAVE"), RepoPin{Repo: os.Getenv("TINFOIL_REPO")}
	direct := &recordingFetcher{result: fetch.Document}
	c, err := NewEnclaveHTTPClient(t.Context(), host, trust, &EnclaveOptions{FetchAttestation: direct})
	require.NoError(t, err, "a document that a fetcher delivers verifies")
	_, err = c.Reverify(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{host, host}, direct.hosts())

	wrongNonce := AttestationFetcherFunc(func(ctx context.Context, host string, nonce []byte) ([]byte, error) {
		other, err := document.RandomNonce()
		if err != nil {
			return nil, err
		}
		return fetch.Document(ctx, host, other)
	})
	_, err = NewEnclaveHTTPClient(t.Context(), host, trust, &EnclaveOptions{FetchAttestation: wrongNonce})
	require.ErrorIs(t, err, ErrAttestation, "a document for another nonce is rejected")
}

func TestLiveRouterClientWithFetchers(t *testing.T) {
	testutil.RequireLive(t)
	var proposed []string
	direct := &recordingFetcher{result: fetch.Document}
	c, err := NewRouterHTTPClient(t.Context(), &RouterOptions{
		FetchAttestation: direct,
		FetchRouterAttestation: RouterAttestationFetcherFunc(func(ctx context.Context, nonce []byte, exclude []string) (string, []byte, error) {
			host, doc, err := RouterAttestationRelay{URL: "https://atc.tinfoil.sh"}.FetchRouterAttestation(ctx, nonce, exclude)
			proposed = append(proposed, host)
			return host, doc, err
		}),
	})
	require.NoError(t, err)
	require.NotEmpty(t, proposed, "ATC serves the relay protocol's router path")
	require.Equal(t, proposed[len(proposed)-1], c.Enclave(), "the client uses the router that the relay proposed")
	require.Empty(t, direct.hosts(), "the candidate's document came with it")
	_, err = c.Reverify(t.Context())
	require.NoError(t, err)
	require.Equal(t, []string{c.Enclave()}, direct.hosts(), "re-verification goes through FetchAttestation")
}

// An attestation document doesn't name its host, so a document of another
// router verifies; the channel binding then refuses the host that the client
// connects to.
func TestLiveAnotherEnclavesDocumentFailsAtChannelBinding(t *testing.T) {
	testutil.RequireLive(t)
	relay := RouterAttestationRelay{URL: "https://atc.tinfoil.sh"}
	nonce, err := document.RandomNonce()
	require.NoError(t, err)
	first, _, err := relay.FetchRouterAttestation(t.Context(), nonce, nil)
	require.NoError(t, err)
	second, _, err := relay.FetchRouterAttestation(t.Context(), nonce, []string{first})
	if err != nil {
		t.Skip("needs two routers")
	}
	other := AttestationFetcherFunc(func(ctx context.Context, _ string, nonce []byte) ([]byte, error) {
		return fetch.Document(ctx, second, nonce)
	})
	c, err := NewEnclaveHTTPClient(t.Context(), first, RepoPin{Repo: router.Name}, &EnclaveOptions{FetchAttestation: other})
	require.NoError(t, err, "the document verifies")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, c.BaseURL()+"v1/models", nil)
	require.NoError(t, err)
	_, err = c.Do(req)
	require.ErrorIs(t, err, ErrAttestation, "the TLS key doesn't match the document")
}
