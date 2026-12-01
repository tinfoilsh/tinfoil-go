package router

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/sdkinfo"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/internal/verifytest"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// newTLS is the transport Discover makes for each router in these tests.
var newTLS = transport.TLS

// setDefaultClient sends every direct fetch through rt for the duration of t.
func setDefaultClient(t *testing.T, rt roundTripFunc) {
	t.Helper()
	original := http.DefaultClient
	t.Cleanup(func() { http.DefaultClient = original })
	http.DefaultClient = &http.Client{Transport: rt}
}

// refuseDirectFetches fails the test if anything is fetched directly. A
// request whose context is already done sends nothing, so it only fails.
func refuseDirectFetches(t *testing.T) {
	t.Helper()
	setDefaultClient(t, func(req *http.Request) (*http.Response, error) {
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		t.Errorf("nothing is fetched directly, but %s was", req.URL)
		return nil, errors.New("no network in this test")
	})
}

// routerResponse is a response from the router endpoint that names host, or
// names no router when host is empty.
func routerResponse(req *http.Request, status int, host, body string) *http.Response {
	header := http.Header{}
	if host != "" {
		header.Set(HostHeader, host)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: req}
}

// builtDocument returns a document that answers nonce, which the verifier
// rejects only at a step after it has checked the nonce.
func builtDocument(t *testing.T, nonce []byte) []byte {
	t.Helper()
	doc, err := document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: collateral.FormatV3}, func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("quote"), nil
	})
	require.NoError(t, err)
	return doc
}

// routerCall is one call to a routerFetcher.
type routerCall struct {
	nonce   []byte
	exclude []string
}

// routerFetcher records each call and returns what result returns for it.
type routerFetcher struct {
	mu     sync.Mutex
	calls  []routerCall
	result func(ctx context.Context, call int, nonce []byte) (string, []byte, error)
}

func (f *routerFetcher) fetch(ctx context.Context, nonce []byte, exclude []string) (string, []byte, error) {
	f.mu.Lock()
	call := len(f.calls)
	f.calls = append(f.calls, routerCall{nonce, exclude})
	f.mu.Unlock()
	return f.result(ctx, call, nonce)
}

// documentFetcher records the hosts whose attestation documents are fetched,
// and fails each fetch.
type documentFetcher struct {
	mu    sync.Mutex
	hosts []string
}

func (f *documentFetcher) fetch(_ context.Context, host string, _ []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hosts = append(f.hosts, host)
	return nil, errors.New("unreachable")
}

// passingTransport makes a transport whose verification of any document
// passes, counting each verification in verified.
func passingTransport(verified *int) func(*enclave.Enclave) *transport.Transport {
	return func(e *enclave.Enclave) *transport.Transport {
		return transport.TLS(enclave.NewForTest(e.Host(), func() (*verify.VerificationReport, error) {
			*verified++
			return verifytest.NewReport(verifytest.Fields{CodeTag: e.Host(), FreshnessExpiresAt: time.Now().Add(time.Hour), CryptoMaterial: []document.CryptoMaterialItem{
				{ID: document.CryptoMaterialIDTLS, Format: document.KeySPKIFPSHA256V1Format, Data: "aa"},
			}}), nil
		}, func(_ string, r *verify.VerificationReport, err error) { e.Notify(r, err) }))
	}
}

func TestURL(t *testing.T) {
	nonce := make([]byte, document.NonceSize)
	nonce[0] = 0xAB
	query := "?nonce=" + hex.EncodeToString(nonce)
	for base, want := range map[string]string{
		"https://atc.tinfoil.sh":        "https://atc.tinfoil.sh/router-attestation",
		"https://app.example":           "https://app.example/router-attestation",
		"https://app.example/":          "https://app.example/router-attestation",
		"https://app.example/tinfoil":   "https://app.example/tinfoil/router-attestation",
		"https://app.example/tinfoil/":  "https://app.example/tinfoil/router-attestation",
		"http://127.0.0.1:8080/tinfoil": "http://127.0.0.1:8080/tinfoil/router-attestation",
	} {
		got, err := URL(base, nonce, nil)
		require.NoError(t, err, base)
		require.Equal(t, want+query, got, "only the nonce when nothing is excluded")
	}
	got, err := URL("https://app.example/tinfoil", nonce, []string{"a.example", "b.example:8443", "[::1]:8443"})
	require.NoError(t, err)
	require.Equal(t, "https://app.example/tinfoil/router-attestation"+query+"&exclude=a.example,b.example%3A8443,%5B%3A%3A1%5D%3A8443", got)
	for _, bad := range []string{"", "/tinfoil", "https://app.example/?", "https://app.example#x", "https://u:p@app.example", "ftp://app.example"} {
		_, err := URL(bad, nonce, nil)
		require.Error(t, err, bad)
	}
	_, err = URL("https://app.example", nonce[:4], nil)
	require.Error(t, err, "a short nonce")
}

func TestFetchReadsTheHostAndTheDocument(t *testing.T) {
	nonce := make([]byte, document.NonceSize)
	var got *http.Request
	setDefaultClient(t, func(req *http.Request) (*http.Response, error) {
		got = req
		return routerResponse(req, http.StatusOK, "router.example:8443", "document"), nil
	})
	host, doc, err := Fetch(t.Context(), "https://app.example/tinfoil", nonce, []string{"a.example"})
	require.NoError(t, err)
	require.Equal(t, "router.example:8443", host)
	require.Equal(t, "document", string(doc))
	require.Equal(t, http.MethodGet, got.Method)
	require.Equal(t, "/tinfoil/router-attestation", got.URL.Path)
	require.Equal(t, "nonce="+hex.EncodeToString(nonce)+"&exclude=a.example", got.URL.RawQuery)
	require.Equal(t, sdkinfo.Name, got.Header.Get("Tinfoil-SDK"))
	require.Equal(t, sdkinfo.Version(), got.Header.Get("Tinfoil-SDK-Version"))
	require.Empty(t, got.Header.Get("Authorization"), "nothing that identifies the caller")
}

func TestFetchAppliesTheFetchRules(t *testing.T) {
	nonce := make([]byte, document.NonceSize)
	for name, tc := range map[string]struct {
		status int
		host   string
		body   string
	}{
		"error status":         {http.StatusServiceUnavailable, "router.example", ""},
		"redirect status":      {http.StatusNotModified, "router.example", ""},
		"oversized body":       {http.StatusOK, "router.example", strings.Repeat("a", 32<<20+1)},
		"missing host":         {http.StatusOK, "", "document"},
		"URL as host":          {http.StatusOK, "https://router.example", "document"},
		"host with a path":     {http.StatusOK, "router.example/path", "document"},
		"user information":     {http.StatusOK, "user@router.example", "document"},
		"host with a query":    {http.StatusOK, "router.example?a=1", "document"},
		"host with a fragment": {http.StatusOK, "router.example#f", "document"},
		"host with a space":    {http.StatusOK, "router .example", "document"},
	} {
		t.Run(name, func(t *testing.T) {
			setDefaultClient(t, func(req *http.Request) (*http.Response, error) {
				return routerResponse(req, tc.status, tc.host, tc.body), nil
			})
			_, _, err := Fetch(t.Context(), defaultBaseURL, nonce, nil)
			require.ErrorIs(t, err, errs.ErrNetwork)
		})
	}
}

func TestFetchRefusesARepeatedHostHeader(t *testing.T) {
	nonce := make([]byte, document.NonceSize)
	for name, hosts := range map[string][]string{
		"two routers":     {"a.example", "b.example"},
		"the same router": {"a.example", "a.example"},
		"one of them bad": {"a.example", "a .example"},
	} {
		t.Run(name, func(t *testing.T) {
			setDefaultClient(t, func(req *http.Request) (*http.Response, error) {
				resp := routerResponse(req, http.StatusOK, "", "document")
				for _, host := range hosts {
					resp.Header.Add(HostHeader, host)
				}
				return resp, nil
			})
			_, _, err := Fetch(t.Context(), defaultBaseURL, nonce, nil)
			require.ErrorIs(t, err, errs.ErrNetwork)
		})
	}
}

func TestFetchRefusesInsecureRedirects(t *testing.T) {
	nonce := make([]byte, document.NonceSize)
	for location, refused := range map[string]bool{
		"https://mirror.example/router-attestation": false,
		"http://mirror.example/router-attestation":  true,
	} {
		setDefaultClient(t, func(req *http.Request) (*http.Response, error) {
			if req.URL.Host == "atc.tinfoil.sh" {
				return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {location}}, Body: http.NoBody, Request: req}, nil
			}
			return routerResponse(req, http.StatusOK, "router.example", "document"), nil
		})
		host, _, err := Fetch(context.Background(), defaultBaseURL, nonce, nil)
		if refused {
			require.ErrorContains(t, err, "refusing redirect to non-HTTPS URL")
			continue
		}
		require.NoError(t, err)
		require.Equal(t, "router.example", host)
	}
}

// Without a fetcher, candidates come from Tinfoil's endpoint, and the
// fallback's document directly from it.
func TestDiscoverFetchesCandidatesFromTinfoil(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var requests []*http.Request
		nonces := map[string]bool{}
		setDefaultClient(t, func(req *http.Request) (*http.Response, error) {
			mu.Lock()
			defer mu.Unlock()
			requests = append(requests, req)
			switch req.URL.Host {
			case "atc.tinfoil.sh":
				nonces[req.URL.Query().Get("nonce")] = true
				nonce, err := hex.DecodeString(req.URL.Query().Get("nonce"))
				require.NoError(t, err)
				if req.URL.Query().Has("exclude") {
					return routerResponse(req, http.StatusServiceUnavailable, "", ""), nil
				}
				return routerResponse(req, http.StatusOK, "a.example", string(builtDocument(t, nonce))), nil
			default:
				return nil, errors.New("unreachable")
			}
		})
		s, err := Discover(context.Background(), Options{NewTransport: newTLS})
		require.NoError(t, err)
		require.Equal(t, FallbackHost, s.Enclave().Host(), "no router is left")
		_, err = s.EnsureVerified(context.Background())
		require.ErrorIs(t, err, errs.ErrNetwork)
		var urls []string
		for _, r := range requests {
			urls = append(urls, r.URL.Scheme+"://"+r.URL.Host+r.URL.Path)
		}
		require.Equal(t, []string{
			"https://atc.tinfoil.sh/router-attestation",
			"https://atc.tinfoil.sh/router-attestation",
			"https://inference.tinfoil.sh/.well-known/tinfoil-attestation",
			"https://inference.tinfoil.sh/.well-known/tinfoil-attestation",
		}, urls, "the candidate is verified from the document that came with it, and the fallback with one retry")
		require.Equal(t, "a.example", requests[1].URL.Query().Get("exclude"))
		require.Len(t, nonces, 2, "a fresh nonce for each candidate")
	})
}

// A rejected candidate is excluded from the next fetch, which has a fresh
// nonce, and each document is verified against the nonce that was sent for
// it.
func TestDiscoverExcludesRejectedCandidates(t *testing.T) {
	refuseDirectFetches(t)
	var seen []error
	f := &routerFetcher{result: func(_ context.Context, call int, nonce []byte) (string, []byte, error) {
		switch call {
		case 0:
			return "a.example", builtDocument(t, nonce), nil
		case 1:
			other, err := document.RandomNonce()
			require.NoError(t, err)
			return "b.example:8443", builtDocument(t, other), nil
		default:
			return "", nil, errors.New("no router left")
		}
	}}
	attestation := &documentFetcher{}
	s, err := Discover(context.Background(), Options{
		NewTransport:     newTLS,
		Fetch:            f.fetch,
		FetchAttestation: attestation.fetch,
		OnVerification:   func(_ string, _ *verify.VerificationReport, err error) { seen = append(seen, err) },
	})
	require.NoError(t, err)
	require.Equal(t, FallbackHost, s.Enclave().Host())
	require.Len(t, f.calls, 3)
	require.Empty(t, f.calls[0].exclude, "nothing is excluded at first")
	require.Equal(t, []string{"a.example"}, f.calls[1].exclude)
	require.Equal(t, []string{"a.example", "b.example:8443"}, f.calls[2].exclude, "in the order that they were rejected")
	require.NotEqual(t, f.calls[0].nonce, f.calls[1].nonce, "a fresh nonce for each candidate")
	require.NotEqual(t, f.calls[1].nonce, f.calls[2].nonce)
	require.Len(t, seen, 2)
	require.ErrorIs(t, seen[0], errs.ErrAttestation)
	require.NotContains(t, seen[0].Error(), "challenge nonce", "the document answers the nonce that was sent")
	require.ErrorIs(t, seen[1], errs.ErrAttestation)
	require.ErrorContains(t, seen[1], "challenge nonce does not match", "a document for another nonce is rejected")
	require.Empty(t, attestation.hosts, "candidates' documents come only from the router fetch")
}

func TestDiscoverChecksWhatTheFetcherReturns(t *testing.T) {
	refuseDirectFetches(t)
	for name, result := range map[string]func(call int, nonce []byte) (string, []byte, error){
		"error":          func(int, []byte) (string, []byte, error) { return "a.example", []byte("x"), errors.New("unavailable") },
		"no host":        func(int, []byte) (string, []byte, error) { return "", []byte("x"), nil },
		"URL as host":    func(int, []byte) (string, []byte, error) { return "https://a.example", []byte("x"), nil },
		"host with path": func(int, []byte) (string, []byte, error) { return "a.example/v1", []byte("x"), nil },
		"oversized":      func(int, []byte) (string, []byte, error) { return "a.example", make([]byte, 32<<20+1), nil },
		"excluded host":  func(_ int, nonce []byte) (string, []byte, error) { return "a.example", builtDocument(t, nonce), nil },
		"excluded, cased": func(call int, nonce []byte) (string, []byte, error) {
			return []string{"a.example", "A.Example"}[call], builtDocument(t, nonce), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := &routerFetcher{result: func(_ context.Context, call int, nonce []byte) (string, []byte, error) { return result(call, nonce) }}
			var verified []string
			s, err := Discover(context.Background(), Options{
				NewTransport:   newTLS,
				Fetch:          f.fetch,
				OnVerification: func(host string, _ *verify.VerificationReport, _ error) { verified = append(verified, host) },
			})
			require.NoError(t, err)
			require.Equal(t, FallbackHost, s.Enclave().Host(), "a failed fetch falls back")
			if strings.HasPrefix(name, "excluded") {
				require.Len(t, f.calls, 2, "a host that was excluded ends discovery")
				require.Equal(t, []string{"a.example"}, verified, "and isn't verified again")
				return
			}
			require.Len(t, f.calls, 1, "a failed fetch ends discovery")
			require.Empty(t, verified)
		})
	}
}

// The chosen candidate keeps the verification of the document that came with
// it, so nothing verifies it again until it expires.
func TestDiscoverKeepsTheChosenCandidatesVerification(t *testing.T) {
	refuseDirectFetches(t)
	var verified int
	f := &routerFetcher{result: func(_ context.Context, _ int, nonce []byte) (string, []byte, error) {
		return "router.example", builtDocument(t, nonce), nil
	}}
	attestation := &documentFetcher{}
	var chosen *enclave.Enclave
	s, err := Discover(context.Background(), Options{
		NewTransport: func(e *enclave.Enclave) *transport.Transport {
			chosen = e
			return passingTransport(&verified)(e)
		},
		Fetch:            f.fetch,
		FetchAttestation: attestation.fetch,
	})
	require.NoError(t, err)
	require.Equal(t, "router.example", s.Enclave().Host())
	require.Equal(t, 1, verified)
	current := s.CurrentVerification()
	require.NotNil(t, current, "the candidate's verification admits requests")
	require.Equal(t, "router.example", current.Metadata.Host)
	_, err = s.EnsureVerified(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, verified, "the client doesn't verify the router again")
	require.Len(t, f.calls, 1)
	require.Empty(t, attestation.hosts)

	// The test replaces the candidate's verification, so verify the enclave
	// that discovery made for it, as the client does when it verifies again.
	synctest.Test(t, func(t *testing.T) {
		_, err = chosen.Verify(nil)
	})
	require.Error(t, err)
	require.Equal(t, []string{"router.example", "router.example"}, attestation.hosts, "re-verification fetches through FetchAttestation, never through Fetch")
	require.Len(t, f.calls, 1)
}

// A candidate whose keys the transport can't use is rejected like one that
// fails verification.
func TestDiscoverRejectsACandidateWhoseKeysTheModeCantUse(t *testing.T) {
	refuseDirectFetches(t)
	f := &routerFetcher{result: func(_ context.Context, call int, nonce []byte) (string, []byte, error) {
		if call > 0 {
			return "", nil, errors.New("no router left")
		}
		return "router.example", builtDocument(t, nonce), nil
	}}
	var seen []error
	s, err := Discover(context.Background(), Options{
		// EHBP needs an HPKE key, which the report doesn't endorse.
		NewTransport: func(e *enclave.Enclave) *transport.Transport {
			return transport.WithEHBP(nil, enclave.NewForTest(e.Host(), func() (*verify.VerificationReport, error) {
				return verifytest.NewReport(verifytest.Fields{FreshnessExpiresAt: time.Now().Add(time.Hour), CryptoMaterial: []document.CryptoMaterialItem{
					{ID: document.CryptoMaterialIDTLS, Format: document.KeySPKIFPSHA256V1Format, Data: "aa"},
				}}), nil
			}, func(_ string, _ *verify.VerificationReport, err error) { seen = append(seen, err) }))
		},
		Fetch: f.fetch,
	})
	require.NoError(t, err)
	require.Equal(t, FallbackHost, s.Enclave().Host())
	require.Len(t, seen, 1)
	require.Error(t, seen[0])
	require.Equal(t, []string{"router.example"}, f.calls[1].exclude)
}

// One deadline bounds every fetch and verification: once it passes, no
// further candidate is obtained.
func TestDiscoverBoundsDiscoveryTime(t *testing.T) {
	refuseDirectFetches(t)
	synctest.Test(t, func(t *testing.T) {
		f := &routerFetcher{result: func(ctx context.Context, call int, nonce []byte) (string, []byte, error) {
			time.Sleep(7 * time.Second)
			return fmt.Sprintf("router%d.example", call), builtDocument(t, nonce), nil
		}}
		start := time.Now()
		s, err := Discover(context.Background(), Options{NewTransport: newTLS, Fetch: f.fetch})
		require.NoError(t, err)
		require.Equal(t, FallbackHost, s.Enclave().Host(), "discovery falls back")
		require.Len(t, f.calls, 5, "no candidate is obtained after the deadline")
		require.Equal(t, 35*time.Second, time.Since(start), "the fetch in progress at the deadline still returns")

		f = &routerFetcher{result: func(ctx context.Context, _ int, _ []byte) (string, []byte, error) {
			<-ctx.Done()
			return "", nil, ctx.Err()
		}}
		start = time.Now()
		s, err = Discover(context.Background(), Options{NewTransport: newTLS, Fetch: f.fetch})
		require.NoError(t, err)
		require.Equal(t, FallbackHost, s.Enclave().Host())
		require.Equal(t, discoveryTimeout, time.Since(start), "a fetcher's context ends at the deadline")
	})
}

// The caller's cancellation ends discovery with that cancellation, not with
// the fallback.
func TestDiscoverReturnsTheCallersCancellation(t *testing.T) {
	refuseDirectFetches(t)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		f := &routerFetcher{result: func(ctx context.Context, _ int, _ []byte) (string, []byte, error) {
			<-ctx.Done()
			return "", nil, errors.New("fetch stopped")
		}}
		done := make(chan error, 1)
		go func() {
			_, err := Discover(ctx, Options{NewTransport: newTLS, Fetch: f.fetch})
			done <- err
		}()
		synctest.Wait()
		cancel()
		require.Equal(t, context.Canceled, <-done)
	})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		setDefaultClient(t, func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			return nil, req.Context().Err()
		})
		done := make(chan error, 1)
		go func() {
			_, err := Discover(ctx, Options{NewTransport: newTLS})
			done <- err
		}()
		synctest.Wait()
		cancel()
		require.Equal(t, context.Canceled, <-done, "during a fetch from Tinfoil's endpoint")
	})
}

func TestLiveDiscoverRouter(t *testing.T) {
	testutil.RequireLive(t)
	client, err := Discover(t.Context(), Options{NewTransport: newTLS})
	require.NoError(t, err)
	// ATC may propose inference.tinfoil.sh as a candidate, since it serves
	// as a router too, so the host doesn't show which path was taken. The
	// verification does: discovery returns the fallback unverified.
	require.NotNil(t, client.CurrentVerification(), "discovery chose and verified a candidate rather than falling back")
	_, err = client.Reverify(t.Context())
	assert.NoError(t, err)
}

func TestLiveFetchFromTinfoil(t *testing.T) {
	testutil.RequireLive(t)
	nonce, err := document.RandomNonce()
	require.NoError(t, err)
	host, doc, err := fetchFromTinfoil(t.Context(), nonce, nil)
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(host, ".tinfoil.sh"), host)
	assert.NotEmpty(t, doc)
}

func TestLiveClientFallbackEnclave(t *testing.T) {
	testutil.RequireLive(t)
	defaultClient, err := enclave.New(enclave.Config{Host: FallbackHost, Pin: defaultRouterPin})
	require.NoError(t, err)
	_, err = defaultClient.Verify(nil)
	assert.NoError(t, err)
}

func TestCheckHostAcceptsOnlyOneSpellingOfARouter(t *testing.T) {
	for _, host := range []string{"router.example", "ROUTER.example", "router.example:8443", "a", "192.0.2.1", "192.0.2.1:8443", "[2001:db8::1]", "[2001:DB8::1]:8443", "[::1]", "a.example:444", "a.example:4430", "0.0.0.0", "255.255.255.255", "1x.example", "a.0b"} {
		assert.NoError(t, checkHost(host), host)
	}
	for _, host := range []string{
		"", "router-%61.example", "a.example%3A443", "a.example,b.example", "a.example, b.example",
		"a.example.", "a..example", ".a.example", "a_b.example", "router .example", "https://a.example",
		"a.example/path", "user@a.example", "a.example?q", "a.example#f",
		"[fe80::1%25en0]", "[fe80::1%en0]", "[2001:0db8::1]", "[2001:db8:0:0:0:0:0:1]", "[192.0.2.1]", "[::1", "[::1]x", "[::1]:0",
		"a.example:", "a.example:0", "a.example:0443", "a.example:65536", "a.example:+443", "a:b:c",
		"a.example:443", "[::1]:443", "192.0.2.1:443", "[::ffff:192.0.2.1]", "[::ffff:c000:201]", "[::FFFF:192.0.2.1]:8443",
		"127.1", "127.000.0.1", "256.0.0.1", "1.2.3.4.5", "0x7f.0.0.1", "a.0x7f", "a.0X7F", "a.123", "01.2.3.4",
		strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 127) + "aa",
	} {
		assert.Error(t, checkHost(host), host)
	}
}

func TestCheckHostQuotesOnlyTheStartOfALongHost(t *testing.T) {
	err := checkHost(strings.Repeat("%", 1<<20))
	require.Error(t, err)
	assert.Less(t, len(err.Error()), 1024, "the message must not carry the whole value")
}
