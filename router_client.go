package tinfoil

import (
	"context"
	"net/http"

	"github.com/tinfoilsh/tinfoil-go/internal/cachesecret"
	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/router"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

// RouterOptions configures a RouterHTTPClient.
type RouterOptions struct {
	// Transport is TLS or EHBP, and nil selects TLS{}. An EHBP ProxyURL
	// forwards requests to the router that discovery chooses.
	Transport Transport
	// Policy is the verification policy that applies on top of the router's
	// fixed trust; the zero Policy keeps every default. The client copies it,
	// so later changes by the caller have no effect.
	Policy verify.Policy
	// VerificationCheck, when set, is called with the verified facts of each
	// verification that passes Policy, before the client uses the router's
	// keys: for each router tried during discovery, and whenever the client
	// verifies again. Return an error to reject the router. Discovery then
	// excludes it and obtains another candidate; otherwise verification
	// fails with an ErrAttestation error that wraps the error and isn't
	// retried. Requests wait while it runs, so keep it fast; it may be
	// called concurrently.
	VerificationCheck func(v *verify.VerifiedFacts) error
	// OnVerificationAttempt, when set, is called once for every attempt to
	// verify a router, after the attempt's outcome is decided, as
	// EnclaveOptions.OnVerificationAttempt describes: for each router that
	// discovery tries, including the fallback, each with its own host, and
	// for the chosen router whenever the client verifies it again.
	OnVerificationAttempt func(host string, report *verify.VerificationReport, err error)
	// UserCacheSecret is the default prompt-cache scope for the client's
	// requests. A non-empty user_cache_secret string in a request's JSON body
	// overrides it, so a server can scope the cache to each end user, for
	// example with option.WithJSONSet("user_cache_secret", s). When it is
	// empty, the client uses a random secret that is generated in memory once
	// per process and that every client in the process shares; no environment
	// variable or file is read. Applications that want a stable secret across
	// processes or machines pass it here.
	// The secret never leaves the client: a body carries a user_cache_secret
	// and a cache_salt that the client derives from it alone, in place of any
	// that the caller wrote.
	// Use an opaque random value, not a raw user ID or API key.
	UserCacheSecret string
	// FetchAttestation, when set, obtains the attestation documents of the
	// fallback and of the chosen router whenever it is verified again, for
	// example through an AttestationRelay on the application's own origin;
	// nil fetches them directly from the router. The documents of the
	// candidates that discovery tries come from FetchRouterAttestation
	// instead. Every document is verified as a fetched one is.
	FetchAttestation AttestationFetcher
	// FetchRouterAttestation, when set, obtains each candidate router
	// together with its attestation document, for example through a
	// RouterAttestationRelay on the application's own origin; nil fetches
	// them from
	// https://atc.tinfoil.sh/router-attestation. Discovery runs on its
	// candidates as on Tinfoil's: it verifies each one, excludes the ones
	// that fail from the next fetch, and falls back to inference.tinfoil.sh.
	// See RouterAttestationFetcher for what the router source is trusted with.
	FetchRouterAttestation RouterAttestationFetcher
}

// RouterHTTPClient is an *http.Client whose requests reach only the attested
// router it discovered.
type RouterHTTPClient struct {
	*http.Client
	attestedClient
}

// NewRouterHTTPClient returns a client for the first candidate router that
// passes verification, and otherwise for inference.tinfoil.sh, verified
// before it returns. Candidates come from Tinfoil's router endpoint, or from
// opts.FetchRouterAttestation, each together with its attestation document
// for a fresh nonce; a candidate that fails verification is excluded from the next
// fetch. A fetch that fails ends discovery with the fallback, as do 30
// seconds of discovery. When ctx ends, it returns ctx.Err() rather than fall
// back. It checks opts before any network I/O and discovers again each time
// that it is called. The client verifies its router again by itself, without
// discovery, when the verification expires or is rejected.
func NewRouterHTTPClient(ctx context.Context, opts *RouterOptions) (*RouterHTTPClient, error) {
	if opts == nil {
		opts = &RouterOptions{}
	}
	tr, err := resolveTransport(opts.Transport)
	if err != nil {
		return nil, err
	}
	fetchAttestation, err := attestationFetchFunc(opts.FetchAttestation)
	if err != nil {
		return nil, err
	}
	fetchRouter, err := routerAttestationFetchFunc(opts.FetchRouterAttestation)
	if err != nil {
		return nil, err
	}
	verifier, err := enclave.NewVerifier(nil, opts.Policy)
	if err != nil {
		return nil, err
	}
	keyed, err := router.Discover(ctx, router.Options{
		Verifier:       verifier,
		Check:          opts.VerificationCheck,
		OnVerification: opts.OnVerificationAttempt,
		NewTransport: func(e *enclave.Enclave) *transport.Transport {
			return keyedTransport(tr, e)
		},
		Fetch:            fetchRouter,
		FetchAttestation: fetchAttestation,
	})
	if err != nil {
		return nil, err
	}
	secret := cachesecret.Resolve(opts.UserCacheSecret)
	a, err := newAttestedClient(keyed, proxyURLOf(tr), secret)
	if err != nil {
		return nil, err
	}
	// Discovery leaves its fallback unverified.
	if _, err := a.EnsureVerified(ctx); err != nil {
		return nil, err
	}
	return &RouterHTTPClient{Client: a.embedded(), attestedClient: a}, nil
}
