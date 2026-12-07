package tinfoil

import (
	"context"
	"errors"

	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/fetch"
	"github.com/tinfoilsh/tinfoil-go/internal/router"
)

// AttestationFetcher obtains the attestation document of an enclave for a
// challenge nonce, in place of the client's direct fetch from the enclave.
// The client verifies whatever it returns as it verifies a document that it
// fetched itself, so a fetcher is not trusted: it can make verification fail,
// but it can't make an enclave pass that wouldn't pass otherwise.
//
// A client calls FetchAttestation for every verification that fetches a
// document: when it is created, whenever it verifies again after an expiry or
// a key rotation, and, on the router route, for the fallback. On the router
// route, the documents of the candidates that discovery tries come from the
// router fetch instead (see RouterAttestationFetcher).
// host is the enclave's host, with an optional port, and nonce is the fresh
// challenge that the document must answer. ctx ends after 30 seconds; it
// isn't the context of any one caller, since one verification can serve many
// requests, and each caller's cancellation ends only that caller's wait. An
// error that FetchAttestation returns is reported as an ErrNetwork error that
// wraps it, unless it already is an SDK error; that includes ctx.Err() once
// ctx ends, since the timeout is the SDK's. It may be called concurrently.
//
// An AttestationFetcher of your own opens its own connections, so the SDK's
// TLS policy (see Transport) doesn't apply to them; it carries its own. An
// AttestationRelay connects under the SDK's policy.
type AttestationFetcher interface {
	FetchAttestation(ctx context.Context, host string, nonce []byte) ([]byte, error)
}

// AttestationFetcherFunc is a function that serves as an AttestationFetcher.
type AttestationFetcherFunc func(ctx context.Context, host string, nonce []byte) ([]byte, error)

// FetchAttestation calls f(ctx, host, nonce).
func (f AttestationFetcherFunc) FetchAttestation(ctx context.Context, host string, nonce []byte) ([]byte, error) {
	return f(ctx, host, nonce)
}

// AttestationRelay is an AttestationFetcher that fetches documents through a
// relay, such as an endpoint on the application's own origin that forwards
// each request to the enclave that it names. A client in a browser with a
// strict content security policy, or one that shouldn't reveal its IP address
// to enclaves, then reaches only that origin.
//
// It sends GET {URL}/.well-known/tinfoil-attestation?nonce={nonce}&enclave={host},
// where nonce is the challenge in lowercase hex and host is query-escaped,
// with the SDK identity headers that a direct fetch sends, and takes the
// response body as the document. It applies the bounds of a direct fetch: 30
// seconds, 32 MiB, and no redirect to a URL that isn't HTTPS. The relay is
// not trusted; see AttestationFetcher.
type AttestationRelay struct {
	// URL is the relay's base URL. Its path, if any, is where the relay is
	// mounted: the request path joins under it, whether or not it ends with
	// "/". It must use HTTPS; http:// is accepted only when its host is
	// localhost or a loopback IP address. A URL with user information, a
	// query or a fragment, even an empty one, is an ErrConfiguration error,
	// which a client reports when it is created, before any network I/O.
	URL string
}

// FetchAttestation fetches the attestation document of host for nonce
// through the relay. A failure to fetch it is an ErrNetwork error, including
// when the fetch reaches its own limit of 30 seconds, except that the
// caller's cancellation is returned with no category: when the fetch stops
// because ctx ended, the error matches ctx.Err() with errors.Is, possibly
// wrapped, as net/http wraps it in a *url.Error. A failure that came before
// the caller cancelled keeps its category.
//
// A client that verifies through the relay reports the end of its own context
// as ErrNetwork, since that context is the SDK's, not the caller's; see
// AttestationFetcher.
func (r AttestationRelay) FetchAttestation(ctx context.Context, host string, nonce []byte) ([]byte, error) {
	if err := validateServiceURL("attestation relay URL", r.URL); err != nil {
		return nil, err
	}
	return fetch.Relayed(ctx, r.URL, host, nonce)
}

// RouterAttestationFetcher obtains a candidate router for router discovery
// together with that router's attestation document, in place of the client's
// fetch from https://atc.tinfoil.sh/router-attestation.
//
// Discovery calls FetchRouterAttestation with a fresh challenge nonce for each
// candidate, and with the hosts that it has rejected so far in exclude, in the
// order that it rejected them; FetchRouterAttestation returns the host of a
// router that exclude doesn't name, with an optional port, and the bytes of
// that router's document for nonce. Discovery verifies the document against
// nonce as the document of host, so the fetcher only proposes a candidate: it
// can make verification fail, but it can't make a router pass that wouldn't
// pass otherwise. A router that fails verification is excluded from the next
// call. An error, a host that isn't valid, a host that was excluded or a
// document over 32 MiB ends discovery with the fallback, inference.tinfoil.sh,
// and is not reported. The fallback, and the chosen router whenever the client
// verifies it again, are verified through the client's FetchAttestation, or
// directly, never through FetchRouterAttestation.
//
// An attestation document doesn't name the host that serves it, so the
// fetcher is trusted not to pair a host with another router's document: with
// EHBP, such a host would receive the request headers, including the API key,
// although not the sealed bodies. With TLS, it could only pass the connection
// through to the router that the document attests.
//
// ctx ends when the caller's context ends, or after 30 seconds, and discovery
// stops obtaining candidates 30 seconds after it starts. When the caller's
// context ends, discovery returns its error rather than fall back.
//
// A RouterAttestationFetcher of your own opens its own connections, so the
// SDK's TLS policy (see Transport) doesn't apply to them; it carries its own.
// A RouterAttestationRelay connects under the SDK's policy.
type RouterAttestationFetcher interface {
	FetchRouterAttestation(ctx context.Context, nonce []byte, exclude []string) (host string, document []byte, err error)
}

// RouterAttestationFetcherFunc is a function that serves as a
// RouterAttestationFetcher.
type RouterAttestationFetcherFunc func(ctx context.Context, nonce []byte, exclude []string) (host string, document []byte, err error)

// FetchRouterAttestation calls f(ctx, nonce, exclude).
func (f RouterAttestationFetcherFunc) FetchRouterAttestation(ctx context.Context, nonce []byte, exclude []string) (string, []byte, error) {
	return f(ctx, nonce, exclude)
}

// RouterAttestationRelay is a RouterAttestationFetcher that fetches candidate
// routers through a relay, such as an endpoint on the application's own origin
// that forwards each request to https://atc.tinfoil.sh/router-attestation with
// the same query, and returns the status, the body and the Tinfoil-Router-Host
// header unchanged.
//
// It sends GET {URL}/router-attestation?nonce={nonce}&exclude={hosts}, where
// nonce is the challenge in lowercase hex and hosts are the excluded hosts,
// each query-escaped and joined by commas, with exclude left out when there
// are none. It sends the SDK identity headers that a direct fetch sends, and
// nothing that identifies the caller. It takes the response body as the
// document and the Tinfoil-Router-Host response header as the router's host,
// and applies the bounds of a direct fetch: 30 seconds, 32 MiB, and no
// redirect to a URL that isn't HTTPS. The relay is not trusted to make a
// router pass verification; see RouterAttestationFetcher for what it is trusted with.
type RouterAttestationRelay struct {
	// URL is the relay's base URL, under the rules of AttestationRelay.URL.
	URL string
}

// FetchRouterAttestation fetches a candidate router and its document for nonce
// through the relay. A failure to fetch it, including an error status, a body
// over 32 MiB, a missing, repeated or invalid Tinfoil-Router-Host header, or the fetch's
// own limit of 30 seconds, is an ErrNetwork error, except that the caller's
// cancellation is returned with no category: when the fetch stops because ctx
// ended, the error matches ctx.Err() with errors.Is, possibly wrapped, as
// net/http wraps it in a *url.Error. A failure that came before the caller
// cancelled keeps its category.
func (r RouterAttestationRelay) FetchRouterAttestation(ctx context.Context, nonce []byte, exclude []string) (string, []byte, error) {
	if err := validateServiceURL("router attestation relay URL", r.URL); err != nil {
		return "", nil, err
	}
	return router.Fetch(ctx, r.URL, nonce, exclude)
}

// attestationFetchFunc returns the function that obtains documents for f, or
// nil to fetch them directly from the enclave. It checks a relay's URL, and
// copies a relay that a pointer names, so that later changes have no effect.
func attestationFetchFunc(f AttestationFetcher) (fetch.Func, error) {
	switch f := f.(type) {
	case nil:
		return nil, nil
	case AttestationFetcherFunc:
		if f == nil {
			return nil, errs.Configuration(errors.New("FetchAttestation is a nil AttestationFetcherFunc"))
		}
	case *AttestationRelay:
		if f == nil {
			return nil, errs.Configuration(errors.New("FetchAttestation is a nil *AttestationRelay"))
		}
		return attestationFetchFunc(*f)
	case AttestationRelay:
		if err := validateServiceURL("attestation relay URL", f.URL); err != nil {
			return nil, err
		}
	}
	return f.FetchAttestation, nil
}

// routerAttestationFetchFunc returns the function that obtains candidate routers for
// f, or nil to fetch them from Tinfoil. It checks and copies a relay as
// attestationFetchFunc does.
func routerAttestationFetchFunc(f RouterAttestationFetcher) (router.FetchFunc, error) {
	switch f := f.(type) {
	case nil:
		return nil, nil
	case RouterAttestationFetcherFunc:
		if f == nil {
			return nil, errs.Configuration(errors.New("FetchRouterAttestation is a nil RouterAttestationFetcherFunc"))
		}
	case *RouterAttestationRelay:
		if f == nil {
			return nil, errs.Configuration(errors.New("FetchRouterAttestation is a nil *RouterAttestationRelay"))
		}
		return routerAttestationFetchFunc(*f)
	case RouterAttestationRelay:
		if err := validateServiceURL("router attestation relay URL", f.URL); err != nil {
			return nil, err
		}
	}
	return f.FetchRouterAttestation, nil
}
