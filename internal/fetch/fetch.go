// Package fetch retrieves raw attestation documents from enclaves. It parses
// nothing; verification belongs to the verify package.
package fetch

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/sdkinfo"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

// Func obtains the raw attestation document of host for nonce. The verifier
// treats whatever it returns as untrusted.
type Func func(ctx context.Context, host string, nonce []byte) ([]byte, error)

// Document retrieves a v3 attestation document directly from an enclave host
// using a fresh challenge nonce, returning the raw response bytes for
// verification. The fetch stops when ctx is done or after 30 seconds,
// whichever comes first; see Get for how it reports each.
func Document(ctx context.Context, host string, nonce []byte) ([]byte, error) {
	target, err := URL(host, "", nonce)
	if err != nil {
		return nil, errs.Configuration(err)
	}
	return Get(ctx, target, maxAttestationBytes, "attestation document")
}

// Relayed retrieves the attestation document of host through the relay at
// relayURL, as RelayURL describes, under the same bounds as Document.
func Relayed(ctx context.Context, relayURL, host string, nonce []byte) ([]byte, error) {
	target, err := RelayURL(relayURL, host, nonce)
	if err != nil {
		return nil, errs.Configuration(err)
	}
	return Get(ctx, target, maxAttestationBytes, "attestation document")
}

// RelayedByGateway retrieves the attestation document of host through the
// relay route of the gateway at gatewayURL, as Relayed does through a relay
// and under the same bounds. A gateway client sends every request to its
// gateway, so the fetch goes over the default client's connections to it,
// where Relayed opens one of its own.
func RelayedByGateway(ctx context.Context, gatewayURL, host string, nonce []byte) ([]byte, error) {
	target, err := RelayURL(gatewayURL, host, nonce)
	if err != nil {
		return nil, errs.Configuration(err)
	}
	body, _, _, err := get(ctx, target, nil, RefuseInsecureRedirects, false, false, maxAttestationBytes, "attestation document")
	return body, err
}

// Get fetches target with the SDK's identity headers and returns at most
// limit bytes of a successful response; what describes the response in
// errors. It refuses a redirect to a non-HTTPS URL, stops when ctx is done or
// after 30 seconds, whichever comes first, and reports failures as network
// errors, except that a request or read that stops because ctx ended returns
// its error with no category, matching ctx.Err() with errors.Is. A failure
// that came first, or its own 30-second limit, is a network error.
func Get(ctx context.Context, target string, limit int, what string) ([]byte, error) {
	body, _, err := GetWithHeader(ctx, target, limit, what)
	return body, err
}

// GetWithHeader fetches target as Get does, and also returns the headers of a
// successful response.
func GetWithHeader(ctx context.Context, target string, limit int, what string) ([]byte, http.Header, error) {
	body, header, _, err := get(ctx, target, nil, RefuseInsecureRedirects, false, true, limit, what)
	return body, header, err
}

// StatusError is the cause of the network error that a fetch reports for a
// response whose status is not a success.
type StatusError struct {
	Target string
	Code   int
	Status string
	// Header and Body are the response's headers and body, which
	// GetWithRequestHeader keeps for a client or server error.
	Header http.Header
	Body   []byte
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("HTTP GET %s: %d %s", e.Target, e.Code, e.Status)
}

// GetWithRequestHeader fetches target as GetWithHeader does, with the fields
// of request added to the request's headers, and also returns the status
// code of a successful response. Those may carry a credential,
// so it follows no redirect: one is a network error, and nothing is sent to
// its target. The StatusError of a client or server error keeps the
// response's headers and its body, of at most limit bytes. It is a request
// to a gateway, which the application's other requests reach over the
// default client's connections, so it goes over those and opens none of its
// own.
func GetWithRequestHeader(ctx context.Context, target string, request http.Header, limit int, what string) ([]byte, http.Header, int, error) {
	return get(ctx, target, request, refuseRedirects, true, false, limit, what)
}

// get fetches target with the fields of request added to the request's
// headers, and follows the redirects that checkRedirect accepts. It returns
// the body, the headers and the status code of a successful response. With
// keepErrorAnswer, the StatusError of a client or server error keeps the
// response's headers and body. With ownConnection, the request goes over a
// connection that is opened for it, and otherwise over the connections that
// the default client keeps.
func get(ctx context.Context, target string, request http.Header, checkRedirect func(*http.Request, []*http.Request) error, keepErrorAnswer, ownConnection bool, limit int, what string) ([]byte, http.Header, int, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, attestationFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, 0, errs.Configuration(err)
	}
	for name, values := range request {
		req.Header[name] = values
	}
	sdkinfo.SetHeader(req.Header)
	// Copy http.DefaultClient so an application's process-wide settings (its
	// transport, proxy or timeout) still apply, while the CheckRedirect below
	// leaves the shared client untouched.
	client := *http.DefaultClient
	// Send no cookies: these requests carry the SDK's identity and nothing
	// that identifies the caller, even when the application installed a
	// cookie jar on http.DefaultClient and the relay shares its origin.
	client.Jar = nil
	// A nil Transport means http.DefaultTransport; resolve it so it can be
	// cloned below.
	if client.Transport == nil {
		client.Transport = http.DefaultTransport
	}
	// With ownConnection, use a private connection pool. A pooled connection,
	// possibly opened by other traffic on the shared transport, may still reach
	// a draining replica after a cutover. A transport that is not an
	// *http.Transport cannot be cloned and keeps its own pooling. A gateway
	// client's requests to its gateway need none: its sealed requests go to
	// the gateway over the shared pool too.
	if transport, ok := client.Transport.(*http.Transport); ok && ownConnection {
		transport = transport.Clone()
		defer transport.CloseIdleConnections()
		client.Transport = transport
	}
	client.CheckRedirect = checkRedirect
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, 0, errs.Interrupted(ctx, err)
	}
	defer resp.Body.Close()
	failed := resp.StatusCode > 299
	if failed && (!keepErrorAnswer || resp.StatusCode < http.StatusBadRequest) {
		return nil, nil, 0, errs.Network(&StatusError{Target: target, Code: resp.StatusCode, Status: resp.Status})
	}
	// LimitReader truncates silently. Reading one byte past the limit tells an
	// oversized response apart from one of exactly the maximum size.
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, nil, 0, errs.Interrupted(ctx, err)
	}
	if len(body) > limit {
		return nil, nil, 0, errs.Network(fmt.Errorf("%s exceeds %d bytes", what, limit))
	}
	if failed {
		return nil, nil, 0, errs.Network(&StatusError{Target: target, Code: resp.StatusCode, Status: resp.Status, Header: resp.Header, Body: body})
	}
	return body, resp.Header, resp.StatusCode, nil
}

// RefuseInsecureRedirects is an http.Client CheckRedirect that refuses a
// redirect to a non-HTTPS URL. Replacing CheckRedirect drops the default limit
// of 10 redirects, so it restates it.
func RefuseInsecureRedirects(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing redirect to non-HTTPS URL %s", req.URL.Redacted())
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// refuseRedirects is an http.Client CheckRedirect that refuses every redirect.
func refuseRedirects(req *http.Request, _ []*http.Request) error {
	return fmt.Errorf("refusing redirect to %s", req.URL.Redacted())
}

// URL returns where the attestation document of host is fetched with nonce:
// from host itself, or from relay, which forwards the request to host, when
// relay is not empty. Both are a host with an optional port, not a URL.
func URL(host, relay string, nonce []byte) (string, error) {
	if err := checkTarget(host, nonce); err != nil {
		return "", err
	}
	if relay == "" {
		u := url.URL{Scheme: "https", Host: host, Path: attestationEndpoint, RawQuery: "nonce=" + hex.EncodeToString(nonce)}
		return u.String(), nil
	}
	if !isAuthority(relay) {
		return "", fmt.Errorf("invalid host %q: want a host with an optional port", relay)
	}
	return RelayURL("https://"+relay, host, nonce)
}

// RelayURL returns where the attestation document of host is fetched with
// nonce through the relay at relayURL: the attestation path joined under
// relayURL's path, whether or not that ends with "/", with the nonce in
// lowercase hex and the enclave host as query parameters. relayURL must be an
// absolute http or https URL without user information, a query or a fragment;
// which schemes a caller may use is its own policy.
func RelayURL(relayURL, host string, nonce []byte) (string, error) {
	if err := checkTarget(host, nonce); err != nil {
		return "", err
	}
	u, err := ParseBaseURL(relayURL)
	if err != nil {
		return "", err
	}
	u = u.JoinPath(attestationEndpoint)
	u.RawQuery = "nonce=" + hex.EncodeToString(nonce) + "&enclave=" + url.QueryEscape(host)
	return u.String(), nil
}

// ParseBaseURL parses rawURL as a URL that request paths join under: an
// absolute http or https URL with a host and without user information, a
// query or a fragment, even an empty one.
func ParseBaseURL(rawURL string) (*url.URL, error) {
	// Errors don't echo the URL, which may carry credentials.
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("URL does not parse")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("URL must use http or https")
	}
	if u.Host == "" || u.Opaque != "" {
		return nil, errors.New("URL must be absolute, with a scheme and a host")
	}
	if u.User != nil {
		return nil, errors.New("URL must not contain user information")
	}
	// url.URL doesn't record an empty fragment; once the URL has parsed, a
	// '?' or '#' in it can only start a query or a fragment.
	if strings.ContainsAny(rawURL, "?#") {
		return nil, errors.New("URL must not carry a query or a fragment")
	}
	return u, nil
}

// CheckTarget checks the enclave host and the nonce of an attestation fetch,
// whoever performs it.
func CheckTarget(host string, nonce []byte) error {
	return checkTarget(host, nonce)
}

// checkTarget checks the enclave host and the nonce of an attestation fetch.
func checkTarget(host string, nonce []byte) error {
	if host == "" {
		return fmt.Errorf("enclave host is required")
	}
	if len(nonce) != document.NonceSize {
		return fmt.Errorf("nonce must be %d bytes, got %d", document.NonceSize, len(nonce))
	}
	return CheckHost(host)
}

// CheckHost checks that host is a host name with an optional port that forms
// an https origin with nothing else: no scheme, user information, path, query
// or fragment. It accepts the hosts that an attestation fetch accepts.
func CheckHost(host string) error {
	if host == "" || !isAuthority(host) {
		return fmt.Errorf("invalid host %q: want a host with an optional port", host)
	}
	return nil
}

// isAuthority reports whether s parses back as exactly the host of an HTTPS
// URL, which rejects a URL, a path or user information passed as a host.
func isAuthority(s string) bool {
	parsed, err := url.Parse((&url.URL{Scheme: "https", Host: s}).String())
	return err == nil && parsed.Host == s && parsed.Path == "" && parsed.User == nil
}

// Timeout bounds one attestation fetch, whoever performs it.
const Timeout = attestationFetchTimeout

// MaxDocumentBytes bounds the size of one attestation document, whoever
// fetches it.
const MaxDocumentBytes = maxAttestationBytes

const (
	attestationEndpoint     = "/.well-known/tinfoil-attestation"
	attestationFetchTimeout = 30 * time.Second
	maxAttestationBytes     = 32 << 20
)
