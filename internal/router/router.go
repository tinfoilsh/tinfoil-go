// Package router discovers Tinfoil's router, the default route until the
// gateway replaces it.
package router

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/fetch"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

// Name is the router's GitHub repository and config registry project.
const Name = "tinfoilsh/confidential-model-router"

// FallbackHost is the router that discovery falls back to.
const FallbackHost = "inference.tinfoil.sh"

// HostHeader is the response header that names the router whose document a
// router fetch returns.
const HostHeader = "Tinfoil-Router-Host"

var (
	// Tinfoil owns the router's name in both namespaces.
	defaultRouterPin = verify.Pin{Repo: Name, Project: Name}
	// defaultBaseURL serves Tinfoil's router endpoint.
	defaultBaseURL = "https://atc.tinfoil.sh"
)

const (
	// discoveryTimeout bounds every router fetch and verification together,
	// so a run of routers that fail can't hold up a client before it falls
	// back.
	discoveryTimeout = 30 * time.Second
	routerPath       = "router-attestation"
)

// FetchFunc obtains an untrusted candidate router, other than the hosts in
// exclude, together with its attestation document for nonce.
type FetchFunc func(ctx context.Context, nonce []byte, exclude []string) (host string, doc []byte, err error)

// URL returns where a candidate router is fetched from the router endpoint at
// baseURL: "router-attestation" joined under its path, whether or not that
// ends with "/", with nonce in lowercase hex and, when exclude isn't empty,
// the excluded hosts, each escaped as a query value and joined by commas.
// baseURL must be an absolute http or https URL without user information, a
// query or a fragment; which schemes a caller may use is its own policy.
func URL(baseURL string, nonce []byte, exclude []string) (string, error) {
	if len(nonce) != document.NonceSize {
		return "", fmt.Errorf("nonce must be %d bytes, got %d", document.NonceSize, len(nonce))
	}
	u, err := fetch.ParseBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	u = u.JoinPath(routerPath)
	query := "nonce=" + hex.EncodeToString(nonce)
	if len(exclude) > 0 {
		escaped := make([]string, len(exclude))
		for i, host := range exclude {
			escaped[i] = url.QueryEscape(host)
		}
		query += "&exclude=" + strings.Join(escaped, ",")
	}
	u.RawQuery = query
	return u.String(), nil
}

// Fetch fetches a candidate router and its document for nonce from the router
// endpoint at baseURL, at the address that URL gives, with the SDK's identity
// headers. It applies the bounds of an attestation fetch: 30 seconds, a body
// of at most 32 MiB, and no redirect to a URL that isn't HTTPS. A response
// whose HostHeader is missing, repeated or isn't a host with an optional
// port is a network error, as is any other failure to fetch it, except that a request
// or read that stops because ctx ended returns its error with no category,
// matching ctx.Err() with errors.Is. A baseURL that doesn't form a request is
// a configuration error.
func Fetch(ctx context.Context, baseURL string, nonce []byte, exclude []string) (string, []byte, error) {
	target, err := URL(baseURL, nonce, exclude)
	if err != nil {
		return "", nil, errs.Configuration(err)
	}
	doc, header, err := fetch.GetWithHeader(ctx, target, fetch.MaxDocumentBytes, "router attestation document")
	if err != nil {
		return "", nil, err
	}
	// A repeated header is refused rather than read for its first value,
	// since the response would name more than one router.
	if values := header.Values(HostHeader); len(values) > 1 {
		return "", nil, errs.Network(fmt.Errorf("router fetch named %d routers: repeated %s header", len(values), HostHeader))
	}
	host := header.Get(HostHeader)
	if err := checkHost(host); err != nil {
		return "", nil, errs.Network(err)
	}
	return host, doc, nil
}

// fetchFromTinfoil fetches a candidate from Tinfoil's router endpoint.
func fetchFromTinfoil(ctx context.Context, nonce []byte, exclude []string) (string, []byte, error) {
	return Fetch(ctx, defaultBaseURL, nonce, exclude)
}

// checkHost checks that host is a router host: a DNS name or IPv4 address
// of letters, digits and hyphens in non-empty labels, or a bracketed IPv6
// address in its canonical form with no zone that isn't IPv4-mapped, either
// with an optional port from 1 to 65535 without leading zeros, other than
// the default 443. It is stricter than an explicit
// enclave host, so that each router has one spelling and an excluded router
// can't come back under another, such as a percent-encoded one.
func checkHost(host string) error {
	if host == "" {
		return fmt.Errorf("router fetch named no router: missing %s header", HostHeader)
	}
	if !isRouterHost(host) {
		// The value comes from the router source and can be as long as a
		// response header, so the message quotes only its start.
		const quoted = 256
		if len(host) > quoted {
			host = host[:quoted] + "…"
		}
		return fmt.Errorf("invalid router host %q: want a DNS name or IP address with an optional port", host)
	}
	return nil
}

func isRouterHost(host string) bool {
	name, port := host, ""
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return false
		}
		literal, rest := host[1:end], host[end+1:]
		addr, err := netip.ParseAddr(literal)
		if err != nil || !addr.Is6() || addr.Is4In6() || addr.Zone() != "" || !strings.EqualFold(addr.String(), literal) {
			return false
		}
		if rest == "" {
			return true
		}
		port, ok := strings.CutPrefix(rest, ":")
		return ok && isPort(port)
	}
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		name, port = host[:i], host[i+1:]
		if !isPort(port) {
			return false
		}
	}
	if len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	// URL parsers read a name that ends in a number as an IPv4 address, in
	// any of several spellings (127.1, 0x7f.0.0.1, 127.000.0.1), so such a
	// name must be the one dotted-decimal spelling.
	if last := labels[len(labels)-1]; isDigits(last) || strings.HasPrefix(strings.ToLower(last), "0x") {
		return isDottedDecimal(labels)
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// isDottedDecimal reports whether labels are the four octets of an IPv4
// address, each from 0 to 255 with no leading zero.
func isDottedDecimal(labels []string) bool {
	if len(labels) != 4 {
		return false
	}
	for _, label := range labels {
		if !isDigits(label) || len(label) > 3 || len(label) > 1 && label[0] == '0' {
			return false
		}
		if n, _ := strconv.Atoi(label); n > 255 {
			return false
		}
	}
	return true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// isPort reports whether s is a port from 1 to 65535 in decimal digits with
// no leading zero, other than 443, the default, which a router host leaves
// out so that it has one spelling.
func isPort(s string) bool {
	if s == "" || len(s) > 5 || s[0] == '0' || s == "443" {
		return false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n <= 65535
}

// Options are the inputs of Discover.
type Options struct {
	// Verifier is the policy, which must use default config trust, as the
	// router's pin requires; nil selects the default policy.
	Verifier *verify.Verifier
	// Check, when set, can reject each router's verified facts.
	Check func(v *verify.VerifiedFacts) error
	// OnVerification, when set, is called with the outcome of each attempt
	// to verify a router: each candidate, the fallback, and the chosen router
	// whenever it is verified again.
	OnVerification func(host string, report *verify.VerificationReport, err error)
	// NewTransport makes the transport that verifies a router.
	NewTransport func(*enclave.Enclave) *transport.Transport
	// Fetch, when set, replaces fetching candidates from Tinfoil's router
	// endpoint.
	Fetch FetchFunc
	// FetchAttestation, when set, replaces fetching a router's attestation
	// document from the router whenever the chosen router is verified again,
	// and for the fallback. A candidate's document always comes from Fetch.
	FetchAttestation fetch.Func
}

// Discover returns the transport that o.NewTransport makes for the first
// candidate router that verifies under o.Verifier and passes o.Check, and
// otherwise for FallbackHost, which it leaves to be verified on first use.
//
// Each candidate comes from o.Fetch, or from Tinfoil's router endpoint, with
// a fresh nonce and the hosts that discovery has rejected so far, and its
// document is verified against that nonce as the document of the host that
// the fetch named. A rejected candidate is excluded from the next fetch. A
// fetch that fails, that names no valid host or that names a host that was
// excluded ends discovery with the fallback, as does discoveryTimeout, which
// bounds every fetch and verification together. When ctx ends, Discover
// returns ctx.Err() rather than fall back. The transport that it returns for
// a candidate keeps that candidate's verification, so the client doesn't
// verify it again.
func Discover(ctx context.Context, o Options) (*transport.Transport, error) {
	fetchRouter := o.Fetch
	if fetchRouter == nil {
		fetchRouter = fetchFromTinfoil
	}
	newTransport := o.NewTransport
	fallback, err := enclave.New(enclave.Config{Host: FallbackHost, Pin: defaultRouterPin, Verifier: o.Verifier, VerificationCheck: o.Check, OnVerification: o.OnVerification, FetchAttestation: o.FetchAttestation})
	if err != nil {
		return nil, err
	}
	discovering, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	deadline, _ := discovering.Deadline()
	var excluded []string
	// The deadline can pass before discovering's timer cancels it, as when a
	// fetch's own timeout ends at the same instant.
	for time.Now().Before(deadline) && discovering.Err() == nil {
		nonce, err := document.RandomNonce()
		if err != nil {
			return nil, err
		}
		host, doc, err := fetchCandidate(discovering, fetchRouter, nonce, excluded)
		if err != nil {
			break
		}
		e, err := enclave.New(enclave.Config{Host: host, Pin: fallback.Pin(), Verifier: fallback.Verifier(), VerificationCheck: o.Check, OnVerification: o.OnVerification, FetchAttestation: o.FetchAttestation})
		if err != nil {
			return nil, err
		}
		// The candidate keeps the verification, and a router whose keys the
		// mode can't use is rejected.
		candidate := newTransport(e)
		if _, err := candidate.VerifyDocument(discovering, doc, nonce); err == nil {
			return candidate, nil
		}
		excluded = append(excluded, host)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return newTransport(fallback), nil
}

// fetchCandidate calls fetchRouter with copies of nonce and exclude and a
// context that ends after an attestation fetch's timeout, and checks what it
// returns: a valid host that exclude doesn't name, compared without regard to
// case, and a document of at most an attestation document's size.
func fetchCandidate(ctx context.Context, fetchRouter FetchFunc, nonce []byte, exclude []string) (string, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, fetch.Timeout)
	defer cancel()
	host, doc, err := fetchRouter(ctx, slices.Clone(nonce), slices.Clone(exclude))
	if err != nil {
		return "", nil, err
	}
	if err := checkHost(host); err != nil {
		return "", nil, err
	}
	if slices.ContainsFunc(exclude, func(h string) bool { return strings.EqualFold(h, host) }) {
		return "", nil, fmt.Errorf("router fetch named %s, which discovery excluded", host)
	}
	if len(doc) > fetch.MaxDocumentBytes {
		return "", nil, errors.New("router attestation document exceeds the size limit")
	}
	return host, doc, nil
}
