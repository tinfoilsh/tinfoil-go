package tinfoil

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/gateway"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

const defaultGatewayURL = "https://inference-gateway.tinfoil.sh/"

// GatewayOptions configures a GatewayHTTPClient.
type GatewayOptions struct {
	// ModelPins pins models to config registry projects, or to repositories
	// (deprecated). A model without a pin is served
	// only from the tinfoil-inference config registry project that the
	// gateway, or the Catalog, names for it, which its replicas are verified
	// against; a
	// request for a model that they name anything else for, or that the
	// Catalog lacks, fails with ErrConfiguration without contacting a
	// replica.
	ModelPins map[string]ModelPin
	// Policy is the verification policy for models without a pin and for
	// pins that set no Policy; the zero Policy keeps every default.
	// The client copies it, so later changes by the caller have no effect.
	Policy verify.Policy
	// VerificationCheck is called with each replica's verified facts, as
	// EnclaveOptions.VerificationCheck is.
	// A replica that it rejects is skipped for the next replica of the model.
	VerificationCheck func(v *verify.VerifiedFacts) error
	// OnVerificationAttempt, when set, is called once for every attempt to
	// verify a replica, with the replica's host, as
	// EnclaveOptions.OnVerificationAttempt describes.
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
	// Use an opaque random value, not a raw user ID or API key: the gateway
	// sees cache hints keyed on it, and could test guesses of a guessable
	// secret and then of the prompt.
	UserCacheSecret string
	// URL is the gateway's URL: its origin, or the URL that it is mounted
	// under; empty selects Tinfoil's gateway, https://inference-gateway.tinfoil.sh/.
	// Its path, if any, is where the gateway is mounted, not the API path,
	// as for an EHBP ProxyURL: the attestation fetches and an
	// OpenAIClient's API path, "/v1/" by default, all join under it, whether
	// or not it ends with a slash, so that https://gateway.example/tinfoil
	// sends chat completions to
	// https://gateway.example/tinfoil/v1/chat/completions. It must use HTTPS.
	// Request paths join under it, so a URL with user information, a query or
	// a fragment, even an empty one, is an ErrConfiguration error.
	URL string
	// Catalog, when set, is read on every request and must return an
	// immutable map safe for concurrent readers: the client picks each
	// request's replica among the hosts it lists. With nil the gateway picks.
	// The client asks it for a replica, which comes with its attestation,
	// when it keeps no routing rule that it can send a request by, and keeps
	// the rule of the gateway's answer. That request lists the
	// replicas of the model that the client has already verified, so that
	// the gateway can name one of them without its attestation.
	Catalog func() Catalog
}

// ModelPin pins a model to a config registry project, which its replicas are
// verified against. A pin names exactly one of Project and Repo; one that
// names both or neither is an ErrConfiguration error at construction.
type ModelPin struct {
	// Project is a config registry project,
	// tinfoil-inference/name[@revision][@sha256:digest]. Replicas are
	// verified against the complete reference in Tinfoil's public registry,
	// as a ProjectPin without RegistryIDs is: a replica that attests through a
	// GitHub repository of the same name doesn't satisfy it. A request fails
	// with ErrAttestation, before anything is sealed or verified, when the
	// gateway, or the Catalog, names another project for the model.
	Project string
	// Repo is a GitHub repository, tinfoilsh/name[@tag][@sha256:digest],
	// which replicas are verified against as a RepoPin is: a replica that
	// attests through a config registry project of the same name doesn't
	// satisfy it.
	//
	// Deprecated: a repository pin matches only v2 collateral, while
	// Tinfoil's model enclaves attest through tinfoil-inference projects. Use
	// Project. Repo will be removed with v2.
	Repo string
	// Policy is the pin's verification policy: nil inherits
	// GatewayOptions.Policy, and non-nil replaces it entirely, so a field that
	// it leaves unset takes the default rather than the gateway's value.
	Policy *verify.Policy
}

// ReplicaVerification describes a gateway replica that the client has tried
// to verify: its host, the models requested through it, its trusted reference
// and pinned model, the report of the verification that its requests are
// bound to now (Current), and its last attempt at verification (LastAttempt).
type ReplicaVerification = gateway.ReplicaVerification

// VerificationAttempt is the outcome of one attempt to verify a gateway
// replica: its report if the attempt passed, and otherwise the error that
// the client reported for it, as LastVerificationAttempt returns them for an
// EnclaveHTTPClient.
type VerificationAttempt = gateway.VerificationAttempt

// GatewayHTTPClient is an *http.Client for Tinfoil inference through the gateway.
// Each request is sealed to a verified replica of the model it names, as with
// the EHBP transport: the gateway sees the method, URL and headers, and
// WebSocket upgrades are refused. A JSON object body that repeats its model,
// user_cache_secret or cache_salt member is refused with ErrConfiguration
// before it is sent, since a server could read a different repeat from the one
// that the client routed on. A request that names no model is refused with
// ErrConfiguration before the gateway is asked for a replica.
//
// Every request tells the gateway the client's name and version. A request
// for a model also carries cache hints in the X-Tinfoil-Cache-Hints header:
// the size of its body, when that is known, and keyed hashes under a key
// derived from the cache secret. One hash stands for the cache partition,
// and a chat completion, completion or response request also has those of
// its prompt_cache_key, tools, system message and first user message, or of
// a completion's prompt. Such a request also says whether its tools and
// system message fill a prefix that conversations can share and whether it
// continues a conversation, and its size is that of the prompt's text in
// place of the body's. A
// request that the client sets no cache secret in keeps a caller's own
// X-Tinfoil-Cache-Hints header in place of the client's. The
// gateway's answers say which of the hashes route a request to which
// replicas, and may say for how long, and the client keeps those routing
// rules: while a rule holds, it seals a request
// that the rule covers to one of the rule's replicas without asking the
// gateway, unless the rule holds for a time and each of its replicas is busy
// with the client's requests.
//
// When the gateway refuses to select a replica for a request, for example
// with 404 for a model that it does not serve or with 503 for one without a
// healthy replica, its answer is the request's response, as its refusal of a
// sealed request is: nothing is verified or sealed, and no enclave
// authenticates the answer. An OpenAIClient reports it as an API error. The
// refusal does not replace the failure of a replica that the gateway
// selected for the request before: that request fails with the replica's
// ErrAttestation error.
// EnsureVerified and Reverify, which have no response, report a 404 as an
// ErrConfiguration error and any other error status as an ErrNetwork error.
type GatewayHTTPClient struct {
	*http.Client
	// secure is the client OpenAI clients use, which changes to the embedded
	// client can't reach.
	secure    *http.Client
	baseURL   string
	transport *gateway.Transport
}

// NewGatewayHTTPClient copies opts and checks them, and does no network I/O:
// a model's replica is selected and verified on the model's first request,
// so an unreachable gateway fails there, and ModelPins may name models that
// the gateway doesn't serve. A request for the model list, such as an
// OpenAIClient's, is sent to the gateway as it is and answered by it.
//
// Experimental: the gateway route is new, and this API may change or be
// removed in a later release.
func NewGatewayHTTPClient(opts *GatewayOptions) (*GatewayHTTPClient, error) {
	if opts == nil {
		opts = &GatewayOptions{}
	}
	baseURL := cmp.Or(opts.URL, defaultGatewayURL)
	if err := validateGatewayURL(baseURL); err != nil {
		return nil, err
	}
	pins := make(map[string]gateway.ModelPin, len(opts.ModelPins))
	for model, pin := range opts.ModelPins {
		pins[model] = gateway.ModelPin{Project: pin.Project, Repo: pin.Repo, Policy: pin.Policy}
	}
	gatewayTransport, err := gateway.NewTransport(gateway.Config{
		BaseURL:           baseURL,
		Catalog:           opts.Catalog,
		ModelPins:         pins,
		Policy:            opts.Policy,
		VerificationCheck: opts.VerificationCheck,
		OnVerification:    opts.OnVerificationAttempt,
		UserCacheSecret:   opts.UserCacheSecret,
	})
	if err != nil {
		return nil, err
	}
	guarded, err := transport.WithOriginRestriction(gatewayTransport, "", baseURL)
	if err != nil {
		return nil, err
	}
	secure := &http.Client{Transport: guarded}
	return &GatewayHTTPClient{Client: &http.Client{Transport: secure.Transport}, secure: secure, baseURL: baseURL, transport: gatewayTransport}, nil
}

// validateGatewayURL requires an absolute HTTPS URL without user
// information, a query or a fragment.
func validateGatewayURL(baseURL string) error {
	if _, err := transport.OriginOf(baseURL); err != nil {
		return errs.Configuration(fmt.Errorf("invalid base URL: %w", err))
	}
	if err := refuseQueryOrFragment("base URL", baseURL); err != nil {
		return err
	}
	base, _ := url.Parse(baseURL) // OriginOf parsed it
	if base.Scheme != "https" {
		return errs.Configuration(fmt.Errorf("invalid base URL: the gateway base URL must use HTTPS: %q", baseURL))
	}
	return nil
}

// BaseURL returns the gateway's URL, GatewayOptions.URL or Tinfoil's gateway
// by default, which requests are sent to and which an OpenAIClient joins its
// API path under, as EnclaveHTTPClient.BaseURL returns an EHBP ProxyURL.
func (c *GatewayHTTPClient) BaseURL() string {
	return c.baseURL
}

// EnsureVerified returns the report of a verification that is valid now of
// a replica serving model, verifying replicas only if needed. The report is a
// copy for the caller to keep.
func (c *GatewayHTTPClient) EnsureVerified(ctx context.Context, model string) (*verify.VerificationReport, error) {
	return c.transport.EnsureVerified(ctx, model)
}

// Reverify verifies again the replica that EnsureVerified(ctx, model) would
// return, even if its cached verification is still valid, and returns the new
// report, a copy for the caller to keep. It tries the model's replicas in the
// order that EnsureVerified tries them, verifying each again, and stops at
// the first that passes, or that fails but keeps a valid verification, which
// requests for model still use; it then returns that failure. Each failure
// follows the rule that EnclaveHTTPClient's Reverify describes, for its
// replica: an ErrAttestation error discards the replica's cached
// verification, so that Reverify moves on to the next replica, as
// EnsureVerified then does, and a failure of any other category keeps it
// while it is still valid. When no replica passes or keeps a valid
// verification, it returns the last failure.
func (c *GatewayHTTPClient) Reverify(ctx context.Context, model string) (*verify.VerificationReport, error) {
	return c.transport.Reverify(ctx, model)
}

// Replicas returns one entry for each replica that the client has tried to
// verify, failed replicas included, sorted by host, without I/O. An entry's
// Current follows the rule of EnclaveHTTPClient's CurrentVerification for
// that replica: the report of the replica's verification while it is fresh
// and has not been discarded, and otherwise nil. Its LastAttempt holds the
// replica's most recent attempt, as LastVerificationAttempt describes: a
// failed attempt replaces an earlier success there, though Current keeps
// that success while the failure leaves it valid. Reports are copies for the
// caller to keep. The client keeps at most 256 replicas, and gives up the
// one that it used least recently, with its entry, for a new one.
func (c *GatewayHTTPClient) Replicas() []ReplicaVerification {
	return c.transport.Replicas()
}
