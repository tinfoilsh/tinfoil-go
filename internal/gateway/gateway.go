// Package gateway routes requests through Tinfoil's inference gateway, sealing
// each to a verified replica of the model it names.
package gateway

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"mime/multipart"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tinfoilsh/tinfoil-go/internal/cachesecret"
	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/fetch"
	"github.com/tinfoilsh/tinfoil-go/internal/sdkinfo"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

const (
	modelHeader          = "X-Tinfoil-Model"
	sealHeader           = "X-Tinfoil-Seal"
	maxSealRedirects     = 3
	maxMultipartBodySize = 64 << 20
)

// gatewayPolicy serves the models that it has pins for, and the others from
// the catalog's trusted projects.
type gatewayPolicy struct {
	pins map[string]pinnedModel
	// verifier is the policy for models without a pin.
	verifier *verify.Verifier
}

// pinnedModel is a ModelPin with the verifier that its policy selects. It
// names exactly one of project and repo.
type pinnedModel struct {
	project  string
	repo     string
	verifier *verify.Verifier
}

// newGatewayPolicy builds the verifiers that policy and each pin's policy
// select, which copies them. policy applies to the pins that set none.
func newGatewayPolicy(modelPins map[string]ModelPin, policy verify.Policy) (gatewayPolicy, error) {
	v, err := verify.NewVerifier(nil, policy)
	if err != nil {
		return gatewayPolicy{}, fmt.Errorf("gateway verification policy: %w", err)
	}
	p := gatewayPolicy{pins: make(map[string]pinnedModel, len(modelPins)), verifier: v}
	for model, pin := range modelPins {
		if strings.TrimSpace(model) == "" {
			return gatewayPolicy{}, fmt.Errorf("model pin names an empty model")
		}
		switch {
		case (pin.Project == "") == (pin.Repo == ""):
			return gatewayPolicy{}, fmt.Errorf("model pin %q must name exactly one of a project and a repository", model)
		case pin.Project != "" && !strings.HasPrefix(pin.Project, trustedProjectNamespace):
			return gatewayPolicy{}, fmt.Errorf("model pin %q project %q must belong to %s", model, pin.Project, trustedProjectNamespace)
		case pin.Repo != "" && !strings.HasPrefix(pin.Repo, trustedRepoOwner):
			return gatewayPolicy{}, fmt.Errorf("model pin %q repository %q must belong to %s", model, pin.Repo, trustedRepoOwner)
		}
		if _, _, _, err := verify.ParseReference(pin.Project + pin.Repo); err != nil {
			return gatewayPolicy{}, fmt.Errorf("model %q: %w", model, err)
		}
		pinned := pinnedModel{project: pin.Project, repo: pin.Repo, verifier: v}
		if pin.Policy != nil {
			if pinned.verifier, err = verify.NewVerifier(nil, *pin.Policy); err != nil {
				return gatewayPolicy{}, fmt.Errorf("model %q verification policy: %w", model, err)
			}
		}
		p.pins[model] = pinned
	}
	return p, nil
}

func (p *gatewayPolicy) resolve(model string, catalog Catalog) ([]string, replica, error) {
	pin, pinned := p.pins[model]
	entry := catalog[model]
	if !pinned {
		if !entry.trustedProject() {
			return nil, replica{}, errs.Configuration(fmt.Errorf("model %q is not pinned and has no valid bare %s project with replicas in the gateway catalog", model, trustedProjectNamespace))
		}
		return entry.Hosts, replica{ref: entry.Project, model: model}, nil
	}
	if pin.project != "" {
		if !entry.trustedProject() {
			return nil, replica{}, errs.Configuration(fmt.Errorf("model %q has no valid bare %s project with replicas in the gateway catalog", model, trustedProjectNamespace))
		}
		if project, _, _ := strings.Cut(pin.project, "@"); entry.Project != project {
			return nil, replica{}, errs.Attestation(fmt.Errorf("model %q: expected project %q, gateway offered %q", model, project, entry.Project))
		}
		return entry.Hosts, replica{ref: pin.project, model: model}, nil
	}
	if !entry.trustedRepo() {
		return nil, replica{}, errs.Configuration(fmt.Errorf("model %q has no valid bare %s repository with replicas in the gateway catalog", model, trustedRepoOwner))
	}
	if repo, _, _ := strings.Cut(pin.repo, "@"); entry.Repo != repo {
		return nil, replica{}, errs.Attestation(fmt.Errorf("model %q: expected repository %q, gateway offered %q", model, repo, entry.Repo))
	}
	return entry.Hosts, replica{ref: pin.repo, model: model}, nil
}

// verifierFor returns the policy that a replica of r is verified under: the
// policy of r's pin, or the gateway's without one.
func (p *gatewayPolicy) verifierFor(r replica) *verify.Verifier {
	if pin, pinned := p.pins[r.model]; pinned {
		return pin.verifier
	}
	return p.verifier
}

// replica keys a verified replica by its host, the pinned reference and the
// pinned model, so that two pins that share a host and a reference are
// verified independently, each under its own pin's policy.
type replica struct{ host, ref, model string }

// pin is what a replica of r is verified against: the pinned project, or the
// catalog's project for a model without a pin, in Tinfoil's public registry;
// or the pinned repository alone. Neither is satisfied by collateral for the
// other namespace under the same name, because the two namespaces have
// unrelated owners.
func (r replica) pin() verify.Pin {
	if strings.HasPrefix(r.ref, trustedProjectNamespace) {
		return verify.Pin{Project: r.ref}
	}
	return verify.Pin{Repo: r.ref}
}

// ModelPin pins a model to exactly one of a config registry project,
// tinfoil-inference/name[@revision][@sha256:digest], and a repository,
// tinfoilsh/name[@tag][@sha256:digest]. A nil Policy inherits the gateway's;
// a non-nil one replaces it.
type ModelPin struct {
	Project string
	Repo    string
	Policy  *verify.Policy
}

// Config configures a Transport.
type Config struct {
	// BaseURL is the gateway's URL, which requests are sent to and which the
	// catalog and the attestation relay join under.
	BaseURL string
	// Catalog is read on every request, and the transport picks each
	// request's replica among its hosts. With nil the gateway picks: the
	// transport asks it for a replica when it knows none for a request.
	Catalog func() Catalog
	// ModelPins names the models that are served from a pinned project or
	// repository.
	ModelPins map[string]ModelPin
	// Policy is the verification policy for pins that set none.
	Policy verify.Policy
	// VerificationCheck, when set, can reject each replica's verified facts.
	VerificationCheck func(v *verify.VerifiedFacts) error
	// OnVerification, when set, is called with the outcome of each attempt
	// to verify a replica.
	OnVerification func(host string, report *verify.VerificationReport, err error)
	// UserCacheSecret is the explicit secret; empty selects the secret that
	// is generated once per process.
	UserCacheSecret string
}

// NewTransport copies the policy in c and does no network I/O: the catalog is
// fetched and replicas are verified on first use.
func NewTransport(c Config) (*Transport, error) {
	policy, err := newGatewayPolicy(c.ModelPins, c.Policy)
	if err != nil {
		return nil, errs.Configuration(err)
	}
	// The gateway relays attestation under its own URL.
	relay := func(ctx context.Context, host string, nonce []byte) ([]byte, error) {
		return fetch.RelayedByGateway(ctx, c.BaseURL, host, nonce)
	}
	t := &Transport{
		policy: policy,
		secret: cachesecret.Resolve(c.UserCacheSecret),
		build: func(r replica) (*verifiedReplicaTransport, error) {
			e, err := enclave.New(enclave.Config{Host: r.host, FetchAttestation: relay, Pin: r.pin(), Verifier: policy.verifierFor(r), VerificationCheck: c.VerificationCheck, OnVerification: c.OnVerification})
			if err != nil {
				return nil, err
			}
			keyed := transport.WithEHBP(nil, e)
			return newReplicaTransport(replicaChain(keyed, e.Host(), c.BaseURL), keyed), nil
		},
	}
	if c.Catalog != nil {
		t.catalog = func(context.Context) (Catalog, error) { return c.Catalog(), nil }
	} else {
		t.ask = func(ctx context.Context, who caller, nonce []byte, exclude, verified []string) (selection, error) {
			return fetchReplica(ctx, c.BaseURL, who, nonce, exclude, verified)
		}
	}
	return t, nil
}

// replicaChain stacks what a replica's requests go through around keyed, from
// the inside out: the proxy header, then one replay after a key rejection.
func replicaChain(keyed http.RoundTripper, host, baseURL string) http.RoundTripper {
	return transport.WithReplay(transport.WithEnclaveURL(keyed, host, baseURL), transport.IsKeyRejection)
}

// Transport seals each request to a verified replica of the model it names.
// It keeps the routing rules that the gateway's answers gave, each with its
// replicas, and seals a request to a replica of the rule that covers it,
// which keeps a conversation on one replica across requests.
type Transport struct {
	build func(replica) (*verifiedReplicaTransport, error)
	// catalog reads the caller's catalog. Without one the gateway picks
	// replicas: ask asks it for a replica for c's request and returns its
	// answer, with the replica's attestation document for nonce, or its
	// timestamped document when nonce is nil. The document is nil when the
	// gateway answered without one, as it may for a replica labelled in
	// verified.
	catalog  func(context.Context) (Catalog, error)
	ask      func(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (selection, error)
	policy   gatewayPolicy
	secret   string
	enclaves table[replica, *verifiedReplicaTransport]
	rules    rules
	flights  flights
}

// enclave returns r's transport, which counts as a use of r. It builds the
// transport of a replica that the transport does not keep, and gives up the
// replica used least recently once it keeps more than maxReplicas.
func (t *Transport) enclave(r replica) (*verifiedReplicaTransport, error) {
	if rt, ok := t.enclaves.load(r); ok {
		return rt, nil
	}
	rt, err := t.build(r)
	if err != nil {
		return nil, err
	}
	actual, last := t.enclaves.put(r, rt, maxReplicas, true)
	if last != nil {
		// A later request for the replica that is given up verifies it
		// again.
		last.value.CloseIdleConnections()
	}
	return actual, nil
}

// verified returns r's transport once r's replica verifies under ctx, so a
// caller can fall over to another replica before sealing anything to it.
func (t *Transport) verified(ctx context.Context, r replica) (*verifiedReplicaTransport, *verify.VerificationReport, error) {
	rt, err := t.enclave(r)
	if err != nil {
		return nil, nil, err
	}
	verified, err := rt.ensureVerified(ctx)
	if err != nil {
		return nil, nil, err
	}
	return rt, verified, nil
}

// VerificationAttempt is the outcome of one attempt to verify a replica: its
// report if it passed, and otherwise the error that the client reported for
// it, from which the verifier's VerificationError and its report are
// reachable when the verifier rejected the replica's document.
type VerificationAttempt struct {
	// Report is set if the attempt passed. It may have expired or been
	// discarded since.
	Report *verify.VerificationReport
	// Err is set if the attempt failed.
	Err error
}

// ReplicaVerification describes a replica that the client has tried to
// verify: the verification that its requests are bound to now, if any, and
// its last attempt at verification.
type ReplicaVerification struct {
	// Host is the replica's host in a catalog, or the label that a gateway
	// that picks replicas names it by.
	Host string
	// Request model names, not attested identities.
	Models      []string
	Reference   string
	PinnedModel string
	// Current is the report of the replica's verification that requests are
	// bound to now: set while that verification is fresh and has not been
	// discarded, and nil otherwise.
	Current *verify.VerificationReport
	// LastAttempt is the replica's most recent attempt at verification. A
	// failed attempt replaces an earlier success here, though Current keeps
	// that success while a failure of a category other than ErrAttestation
	// leaves it valid.
	LastAttempt VerificationAttempt
}

// Replicas returns an entry for each replica that the transport keeps and has
// tried to verify, failed replicas included, without verifying anything.
func (t *Transport) Replicas() []ReplicaVerification {
	results := []ReplicaVerification{}
	for _, kept := range t.enclaves.all() {
		r, rt := kept.key, kept.value
		// Read Current first: an attempt that completes in between then
		// shows as the last attempt, which can only be newer than Current.
		current := rt.currentVerification()
		if report, err := rt.lastVerification(); report != nil || err != nil {
			models := []string{}
			rt.models.Range(func(model, _ any) bool {
				models = append(models, model.(string))
				return true
			})
			slices.Sort(models)
			results = append(results, ReplicaVerification{Host: r.host, Models: models, Reference: r.ref, PinnedModel: r.model, Current: current, LastAttempt: VerificationAttempt{Report: report, Err: err}})
		}
	}
	slices.SortFunc(results, func(a, b ReplicaVerification) int {
		return cmp.Or(strings.Compare(a.Host, b.Host),
			strings.Compare(a.Reference, b.Reference), strings.Compare(a.PinnedModel, b.PinnedModel))
	})
	return results
}

// EnsureVerified returns the report of a valid verification of a replica
// serving model. It tries replicas in a fixed order for the model, so
// repeated calls verify the same replica while it stays valid, and stops once
// ctx is done.
func (t *Transport) EnsureVerified(ctx context.Context, model string) (*verify.VerificationReport, error) {
	return t.verifyModel(ctx, model, false)
}

// Reverify verifies again the replica that EnsureVerified would return for
// model. It tries replicas in EnsureVerified's order, verifying each again,
// and stops at the first that passes, or that fails but keeps a valid
// verification, which requests for model still use. A replica whose
// verification the failure discarded, or that had none, is passed over as
// EnsureVerified passes it over.
func (t *Transport) Reverify(ctx context.Context, model string) (*verify.VerificationReport, error) {
	return t.verifyModel(ctx, model, true)
}

func (t *Transport) verifyModel(ctx context.Context, model string, force bool) (*verify.VerificationReport, error) {
	if t.ask != nil {
		// No request, so no credential and no cache hints: the replica of
		// the rule for the requests of the model that carry none.
		c := caller{model: model}
		var verified *verify.VerificationReport
		var err error
		for range maxPickAttempts {
			var r replica
			var rt *verifiedReplicaTransport
			var rule ruleKey
			if r, rt, rule, err = t.candidate(ctx, c); err != nil {
				// No request asked for the replica, so the gateway's
				// refusal is no answer to one.
				var refused *refusal
				if errors.As(err, &refused) {
					err = refused.err
				}
				return nil, err
			}
			// No request goes to the replica.
			t.flights.end(r)
			if !force {
				return rt.ensureVerified(ctx)
			}
			// As with a catalog: a failure that keeps a valid verification
			// is the outcome, and one that discards it moves on to another
			// replica.
			if verified, err = rt.reverify(ctx); err == nil || rt.currentVerification() != nil || ctx.Err() != nil {
				return verified, err
			}
			t.rules.forget(rule, r)
		}
		return nil, err
	}
	catalog, err := t.catalog(ctx)
	if err != nil {
		return nil, err
	}
	hosts, r, err := t.policy.resolve(model, catalog)
	if err != nil {
		return nil, err
	}
	for _, r.host = range hosts {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		var rt *verifiedReplicaTransport
		if rt, err = t.enclave(r); err != nil {
			continue
		}
		var verified *verify.VerificationReport
		if !force {
			if verified, err = rt.ensureVerified(ctx); err == nil {
				return verified, nil
			}
			continue
		}
		// A failure that keeps a valid verification leaves requests for model
		// on this replica, so it is the outcome to report.
		if verified, err = rt.reverify(ctx); err == nil || rt.currentVerification() != nil {
			return verified, err
		}
	}
	return nil, err
}

type verifiedReplicaTransport struct {
	transport           http.RoundTripper
	lastVerification    func() (*verify.VerificationReport, error)
	currentVerification func() *verify.VerificationReport
	ensureVerified      func(context.Context) (*verify.VerificationReport, error)
	reverify            func(context.Context) (*verify.VerificationReport, error)
	// verifyDocument verifies a document that was fetched for a nonce
	// together with the replica's name.
	verifyDocument func(ctx context.Context, doc, nonce []byte) (*verify.VerificationReport, error)
	// verifyTimestamped is verifyDocument for a timestamped document.
	verifyTimestamped func(ctx context.Context, doc []byte) (*verify.VerificationReport, error)
	models            sync.Map
}

// newReplicaTransport sends a replica's requests through rt, and verifies
// the replica through keyed.
func newReplicaTransport(rt http.RoundTripper, keyed *transport.Transport) *verifiedReplicaTransport {
	return &verifiedReplicaTransport{
		transport:           rt,
		lastVerification:    keyed.LastVerificationAttempt,
		currentVerification: keyed.CurrentVerification,
		ensureVerified:      keyed.EnsureVerified,
		reverify:            keyed.Reverify,
		verifyDocument:      keyed.VerifyDocument,
		verifyTimestamped:   keyed.VerifyTimestampedDocument,
	}
}

func (t *verifiedReplicaTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.models.Store(req.Header.Get(modelHeader), struct{}{})
	return t.transport.RoundTrip(req)
}

func (t *verifiedReplicaTransport) CloseIdleConnections() {
	closeIdleConnections(t.transport)
}

// inOrder returns hosts in a random order, behind first when it is one of
// them.
func inOrder(hosts []string, first string) []string {
	hosts = slices.Clone(hosts)
	rand.Shuffle(len(hosts), func(i, j int) { hosts[i], hosts[j] = hosts[j], hosts[i] })
	if i := slices.Index(hosts, first); i > 0 {
		hosts[0], hosts[i] = hosts[i], hosts[0]
	}
	return hosts
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Each replica's EHBP transport makes the same check; making it here
	// refuses a request before the catalog is read or a replica verified.
	if err := transport.CheckEHBP(req); err != nil {
		closeRequestBody(req)
		return nil, err
	}
	req = req.Clone(req.Context())
	sdkinfo.SetHeader(req.Header)
	if listsModels(req) {
		return http.DefaultTransport.RoundTrip(req)
	}
	if err := t.prepare(req); err != nil {
		return nil, err
	}
	if err := t.hintPartition(req); err != nil {
		closeRequestBody(req)
		return nil, err
	}
	c := caller{model: req.Header.Get(modelHeader), authorization: req.Header.Get("Authorization"), hints: req.Header.Get(hintsHeader)}
	r, rt, rule, err := t.candidate(req.Context(), c)
	if err != nil {
		closeRequestBody(req)
		// The gateway's refusal to pick a replica for the request is its
		// answer to the request, as its refusal of a sealed request is.
		var refused *refusal
		if errors.As(err, &refused) {
			return refused.response(req), nil
		}
		return nil, err
	}
	// The request is in flight to r, until its response ends or its caller
	// gives it up when it has one, and until it fails otherwise.
	answered := false
	defer func() {
		if !answered {
			t.flights.end(r)
		}
	}()
	hasBody := req.Body != nil && req.Body != http.NoBody
	replayable := !hasBody || req.GetBody != nil
	for redirects := 0; ; redirects++ {
		out := req.Clone(req.Context())
		out.Header.Set(sealHeader, r.host)
		if redirects > 0 && hasBody {
			var err error
			out.Body, err = req.GetBody()
			if err != nil {
				return nil, errs.Interrupted(req.Context(), fmt.Errorf("replaying request after enclave reroute: %w", err))
			}
		}
		resp, err := rt.RoundTrip(out)
		if err != nil {
			return nil, err
		}
		routed := resp.Header.Get(sealHeader)
		redirect := resp.StatusCode == http.StatusPreconditionFailed && routed != "" && routed != r.host
		if !redirect || !replayable {
			if !redirect {
				t.keepConversation(c, r, rule)
			}
			t.keepRule(c, r, resp.Header)
			answered = true
			t.flights.land(req.Context(), resp, r)
			return resp, nil
		}
		// A caller's catalog has no rules: the redirect is for the requests
		// with the same value of every member.
		covers, also, lifetime := allHints, []string(nil), time.Duration(0)
		if t.ask != nil {
			covers, also, lifetime, _ = sealRule(resp.Header)
		}
		resp.Body.Close()
		if redirects == maxSealRedirects {
			return nil, errs.Network(fmt.Errorf("gateway kept routing away from the enclave the request was sealed to (last: %s)", routed))
		}
		// The request is in flight to the replica that the gateway names.
		t.flights.end(r)
		r.host = routed
		t.flights.begin(r)
		if rt, _, err = t.verified(req.Context(), r); err != nil {
			return nil, fmt.Errorf("following gateway route to enclave %s: %w", routed, err)
		}
		corrected := ruleKeyOf(c.model, covers, c.values())
		t.rules.correct(rule, corrected, ruleReplicas(r, also), lifetime)
		rule = corrected
	}
}

// keepConversation keeps the conversation of c's request on r, the replica
// that served the request, when the request names a conversation and was
// sent by the rule under sent, which covers fewer than all the members, so
// that it also covers other conversations: r alone is then the replica for
// the requests with the same value of every member, without a lifetime, and
// the later turns of the conversation go to it. A rule that the transport
// holds for those requests stays as it is: the gateway's answer to another
// request of the conversation gave it. A rule that covers all the members is
// the conversation's own already. Nothing is kept with a caller's catalog,
// which has no rules.
func (t *Transport) keepConversation(c caller, r replica, sent ruleKey) {
	if t.ask == nil || sent.covers == allHints {
		return
	}
	if values := c.values(); values.conversation() {
		t.rules.offer(ruleKeyOf(c.model, allHints, values), []replica{r})
	}
}

// keepRule keeps the routing rule that the gateway states in answer, the
// headers of its response to c's request, which it served from r, the
// replica that the request was sealed to: the rule's replicas are then r
// and the ones that the response lists, in place of the ones that the rule
// had, for the lifetime that the response states. Nothing is kept with a
// caller's catalog, which has no rules, or of a response that names no
// replica, that names another one than r, or whose rule, lifetime or list
// does not read as one: its request is served, so no replica has to come of
// it.
func (t *Transport) keepRule(c caller, r replica, answer http.Header) {
	if t.ask == nil {
		return
	}
	if labels := answer.Values(sealHeader); len(labels) != 1 || labels[0] != r.host {
		return
	}
	if covers, also, lifetime, ok := sealRule(answer); ok {
		t.rules.store(ruleKeyOf(c.model, covers, c.values()), ruleReplicas(r, also), lifetime)
	}
}

// listsModels reports whether req asks for the model list. Such a request
// names no model to pick a replica of and has no body to seal: the gateway
// answers it itself, as a router answers it on the router route. A request
// that carries a body is sealed to a replica like any other.
func listsModels(req *http.Request) bool {
	return req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, modelsPath) && (req.Body == nil || req.Body == http.NoBody)
}

// candidate returns a verified replica for c's request, the replica's
// transport, and the rule that the request is sent by: a replica, chosen at
// random, of the rule that covers the request, when that replica verifies,
// and otherwise the replica that the gateway picks, whose answer is then
// kept under the rule that it names. The gateway also picks when the rule
// has a lifetime and the replica chosen is busy. A replica of a rule that
// does not verify is removed from the rule. From a catalog it is the first
// of the model's hosts that verifies, which the transport then keeps for
// requests with the same cache hints. The request counts as in flight to the
// replica that candidate returns, until the caller ends that.
func (t *Transport) candidate(ctx context.Context, c caller) (replica, *verifiedReplicaTransport, ruleKey, error) {
	// No replica serves a request that names no model, and a gateway that is
	// asked for one answers as for a model that it does not serve.
	if strings.TrimSpace(c.model) == "" {
		return replica{}, nil, ruleKey{}, errs.Configuration(errors.New("request names no model"))
	}
	values := c.values()
	if t.ask == nil {
		catalog, err := t.catalog(ctx)
		if err != nil {
			return replica{}, nil, ruleKey{}, err
		}
		hosts, r, err := t.policy.resolve(c.model, catalog)
		if err != nil {
			return replica{}, nil, ruleKey{}, err
		}
		rule := ruleKeyOf(c.model, allHints, values)
		var remembered replica
		if kept, ok := t.rules.entries.load(rule); ok {
			remembered = kept.replicas[0]
		}
		var rt *verifiedReplicaTransport
		for _, r.host = range inOrder(hosts, remembered.host) {
			if rt, _, err = t.verified(ctx, r); err == nil {
				t.rules.store(rule, []replica{r}, 0)
				t.flights.begin(r)
				break
			}
		}
		return r, rt, rule, err
	}
	for {
		rule, kept, ok := t.rules.find(c.model, values)
		if !ok {
			break
		}
		// A rule with a lifetime sends a request to a replica that is not
		// busy: the gateway places the others.
		r, ok := t.flights.take(kept.replicas, kept.limited())
		if !ok {
			break
		}
		rt, _, err := t.verified(ctx, r)
		if err == nil {
			return r, rt, rule, nil
		}
		t.flights.end(r)
		if ctx.Err() != nil {
			return replica{}, nil, ruleKey{}, err
		}
		t.rules.forget(rule, r)
	}
	answer, err := t.picked(ctx, c)
	if err != nil {
		return replica{}, nil, ruleKey{}, err
	}
	rule := ruleKeyOf(c.model, answer.covers, values)
	t.rules.store(rule, ruleReplicas(answer.replica, answer.also), answer.lifetime)
	t.flights.begin(answer.replica)
	return answer.replica, answer.transport, rule, nil
}

// ruleReplicas returns the replicas of the rule of a gateway's answer: the
// replica that the answer is of, then those that it lists in also, which are
// replicas of the same model and are verified as the first is.
func ruleReplicas(first replica, also []string) []replica {
	replicas := []replica{first}
	for _, label := range also {
		replicas = append(replicas, replica{host: label, ref: first.ref, model: first.model})
	}
	return replicas
}

// picked asks the gateway for a replica for c's request and
// returns it once its attestation, which comes with the answer, verifies
// under the policy resolved for the model. It asks for the replica's
// timestamped document first, which the gateway can answer without the
// replica, and with a nonce when that request fails or its document does
// not verify, unless the gateway refused the pick itself: an error answer
// that names no replica is final. A replica whose
// answer to a nonce fails is left out of the next answer, up to
// maxPickAttempts answers. Each request lists the model's replicas that the
// transport holds a verification of, which the gateway can then select
// without a document, until such an answer selects nothing: the gateway is
// then asked again, once, and without the list from there on.
func (t *Transport) picked(ctx context.Context, c caller) (pickAnswer, error) {
	var exclude []string
	var failure error
	list := true
	for attempts := 0; attempts < maxPickAttempts; {
		var verified []string
		if list {
			verified = t.verifiedLabels(c.model, exclude)
		}
		answer, err := t.pick(ctx, c, nil, exclude, verified)
		if refused := errors.As(err, new(*refusal)); !refused && (err != nil || answer.failure != nil) && ctx.Err() == nil {
			nonce, nonceErr := document.RandomNonce()
			if nonceErr != nil {
				return pickAnswer{}, nonceErr
			}
			answer, err = t.pick(ctx, c, nonce, exclude, verified)
		}
		if err != nil {
			// The gateway's refusal to pick another replica does not
			// replace the failure of the one that it picked before.
			if failure != nil && errors.As(err, new(*refusal)) {
				return pickAnswer{}, failure
			}
			return pickAnswer{}, err
		}
		if answer.nothing {
			list = false
			continue
		}
		attempts++
		if failure = answer.failure; failure != nil {
			if ctx.Err() != nil {
				return pickAnswer{}, failure
			}
			exclude = append(exclude, answer.replica.host)
			continue
		}
		return answer, nil
	}
	return pickAnswer{}, failure
}

// pickAnswer is a replica that the gateway named, with the routing rule of
// its answer, and why its document did not verify when it did not.
type pickAnswer struct {
	replica   replica
	transport *verifiedReplicaTransport
	// covers, also and lifetime are the answer's rule: the members of the
	// cache hints that it covers, the labels of its further replicas, and
	// for how long it holds, zero for a rule that states no lifetime.
	covers   hintSet
	also     []string
	lifetime time.Duration
	failure  error
	// nothing is an answer without a document that selects no replica.
	nothing bool
}

// pick asks the gateway once and verifies the replica that it names: by its
// document for nonce, or by its timestamped document when nonce is nil. An
// answer without a document to a request that lists verified selects the
// replica that it names only when the request listed the replica and the
// transport holds a valid verification of it under the policy resolved for
// the model, and nothing is fetched or verified for it.
func (t *Transport) pick(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (pickAnswer, error) {
	selected, err := t.ask(ctx, c, nonce, exclude, verified)
	if err != nil {
		return pickAnswer{}, err
	}
	label, doc := selected.label, selected.doc
	_, r, err := t.policy.resolve(c.model, Catalog{c.model: selected.entry})
	if err != nil {
		return pickAnswer{}, err
	}
	r.host = label
	answer := pickAnswer{replica: r, covers: selected.covers, also: selected.also, lifetime: selected.lifetime}
	if doc == nil && len(verified) > 0 {
		if slices.Contains(verified, label) {
			if rt, kept := t.enclaves.load(r); kept && rt.currentVerification() != nil {
				answer.transport = rt
				return answer, nil
			}
		}
		return pickAnswer{nothing: true}, nil
	}
	rt, err := t.enclave(r)
	if err != nil {
		return pickAnswer{}, err
	}
	answer.transport = rt
	// A replica that another caller's requests verified needs no more.
	if rt.currentVerification() != nil {
		return answer, nil
	}
	if nonce == nil {
		_, answer.failure = rt.verifyTimestamped(ctx, doc)
	} else {
		_, answer.failure = rt.verifyDocument(ctx, doc, nonce)
	}
	return answer, nil
}

// verifiedLabels returns the labels of the replicas that the gateway has
// named for model and that the transport holds a valid verification of, the
// most recently used first, without those in exclude and up to
// maxVerifiedLabels. Every replica that the transport keeps for a model is
// one that the gateway named for it.
func (t *Transport) verifiedLabels(model string, exclude []string) []string {
	var labels []string
	for _, kept := range t.enclaves.all() {
		label := kept.key.host
		if kept.key.model != model || slices.Contains(exclude, label) || slices.Contains(labels, label) || kept.value.currentVerification() == nil {
			continue
		}
		if labels = append(labels, label); len(labels) == maxVerifiedLabels {
			break
		}
	}
	return labels
}

func (t *Transport) prepare(req *http.Request) error {
	if req.Method != http.MethodPost || req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	mediaType, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil {
		return nil
	}
	if mediaType == "multipart/form-data" {
		// Explicit routing keeps uploads streaming; callers provide GetBody for retries.
		if req.Header.Get(modelHeader) != "" {
			return nil
		}
		return prepareMultipart(req, params["boundary"])
	}
	if mediaType != "application/json" {
		return nil
	}
	scoped := cachesecret.PathEligible(req)
	body, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		// The caller's body failed to read, which the HTTP stack would report
		// in its place: a network error, unless the caller cancelled.
		return errs.Interrupted(req.Context(), err)
	}
	if err := refuseRepeatedMembers(body); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) == nil && fields != nil {
		var model string
		if req.Header.Get(modelHeader) == "" && json.Unmarshal(fields["model"], &model) == nil && model != "" {
			req.Header.Set(modelHeader, model)
		}
		if scoped {
			body, err = t.scopeCache(req.Header, req.URL.Path, fields, body)
			if err != nil {
				return err
			}
		}
	}
	setGatewayBody(req, body)
	return nil
}

// refuseRepeatedMembers refuses a JSON object body that repeats a member that
// the client reads. A decode into a map keeps the last of the repeats, while a
// server may read the first, so the model that the client verified, or the
// cache scope that it derived, could differ from the one that the server uses.
// Other bodies are left for the caller to handle.
func refuseRepeatedMembers(body []byte) error {
	keys, ok := cachesecret.ObjectKeys(body)
	if !ok {
		return nil
	}
	var repeated []string
	for _, name := range []string{"model", cachesecret.Field, cachesecret.SaltField} {
		if count(keys, name) > 1 {
			repeated = append(repeated, strconv.Quote(name))
		}
	}
	if len(repeated) == 0 {
		return nil
	}
	plural := ""
	if len(repeated) > 1 {
		plural = "s"
	}
	return errs.Configuration(fmt.Errorf("request body repeats the %s member%s", strings.Join(repeated, ", "), plural))
}

func count(keys []string, name string) int {
	n := 0
	for _, key := range keys {
		if key == name {
			n++
		}
	}
	return n
}

func setGatewayBody(req *http.Request, body []byte) {
	req.ContentLength = int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	req.Body, _ = req.GetBody()
}

func prepareMultipart(req *http.Request, boundary string) error {
	defer req.Body.Close()
	if boundary == "" {
		return errs.Configuration(fmt.Errorf("multipart upload is missing its boundary"))
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, req.Body, maxMultipartBodySize))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return errs.Configuration(fmt.Errorf("multipart upload exceeds %d bytes: %w", tooLarge.Limit, err))
		}
		return errs.Interrupted(req.Context(), fmt.Errorf("reading multipart upload: %w", err))
	}
	form, err := multipart.NewReader(bytes.NewReader(body), boundary).ReadForm(maxMultipartBodySize)
	if err != nil {
		return errs.Configuration(fmt.Errorf("invalid multipart upload: %w", err))
	}
	defer form.RemoveAll()
	models := form.Value["model"]
	if len(models) != 1 || strings.TrimSpace(models[0]) == "" || form.File["model"] != nil {
		return errs.Configuration(fmt.Errorf("multipart upload must contain exactly one non-empty model field"))
	}
	req.Header.Set(modelHeader, models[0])
	setGatewayBody(req, body)
	return nil
}

// scopeCache sets the cache secret and salt that the body carries, and the
// cache hints of the request, from the root secret, which never leaves the
// client.
func (t *Transport) scopeCache(h http.Header, path string, fields map[string]json.RawMessage, body []byte) ([]byte, error) {
	secret, err := cachesecret.Scope(fields, t.secret)
	if secret == "" || err != nil {
		return body, err
	}
	hints, err := cacheHints(secret, path, fields)
	if err != nil {
		return nil, err
	}
	h.Set(hintsHeader, hints)
	return json.Marshal(fields)
}

// hintPartition sets the cache hints of a request for a model that has
// none: the partition of the client's secret and the size of the body, when
// that is known. The gateway then routes the request with this client's
// others of the kind, and apart from those of another secret. Nothing is
// set in the body. A caller's own hints are kept.
func (t *Transport) hintPartition(req *http.Request) error {
	if t.secret == "" || req.Header.Get(modelHeader) == "" || req.Header.Get(hintsHeader) != "" {
		return nil
	}
	size := int(req.ContentLength)
	switch {
	case req.Body == nil || req.Body == http.NoBody:
		size = 0
	case size <= 0:
		size = unknownSize
	}
	hints, err := partitionHints(t.secret, size)
	if err != nil {
		return err
	}
	req.Header.Set(hintsHeader, hints)
	return nil
}

func closeIdleConnections(rt http.RoundTripper) {
	if closer, ok := rt.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func closeRequestBody(req *http.Request) {
	if req.Body != nil {
		req.Body.Close()
	}
}
