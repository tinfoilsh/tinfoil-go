package gateway

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	ehbpidentity "github.com/tinfoilsh/encrypted-http-body-protocol/identity"

	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/internal/verifytest"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

// rulesGateway is an HTTPS gateway that answers requests for a replica and
// sealed requests as a test tells it to, with the routing rule of each
// answer, and whose replicas open sealed bodies with one EHBP identity.
type rulesGateway struct {
	*testutil.TLSServer
	identity *ehbpidentity.Identity

	mu sync.Mutex
	// pick answers a request for a replica with these cache hints, and
	// redirect a sealed request to label with them: with a 412 of the answer
	// that it returns, or with the replica's response when it returns nil.
	pick     func(hints string) http.Header
	redirect func(label, hints string) http.Header
	// state, when set, returns what the gateway adds to the response of a
	// sealed request with these cache hints that the replica label served.
	state func(label, hints string) http.Header
	// picks has the cache hints of each request for a replica, sealed the
	// label and hinted the cache hints of each sealed request, redirects
	// counts the 412 answers, and opened has the bodies that the replicas
	// opened.
	picks, sealed, hinted, opened []string
	redirects                     int
	// broken has the replicas whose verification fails, and verifications
	// counts the attempts to verify each replica.
	broken        map[string]bool
	verifications map[string]int
}

// names returns the headers of an answer that names the replica seal, with
// the rule that covers the members in rule and has the further replicas in
// also. An empty rule is an answer without one.
func names(seal, rule string, also ...string) http.Header {
	answer := http.Header{}
	answer.Set(sealHeader, seal)
	if rule != "" {
		answer.Set(ruleHeader, rule)
	}
	if len(also) > 0 {
		answer.Set(alsoHeader, strings.Join(also, alsoSeparator))
	}
	return answer
}

// hinted returns cache hints with members, each written as letter=value.
func hinted(members ...string) string {
	return hintsVersion + hintsSeparator + strings.Join(members, hintsSeparator)
}

func newRulesGateway(t *testing.T) *rulesGateway {
	t.Helper()
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	g := &rulesGateway{identity: id, broken: map[string]bool{}, verifications: map[string]int{}}
	replica := id.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plain, err := io.ReadAll(r.Body)
		if err != nil { // a handler can't stop the test, so it fails the request
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		g.mu.Lock()
		g.opened = append(g.opened, string(plain))
		g.mu.Unlock()
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	g.TLSServer = testutil.NewTLSServer(t, func(*tls.Config) {}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hints := r.Header.Get(hintsHeader)
		selection := strings.HasPrefix(r.URL.Path, "/"+replicaAttestationPath)
		var answer, stated http.Header
		g.mu.Lock()
		if selection {
			g.picks = append(g.picks, hints)
			answer = g.pick(hints)
		} else {
			label := r.Header.Get(sealHeader)
			g.sealed, g.hinted = append(g.sealed, label), append(g.hinted, hints)
			if g.redirect != nil {
				answer = g.redirect(label, hints)
			}
			if answer != nil {
				g.redirects++
			} else if g.state != nil {
				stated = g.state(label, hints)
			}
		}
		g.mu.Unlock()
		maps.Copy(w.Header(), answer)
		switch {
		case selection:
			w.Header().Set(repoHeader, "tinfoilsh/test")
			_, _ = io.WriteString(w, "document")
		case answer != nil:
			w.WriteHeader(http.StatusPreconditionFailed)
		default:
			maps.Copy(w.Header(), stated)
			replica.ServeHTTP(w, r)
		}
	}))
	testutil.TrustInDefaultTransport(t, g.Roots())
	return g
}

// answers sets how g answers from now on: a request for a replica with what
// pick returns, and a sealed request as redirect says.
func (g *rulesGateway) answers(pick func(hints string) http.Header, redirect func(label, hints string) http.Header) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pick, g.redirect = pick, redirect
}

// states sets what g adds from now on to the response of each sealed request
// that a replica serves: what state returns for the replica's label and the
// request's cache hints.
func (g *rulesGateway) states(state func(label, hints string) http.Header) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state = state
}

// client returns a client of g that asks it for replicas, and that verifies
// each replica without a document, as holding the identity of g's replicas.
func (g *rulesGateway) client() *Transport {
	return &Transport{
		policy: sealTestPolicy,
		ask: func(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (selection, error) {
			return fetchReplica(ctx, g.URL, c, nonce, exclude, verified)
		},
		build: func(r replica) (*verifiedReplicaTransport, error) {
			e := enclave.NewForTest(r.host, func() (*verify.VerificationReport, error) {
				g.mu.Lock()
				defer g.mu.Unlock()
				g.verifications[r.host]++
				if g.broken[r.host] {
					return nil, errs.Attestation(errors.New("replica does not verify"))
				}
				return verifytest.NewReport(verifytest.Fields{
					FreshnessExpiresAt: time.Now().Add(time.Hour),
					CryptoMaterial: []document.CryptoMaterialItem{
						{ID: document.CryptoMaterialIDHPKE, Format: document.KeyMLKEM768X25519HPKEV1Format, Data: g.identity.MarshalPublicKeyHex()},
					},
				}), nil
			}, nil)
			keyed := transport.WithEHBP(nil, e)
			return newReplicaTransport(replicaChain(keyed, e.Host(), g.URL), keyed), nil
		},
	}
}

// send sends req through tr and returns the label of the replica that
// answered it, or the error of the request.
func (g *rulesGateway) send(tr *Transport, req *http.Request) (string, error) {
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %s", resp.Status)
	}
	return resp.Request.Header.Get(sealHeader), nil
}

// get sends a request for sealTestModel that carries hints as its cache
// hints, and returns the label of the replica that answered it.
func (g *rulesGateway) get(t *testing.T, tr *Transport, hints string) string {
	t.Helper()
	label, err := g.send(tr, g.request(t, hints))
	require.NoError(t, err)
	return label
}

func (g *rulesGateway) request(t *testing.T, hints string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, g.URL+"/v1/files", nil)
	require.NoError(t, err)
	req.Header.Set(modelHeader, sealTestModel)
	if hints != "" {
		req.Header.Set(hintsHeader, hints)
	}
	return req
}

// asked returns how many requests for a replica g has answered.
func (g *rulesGateway) asked() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.picks)
}

// verified returns how many times a client of g has tried to verify the
// replica label.
func (g *rulesGateway) verified(label string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.verifications[label]
}

// attempts returns how many sealed requests g has received, and how many of
// them it answered with a 412.
func (g *rulesGateway) attempts() (sealed, redirected int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.sealed), g.redirects
}

// held returns the rules that tr keeps: for each, the members that it
// covers, the value of each of them, "-" for one that its requests do not
// carry, and the labels of its replicas.
func held(tr *Transport) map[string][]string {
	rules := map[string][]string{}
	for _, kept := range tr.rules.entries.all() {
		var letters, values []string
		for member, letter := range hintLetters {
			if kept.key.covers&hintBit(member) != 0 {
				letters, values = append(letters, string(letter)), append(values, cmp.Or(kept.key.values[member], "-"))
			}
		}
		var labels []string
		for _, r := range kept.value.replicas {
			labels = append(labels, r.host)
		}
		rules[strings.Join(letters, "")+"("+strings.Join(values, ",")+")"] = labels
	}
	return rules
}

// The gateway's answer to a request for a replica names the members that
// its rule covers. Every later request with the same values of those
// members goes to the answer's replica without asking. A seal redirect that
// names more members is an exception inside the rule, which is kept, and one
// that names the rule's own members replaces its replica.
func TestARuleOfAPromptPrefixAndItsExceptions(t *testing.T) {
	g := newRulesGateway(t)
	tr := g.client()
	first, second := hinted("p=1", "t=2", "s=3", "u=4", "c=5"), hinted("p=1", "t=2", "s=3", "u=8", "c=9")

	g.answers(func(string) http.Header { return names("ra", "p t s") }, nil)
	require.Equal(t, "ra", g.get(t, tr, first))
	require.Equal(t, map[string][]string{"pts(1,2,3)": {"ra"}, "ptskuc(1,2,3,-,4,5)": {"ra"}}, held(tr), "the answer is kept under the members that it names")

	require.Equal(t, "ra", g.get(t, tr, second), "another conversation of the same tools and system prompt")
	require.Equal(t, 1, g.asked(), "is covered by the rule, and asks for no replica")

	g.answers(nil, func(label, hints string) http.Header {
		if label == "ra" && hints == second {
			return names("rb", "p t s k u c")
		}
		return nil
	})
	require.Equal(t, "rb", g.get(t, tr, second))
	require.Equal(t, map[string][]string{"pts(1,2,3)": {"ra"}, "ptskuc(1,2,3,-,4,5)": {"ra"}, "ptskuc(1,2,3,-,8,9)": {"rb"}}, held(tr), "a redirect that names more members is an exception, and the rule that it is inside stays")

	g.answers(nil, nil)
	before, _ := g.attempts()
	require.Equal(t, "rb", g.get(t, tr, second), "the rule with more members is used first")
	after, _ := g.attempts()
	require.Equal(t, before+1, after, "so the request is sealed once")

	g.answers(nil, func(label, _ string) http.Header {
		if label == "ra" {
			return names("rc", "p t s")
		}
		return nil
	})
	require.Equal(t, "rc", g.get(t, tr, first))
	require.Equal(t, map[string][]string{"pts(1,2,3)": {"rc"}, "ptskuc(1,2,3,-,4,5)": {"rc"}, "ptskuc(1,2,3,-,8,9)": {"rb"}}, held(tr), "a redirect that names the rule's own members replaces its replica, and the exception stays")
	require.Equal(t, 1, g.asked())
}

const (
	// listedRequests is how many requests a test sends by a rule of three
	// replicas, and listedShare how many each replica answers at least. A
	// uniform choice gives a replica fewer about once in a thousand million
	// runs: it expects 100, with a standard deviation of 8.2.
	listedRequests = 300
	listedShare    = 50
)

// A request with nothing but its partition gets a rule with several
// replicas. The request that got the answer goes to the replica that the
// answer is of, and each later one to one of the rule's replicas, chosen at
// random. A redirect with the same rule replaces the replicas, and a request
// that carries more than the partition is not covered.
func TestARuleOfTheEmptyHintAndItsReplicas(t *testing.T) {
	g := newRulesGateway(t)
	tr := g.client()
	empty := hinted("p=1")
	replicas := []string{"ra", "rb", "rc"}

	g.answers(func(string) http.Header { return names("ra", "p t s k u c", "rb", "rc") }, nil)
	require.Equal(t, "ra", g.get(t, tr, empty), "the request that got the answer uses the replica that the answer is of")
	require.Equal(t, map[string][]string{"ptskuc(1,-,-,-,-,-)": replicas}, held(tr))

	used := map[string]int{}
	for range listedRequests {
		used[g.get(t, tr, empty)]++
	}
	require.Equal(t, 1, g.asked(), "the later requests ask for no replica")
	for _, label := range replicas {
		require.GreaterOrEqual(t, used[label], listedShare, "the requests spread over the rule's replicas: %v", used)
	}

	g.answers(nil, func(label, _ string) http.Header {
		if label == "ra" {
			return names("rb", "p t s k u c", "rc")
		}
		return nil
	})
	// The first request that is sealed to ra is redirected.
	for sent, redirected := 0, 0; redirected == 0; sent++ {
		require.Less(t, sent, listedRequests, "no request was sealed to ra")
		require.NotEqual(t, "ra", g.get(t, tr, empty))
		_, redirected = g.attempts()
	}
	require.Equal(t, map[string][]string{"ptskuc(1,-,-,-,-,-)": {"rb", "rc"}}, held(tr), "a redirect with the same rule replaces the rule's replicas")
	for range listedRequests {
		require.NotEqual(t, "ra", g.get(t, tr, empty))
	}
	_, redirected := g.attempts()
	require.Equal(t, 1, redirected)

	g.answers(func(string) http.Header { return names("rc", "p t s") }, nil)
	require.Equal(t, "rc", g.get(t, tr, hinted("p=1", "t=2", "s=7", "u=4", "c=5")))
	require.Equal(t, 2, g.asked(), "a request with a prompt is not covered by the rule of those without one")
}

// The gateway can state a routing rule on the response of a sealed request
// that it served. The rule's replicas are then the replica that served the
// request and the ones that the response lists, in place of the ones that
// the rule had: later requests spread over them without asking, and each is
// verified when a request first goes to it. No other rule is removed.
func TestAServedResponseReplacesTheReplicasOfItsRule(t *testing.T) {
	const rule, kept = "p t s k u c", "ptskuc(1,2,3,4,-,-)"
	g := newRulesGateway(t)
	tr := g.client()
	conversation := hinted("p=1", "t=2", "s=3", "k=4")
	replicas := []string{"ra", "rb", "rc"}
	g.answers(func(string) http.Header { return names("ra", rule) }, nil)
	require.Equal(t, "ra", g.get(t, tr, conversation))
	require.Equal(t, map[string][]string{kept: {"ra"}}, held(tr))

	g.states(func(label, _ string) http.Header { return names(label, rule, "rb", "rc") })
	require.Equal(t, "ra", g.get(t, tr, conversation), "the request goes to the one replica of its rule")
	g.states(nil)
	require.Equal(t, map[string][]string{kept: replicas}, held(tr), "whose response states the rule's replicas, the one that served it first")
	require.Zero(t, g.verified("rb")+g.verified("rc"), "a listed replica is not verified before a request goes to it")

	used := map[string]int{}
	for range listedRequests {
		used[g.get(t, tr, conversation)]++
	}
	for _, label := range replicas {
		require.GreaterOrEqual(t, used[label], listedShare, "the requests spread over the rule's replicas: %v", used)
		require.Equal(t, 1, g.verified(label), "each of which is verified once")
	}
	require.Equal(t, 1, g.asked(), "and none of them asks for a replica")

	g.states(func(label, _ string) http.Header {
		if label == "rb" {
			return names("rb", rule, "rc")
		}
		return nil
	})
	// The first request that rb serves states the rule again.
	for sent := 0; len(held(tr)[kept]) == len(replicas); sent++ {
		require.Less(t, sent, listedRequests, "no request was sealed to rb")
		g.get(t, tr, conversation)
	}
	require.Equal(t, map[string][]string{kept: {"rb", "rc"}}, held(tr), "a later response replaces the rule's replicas")

	g.states(func(label, _ string) http.Header { return names(label, "p t s", "rd") })
	served := g.get(t, tr, conversation)
	g.states(nil)
	require.Equal(t, map[string][]string{kept: {"rb", "rc"}, "pts(1,2,3)": {served, "rd"}}, held(tr), "a response that states another rule leaves the rule that its request was sent by")
	require.Equal(t, 1, g.asked())
}

// The response of a served request states a rule only when it names the
// replica that the request was sealed to, once, with a rule and a list that
// read as the two headers are written, and never to a client that works from
// a caller's catalog. Nothing is kept of any other response: its request is
// served, so no replica has to come of it.
func TestAServedResponseThatStatesNoRuleChangesNothing(t *testing.T) {
	const rule = "p t s k u c"
	for name, stated := range map[string]http.Header{
		"no replica":                 {ruleHeader: {rule}, alsoHeader: {"rb"}},
		"another replica":            names("rb", rule, "rc"),
		"the replica in two lines":   {sealHeader: {"ra", "ra"}, ruleHeader: {rule}},
		"no rule":                    names("ra", ""),
		"a list without a rule":      names("ra", "", "rb"),
		"an unknown member":          names("ra", "p x"),
		"a repeated member":          names("ra", "p t t"),
		"members out of their order": names("ra", "t p"),
		"an empty rule":              {sealHeader: {"ra"}, ruleHeader: {""}},
		"a rule in two lines":        {sealHeader: {"ra"}, ruleHeader: {rule, rule}},
		"a list with no label in it": names("ra", rule, "rb", "not a label"),
		"a list in two lines":        {sealHeader: {"ra"}, ruleHeader: {rule}, alsoHeader: {"rb", "rc"}},
		"labels without a space":     {sealHeader: {"ra"}, ruleHeader: {rule}, alsoHeader: {"rb,rc"}},
	} {
		t.Run(name, func(t *testing.T) {
			g := newRulesGateway(t)
			tr := g.client()
			request := hinted("p=1", "t=2", "s=3", "u=4")
			g.answers(func(string) http.Header { return names("ra", "p t s") }, nil)
			g.states(func(string, string) http.Header { return stated })
			require.Equal(t, "ra", g.get(t, tr, request))
			require.Equal(t, "ra", g.get(t, tr, request))
			require.Equal(t, map[string][]string{"pts(1,2,3)": {"ra"}}, held(tr))
			require.Equal(t, 1, g.asked())
		})
	}

	t.Run("a caller's catalog", func(t *testing.T) {
		g := newRulesGateway(t)
		tr := g.client()
		tr.ask = nil
		tr.catalog = staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: []string{"ra"}}})
		g.states(func(label, _ string) http.Header { return names(label, "p t s", "rb") })
		require.Equal(t, "ra", g.get(t, tr, hinted("p=1", "t=2", "s=3", "u=4", "c=5")))
		require.Equal(t, map[string][]string{"ptskuc(1,2,3,-,4,5)": {"ra"}}, held(tr))
	})
}

// An answer whose rule or list does not read as the two headers are written
// is one replica for the requests with the same value of every member.
func TestAnAnswerWhoseRuleDoesNotReadNamesOneReplica(t *testing.T) {
	for name, answer := range map[string]http.Header{
		"an unknown member":          names("ra", "p x"),
		"a repeated member":          names("ra", "p t t"),
		"members out of their order": names("ra", "t p"),
		"an empty rule":              {sealHeader: {"ra"}, ruleHeader: {""}},
		"two spaces":                 names("ra", "p  t"),
		"a rule in two lines":        {sealHeader: {"ra"}, ruleHeader: {"p t", "p t s"}},
		"a list without a rule":      names("ra", "", "rb"),
		"a list with no label in it": names("ra", "p t s", "rb", "not a label"),
		"an empty list":              {sealHeader: {"ra"}, ruleHeader: {"p t s"}, alsoHeader: {""}},
		"a list in two lines":        {sealHeader: {"ra"}, ruleHeader: {"p t s"}, alsoHeader: {"rb", "rc"}},
		"labels without a space":     {sealHeader: {"ra"}, ruleHeader: {"p t s"}, alsoHeader: {"rb,rc"}},
	} {
		t.Run(name, func(t *testing.T) {
			g := newRulesGateway(t)
			tr := g.client()
			g.answers(func(string) http.Header { return answer }, nil)
			require.Equal(t, "ra", g.get(t, tr, hinted("p=1", "t=2", "s=3", "u=4", "c=5")))
			require.Equal(t, map[string][]string{"ptskuc(1,2,3,-,4,5)": {"ra"}}, held(tr))
		})
	}
}

// A gateway that names no rule is remembered as before there were rules: a
// replica for the requests with the same value of every member that a rule
// can cover, whatever the flags and the size, which a seal redirect replaces.
func TestAGatewayWithoutRulesIsRememberedByAllTheHints(t *testing.T) {
	g := newRulesGateway(t)
	tr := g.client()
	conversation, grown, other := hinted("p=1", "t=2", "s=3", "u=4", "c=5", "w=0", "h=0", "n=100"), hinted("p=1", "t=2", "s=3", "u=4", "c=5", "w=1", "h=1", "n=2000"), hinted("p=1", "t=2", "s=3", "u=8", "c=9", "w=0", "h=0", "n=100")
	g.answers(func(hints string) http.Header {
		if hints == other {
			return names("rb", "")
		}
		return names("ra", "")
	}, nil)
	require.Equal(t, "ra", g.get(t, tr, conversation))
	require.Equal(t, "ra", g.get(t, tr, grown))
	require.Equal(t, 1, g.asked(), "a later and larger turn of the same conversation asks for no replica")
	require.Equal(t, "rb", g.get(t, tr, other))
	require.Equal(t, 2, g.asked(), "and another conversation of the same prompt prefix asks for its own")
	require.Equal(t, "ra", g.get(t, tr, ""))
	require.Equal(t, 3, g.asked(), "as a request without cache hints does")
	require.Equal(t, map[string][]string{"ptskuc(1,2,3,-,4,5)": {"ra"}, "ptskuc(1,2,3,-,8,9)": {"rb"}, "ptskuc(-,-,-,-,-,-)": {"ra"}}, held(tr))

	g.answers(nil, func(label, hints string) http.Header {
		if label == "ra" && hints == conversation {
			return names("rc", "")
		}
		return nil
	})
	require.Equal(t, "rc", g.get(t, tr, conversation))
	require.Equal(t, map[string][]string{"ptskuc(1,2,3,-,4,5)": {"rc"}, "ptskuc(1,2,3,-,8,9)": {"rb"}, "ptskuc(-,-,-,-,-,-)": {"ra"}}, held(tr), "a redirect moves the conversation that it answers, and no other")
	require.Equal(t, 3, g.asked())
}

// Among the rules that cover a request, the one with more members is used
// first, and among rules of one size the one whose first differing member
// comes earlier in the order of the hints.
func TestTheRuleWithTheEarlierMemberIsUsedFirst(t *testing.T) {
	g := newRulesGateway(t)
	tr := g.client()
	g.answers(func(hints string) http.Header {
		if strings.Contains(hints, "t=2") {
			return names("ra", "p t")
		}
		return names("rb", "p s")
	}, nil)
	require.Equal(t, "ra", g.get(t, tr, hinted("p=1", "t=2", "s=9")))
	require.Equal(t, "rb", g.get(t, tr, hinted("p=1", "t=8", "s=3")))
	require.Equal(t, map[string][]string{"pt(1,2)": {"ra"}, "ps(1,3)": {"rb"}}, held(tr))

	both := hinted("p=1", "t=2", "s=3")
	for range 8 {
		require.Equal(t, "ra", g.get(t, tr, both), "tools come before the system prompt")
	}
	require.Equal(t, 2, g.asked(), "and a request that a rule covers asks for no replica")

	g.answers(nil, func(label, _ string) http.Header {
		if label == "ra" {
			return names("rc", "p t s")
		}
		return nil
	})
	require.Equal(t, "rc", g.get(t, tr, both))
	g.answers(nil, nil)
	require.Equal(t, "rc", g.get(t, tr, both), "a rule with more members comes before both")
	require.Equal(t, map[string][]string{"pt(1,2)": {"ra"}, "ps(1,3)": {"rb"}, "pts(1,2,3)": {"rc"}}, held(tr))
}

// A redirect whose rule does not contain the rule that the request was sent
// by shows that rule wrong, and removes it.
func TestARedirectRemovesARuleThatItShowsWrong(t *testing.T) {
	g := newRulesGateway(t)
	tr := g.client()
	request := hinted("p=1", "t=2", "s=3", "u=4")
	g.answers(func(string) http.Header { return names("ra", "p t s k u c") }, func(label, _ string) http.Header {
		if label == "ra" {
			return names("rb", "p t s")
		}
		return nil
	})
	require.Equal(t, "rb", g.get(t, tr, request))
	require.Equal(t, map[string][]string{"pts(1,2,3)": {"rb"}}, held(tr), "the rule of the answer that the request was first sent by is removed")
}

// A replica of a rule that fails verification is removed from the rule, and
// the request goes to another of the rule's replicas.
func TestAListedReplicaThatFailsVerificationLeavesItsRule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newRoutedGateway("first")
		ask := g.ask
		g.ask = func(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (selection, error) {
			selected, err := ask(ctx, c, nonce, exclude, verified)
			selected.also = []string{"second", "third"}
			return selected, err
		}
		g.broken["second"] = true
		empty := hinted("p=1")
		require.Equal(t, "first", g.request(t, "", empty))
		used := map[string]int{}
		for range listedRequests {
			used[g.request(t, "", empty)]++
		}
		require.Zero(t, used["second"], "no request is sealed to a replica that does not verify")
		require.Positive(t, used["first"])
		require.Positive(t, used["third"])
		require.Equal(t, 2, g.verifications["second"], "the replica is verified once, with its retry, and then left out")
		require.Len(t, g.picks, 1, "and the rule's other replicas serve without a new pick")
		require.Equal(t, map[string][]string{"ptskuc(1,-,-,-,-,-)": {"first", "third"}}, held(g.Transport))
	})
}

// A rule keeps at most maxReplicas replicas, the answer's own first.
func TestARuleKeepsABoundedNumberOfReplicas(t *testing.T) {
	g := newRoutedGateway("first")
	ask := g.ask
	g.ask = func(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (selection, error) {
		selected, err := ask(ctx, c, nonce, exclude, verified)
		for i := range 2 * maxReplicas {
			selected.also = append(selected.also, "listed-"+strconv.Itoa(i))
		}
		return selected, err
	}
	require.Equal(t, "first", g.request(t, "", hinted("p=1")))
	kept := held(g.Transport)["ptskuc(1,-,-,-,-,-)"]
	require.Len(t, kept, maxReplicas)
	require.Equal(t, []string{"first", "listed-0"}, kept[:2])
}

// With a caller's catalog the gateway selects nothing and its rules are not
// read: a seal redirect moves the requests with the same value of every
// member.
func TestACatalogHasNoRules(t *testing.T) {
	g := newRulesGateway(t)
	tr := g.client()
	tr.ask = nil
	tr.catalog = staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: []string{"ra"}}})
	g.answers(nil, func(label, _ string) http.Header {
		if label == "ra" {
			return names("rb", "p t s", "rc")
		}
		return nil
	})
	require.Equal(t, "rb", g.get(t, tr, hinted("p=1", "t=2", "s=3", "u=4", "c=5")))
	require.Equal(t, map[string][]string{"ptskuc(1,2,3,-,4,5)": {"rb"}}, held(tr))
	require.Zero(t, g.asked())
}

// Every sealed request for a model carries cache hints, and so does the
// request for a replica before it. A request that the client sets no cache
// secret in has the partition of the client's secret and the size of its
// body, when that is known, and nothing is set in its body. A caller's own
// hints on such a request are kept.
func TestEveryRequestForAModelCarriesCacheHints(t *testing.T) {
	g := newRulesGateway(t)
	g.answers(func(string) http.Header { return names("ra", "") }, nil)
	tr := g.client()
	tr.secret = hintsTestSecret
	partition := tokensOf(t, "/v1/chat/completions", specCacheBody)["p"]
	const embedding = `{"model":"` + sealTestModel + `","input":"hello"}`
	var upload bytes.Buffer
	form := multipart.NewWriter(&upload)
	require.NoError(t, form.WriteField("model", sealTestModel))
	require.NoError(t, form.Close())

	for name, tc := range map[string]struct {
		method, path, contentType string
		body                      io.Reader
		explicit, own             string
		size                      int
		opened                    string
	}{
		"JSON on an endpoint without a cache secret": {method: http.MethodPost, path: "/v1/embeddings", contentType: "application/json", body: strings.NewReader(embedding), size: len(embedding), opened: embedding},
		"an upload that the client reads":            {method: http.MethodPost, path: "/v1/audio/transcriptions", contentType: form.FormDataContentType(), body: bytes.NewReader(upload.Bytes()), size: upload.Len(), opened: upload.String()},
		"an upload that the caller streams":          {method: http.MethodPost, path: "/v1/audio/transcriptions", contentType: form.FormDataContentType(), body: bytes.NewReader(upload.Bytes()), explicit: sealTestModel, size: upload.Len(), opened: upload.String()},
		"a stream of unknown length":                 {method: http.MethodPost, path: "/v1/audio/transcriptions", contentType: form.FormDataContentType(), body: io.MultiReader(bytes.NewReader(upload.Bytes())), explicit: sealTestModel, size: unknownSize, opened: upload.String()},
		"a body that the client does not read":       {method: http.MethodPost, path: "/v1/audio/speech", contentType: "application/octet-stream", body: strings.NewReader("sound"), explicit: sealTestModel, size: len("sound"), opened: "sound"},
		"a request without a body":                   {method: http.MethodGet, path: "/v1/files", explicit: sealTestModel},
		"a caller's own hints":                       {method: http.MethodGet, path: "/v1/files", explicit: sealTestModel, own: hinted("p=mine", "n=7")},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, g.URL+tc.path, tc.body)
			require.NoError(t, err)
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			if tc.explicit != "" {
				req.Header.Set(modelHeader, tc.explicit)
			}
			want := hinted("p=" + partition)
			if tc.size != unknownSize {
				want += hintsSizeMember + strconv.Itoa(tc.size)
			}
			if tc.own != "" {
				req.Header.Set(hintsHeader, tc.own)
				want = tc.own
			}
			g.mu.Lock()
			picks, sealed, opened := len(g.picks), len(g.hinted), len(g.opened)
			g.mu.Unlock()
			_, err = g.send(tr, req)
			require.NoError(t, err)
			g.mu.Lock()
			defer g.mu.Unlock()
			require.Equal(t, []string{want}, g.hinted[sealed:], "the sealed request")
			if len(g.picks) > picks {
				require.Equal(t, []string{want}, g.picks[picks:], "the request for a replica before it")
			}
			if tc.opened != "" {
				require.Equal(t, []string{tc.opened}, g.opened[opened:], "the body is the caller's")
			}
		})
	}
	require.Positive(t, g.asked())
}

// Requests of every kind at once, while the gateway moves some of them and
// states a rule on the responses of others, are all answered.
func TestRulesUnderConcurrentRequests(t *testing.T) {
	const callers, requests = 16, 24
	g := newRulesGateway(t)
	tr := g.client()
	moved := 0
	g.answers(func(hints string) http.Header {
		if !strings.Contains(hints, "c=") {
			return names("ra", "p t s k u c", "rb", "rc")
		}
		return names("ra", "p t s")
	}, func(label, hints string) http.Header {
		// Every fifth request that reaches ra is moved: a conversation gets
		// an exception, and a request without a prompt other replicas.
		if moved++; label != "ra" || moved%5 != 0 {
			return nil
		}
		if strings.Contains(hints, "c=") {
			return names("rb", "p t s k u c")
		}
		return names("rb", "p t s k u c", "rc")
	})
	stated := 0
	g.states(func(label, _ string) http.Header {
		// Every third response states the replicas of its request's rule.
		if stated++; stated%3 != 0 {
			return nil
		}
		return names(label, "p t s k u c", "rb", "rc")
	})
	failures := make(chan error, callers*requests)
	var wg sync.WaitGroup
	for caller := range callers {
		wg.Go(func() {
			for i := range requests {
				hints := hinted("p=1")
				if i%2 == 0 {
					hints = hinted("p=1", "t=2", "s=3", "c="+strconv.Itoa(caller%4))
				}
				req, err := http.NewRequest(http.MethodGet, g.URL+"/v1/files", nil)
				if err == nil {
					req.Header.Set(modelHeader, sealTestModel)
					req.Header.Set(hintsHeader, hints)
					_, err = g.send(tr, req)
				}
				if err != nil {
					failures <- err
				}
			}
		})
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		require.NoError(t, err)
	}
	sealed, redirected := g.attempts()
	require.Equal(t, callers*requests+redirected, sealed, "every request is answered, after one more attempt for each redirect")
}
