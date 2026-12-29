package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/fetch"
	"github.com/tinfoilsh/tinfoil-go/internal/sdkinfo"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

// pickCall is one request for a replica that a routedGateway received, for
// the replica's timestamped document or for its answer to a nonce.
type pickCall struct {
	caller      caller
	exclude     []string
	timestamped bool
}

// routedGateway is a transport of a gateway that picks replicas. A client
// asks for a timestamped document first and with a nonce when that fails,
// and both get the same answer: the nth of answers for the client's nth
// such attempt, and the last for every later one. Each replica verifies
// through a real transport unless it is in broken, and answers a request as
// reply says, or with 204.
type routedGateway struct {
	*Transport
	answers []string
	// noTimestamped is a gateway that has no timestamped documents, and
	// stale the replicas whose timestamped document does not verify.
	noTimestamped bool
	stale         map[string]bool
	// bare, when set, reports whether the gateway answers without a
	// document when it selects label for a request that lists verified.
	bare func(label string, verified []string) bool
	// project, when set, is the project that the gateway names for the
	// model, in place of the repository that sealTestPolicy pins.
	project string
	// slow is how long the gateway takes to answer.
	slow time.Duration

	mu            sync.Mutex
	picks         []pickCall
	attempts      int
	broken        map[string]bool
	verifications map[string]int
	sent          []string
	reply         func(label string) *http.Response
	// listed is what each of picks listed as verified.
	listed [][]string
}

func newRoutedGateway(answers ...string) *routedGateway {
	g := &routedGateway{answers: answers, stale: map[string]bool{}, broken: map[string]bool{}, verifications: map[string]int{}}
	g.Transport = &Transport{
		policy: sealTestPolicy,
		ask: func(_ context.Context, c caller, nonce []byte, exclude, verified []string) (selection, error) {
			time.Sleep(g.slow)
			g.mu.Lock()
			defer g.mu.Unlock()
			g.picks = append(g.picks, pickCall{c, slices.Clone(exclude), nonce == nil})
			g.listed = append(g.listed, slices.Clone(verified))
			if nonce == nil {
				g.attempts++
				if g.noTimestamped {
					return selection{}, errs.Network(errors.New("no timestamped document"))
				}
			}
			label := g.answers[min(g.attempts, len(g.answers))-1]
			entry := CatalogEntry{Repo: "tinfoilsh/test", Hosts: []string{label}}
			if g.project != "" {
				entry = CatalogEntry{Project: g.project, Hosts: []string{label}}
			}
			if g.bare != nil && g.bare(label, verified) {
				return selection{label: label, entry: entry, covers: allHints}, nil
			}
			return selection{label: label, entry: entry, doc: []byte("document"), covers: allHints}, nil
		},
		build: func(r replica) (*verifiedReplicaTransport, error) {
			keyed := transport.WithEHBP(nil, enclave.NewForTest(r.host, func() (*verify.VerificationReport, error) {
				g.mu.Lock()
				defer g.mu.Unlock()
				g.verifications[r.host]++
				if g.broken[r.host] {
					return nil, errs.Attestation(errors.New("replica does not verify"))
				}
				return replicaReport(r.host), nil
			}, nil))
			rt := newReplicaTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				g.mu.Lock()
				defer g.mu.Unlock()
				g.sent = append(g.sent, req.Header.Get(sealHeader))
				if g.reply != nil {
					if resp := g.reply(r.host); resp != nil {
						return resp, nil
					}
				}
				return newResponse(http.StatusNoContent, ""), nil
			}), keyed)
			verifyTimestamped := rt.verifyTimestamped
			rt.verifyTimestamped = func(ctx context.Context, doc []byte) (*verify.VerificationReport, error) {
				g.mu.Lock()
				stale := g.stale[r.host]
				g.mu.Unlock()
				if stale {
					return nil, errs.Attestation(errors.New("document is too old"))
				}
				return verifyTimestamped(ctx, doc)
			}
			return rt, nil
		},
	}
	return g
}

// request sends a request for sealTestModel with the credential and the cache
// hints, and returns the label of the replica that answered it.
func (g *routedGateway) request(t *testing.T, authorization, hints string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
	require.NoError(t, err)
	req.Header.Set(modelHeader, sealTestModel)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	if hints != "" {
		req.Header.Set(hintsHeader, hints)
	}
	resp, err := g.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sent[len(g.sent)-1]
}

// remembered returns the replica that g remembers for a request for
// sealTestModel with the cache hints.
func (g *routedGateway) remembered(hints string) replica {
	c := caller{model: sealTestModel, hints: hints}
	kept, _ := g.rules.entries.load(ruleKeyOf(c.model, allHints, c.values()))
	return kept.replicas[0]
}

// A client remembers the replica that the gateway names for a request by the
// request's model and cache hints, without the size of its body, and asks
// the gateway only for a request that it remembers no replica for.
func TestAClientRemembersTheReplicaOfARequestByItsHints(t *testing.T) {
	const conversation, grown, other = "v=1; p=aa; u=bb; n=100", "v=1; p=aa; u=bb; n=2000", "v=1; p=aa; u=cc; n=100"
	g := newRoutedGateway("first", "second")
	require.Equal(t, "first", g.request(t, "Bearer one", conversation))
	require.Equal(t, []pickCall{{caller{sealTestModel, "Bearer one", conversation}, nil, true}}, g.picks, "the gateway is asked with what it routes a request by, for a timestamped document")
	require.Equal(t, 1, g.verifications["first"], "the replica is verified from the document that came with its label")

	require.Equal(t, "first", g.request(t, "Bearer one", grown), "the same hints with a larger body")
	require.Equal(t, "first", g.request(t, "Bearer two", grown), "whatever the credential")
	require.Len(t, g.picks, 1, "a request that the client remembers a replica for asks the gateway for none")

	require.Equal(t, "second", g.request(t, "Bearer one", other))
	require.Equal(t, caller{sealTestModel, "Bearer one", other}, g.picks[1].caller, "other hints ask the gateway, with the credential and the hints")
	require.Equal(t, "first", g.request(t, "Bearer one", conversation), "and leave the first where it was")

	require.Equal(t, "second", g.request(t, "Bearer one", ""))
	_, err := g.EnsureVerified(context.Background(), sealTestModel)
	require.NoError(t, err)
	require.Equal(t, pickCall{caller: caller{model: sealTestModel, authorization: "Bearer one"}, timestamped: true}, g.picks[2], "a request without hints is remembered by its model alone")
	require.Len(t, g.picks, 3, "as a verification that no request started is")
	require.Equal(t, [][]string{nil, {"first"}, {"first", "second"}}, g.listed, "each request for a replica lists the replicas that the client has verified, which a gateway may ignore")
}

// A seal redirect moves a request to another replica, which the client then
// remembers in the place of the first.
func TestASealRedirectReplacesTheReplicaThatAClientRemembers(t *testing.T) {
	g := newRoutedGateway("first")
	g.reply = func(label string) *http.Response {
		if label == "first" {
			return sealMismatch("second")
		}
		return nil
	}
	require.Equal(t, "second", g.request(t, "Bearer one", "c=moved"))
	require.Equal(t, []string{"first", "second"}, g.sent, "the request is sealed again to the replica that the gateway names")
	require.Equal(t, "second", g.request(t, "Bearer one", "c=moved"))
	require.Equal(t, []string{"first", "second", "second"}, g.sent, "the next request with those hints starts at the replica that they were moved to")
	require.Len(t, g.picks, 1, "which needs no new pick")
	require.Equal(t, "second", g.request(t, "Bearer one", "c=other"))
	require.Equal(t, []string{"first", "second", "second", "first", "second"}, g.sent, "other hints start where the gateway picks")
}

// The client keeps a bounded number of rules, and gives up the one that it
// used least recently for a new one.
func TestTheRulesThatAClientKeepsAreBounded(t *testing.T) {
	g := newRoutedGateway("first")
	hints := func(i int) string { return fmt.Sprintf("c=conversation %d", i) }
	g.request(t, "", hints(0))
	g.request(t, "", hints(1))
	// The rules of as many other conversations as the client keeps.
	kept := []replica{g.remembered(hints(0))}
	for i := 2; i < maxRules; i++ {
		c := caller{model: sealTestModel, hints: hints(i)}
		g.rules.store(ruleKeyOf(c.model, allHints, c.values()), kept, 0)
	}
	g.request(t, "", hints(0))
	require.Len(t, g.picks, 2, "a request that a rule covers asks for no replica")
	g.request(t, "", "c=one more")
	require.Len(t, g.rules.entries.all(), maxRules, "a new rule takes the place of another")
	g.request(t, "", hints(0))
	require.Len(t, g.picks, 3, "the rule used again was kept")
	g.request(t, "", hints(1))
	require.Len(t, g.picks, 4, "and the one used least recently given up")
}

func TestAPickThatFailsVerificationIsLeftOutOfTheNext(t *testing.T) {
	g := newRoutedGateway("bad", "worse", "good")
	g.broken["bad"], g.broken["worse"] = true, true
	require.Equal(t, "good", g.request(t, "Bearer one", ""))
	c := caller{model: sealTestModel, authorization: "Bearer one"}
	require.Equal(t, []pickCall{
		{c, nil, true}, {c, nil, false},
		{c, []string{"bad"}, true}, {c, []string{"bad"}, false},
		{c, []string{"bad", "worse"}, true},
	}, g.picks, "a replica is left out once its answer to a nonce has failed too")
	require.Equal(t, []string{"good"}, g.sent, "nothing is sent to a replica that failed verification")
	require.Equal(t, "good", g.request(t, "Bearer one", "c=other"))
	require.Equal(t, []string{"good"}, g.listed[len(g.listed)-1], "and it is not listed as verified for another request")

	never := newRoutedGateway("bad")
	never.broken["bad"] = true
	req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
	require.NoError(t, err)
	req.Header.Set(modelHeader, sealTestModel)
	_, err = never.RoundTrip(req)
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.Len(t, never.picks, 2*maxPickAttempts, "the gateway is asked a bounded number of times, each time for both kinds of document")
	require.Empty(t, never.sent)
}

func TestAPickFallsBackToANonce(t *testing.T) {
	c := caller{sealTestModel, "Bearer one", "c=hints"}
	both := []pickCall{{c, nil, true}, {c, nil, false}}

	old := newRoutedGateway("first")
	old.noTimestamped = true
	require.Equal(t, "first", old.request(t, "Bearer one", "c=hints"))
	require.Equal(t, both, old.picks, "a gateway without timestamped documents is asked with a nonce")
	require.Equal(t, 1, old.verifications["first"])

	g := newRoutedGateway("first")
	g.stale["first"] = true
	require.Equal(t, "first", g.request(t, "Bearer one", "c=hints"))
	require.Equal(t, both, g.picks, "a replica whose timestamped document fails is asked to answer a nonce, and is not left out")
	require.Equal(t, 1, g.verifications["first"], "the replica is verified once, by its answer to the nonce")
}

// listedAsVerified is the answer of a gateway that knows the list of
// verified replicas: none of the document of a replica that the request
// lists.
func listedAsVerified(label string, verified []string) bool {
	return slices.Contains(verified, label)
}

// A gateway that selects, for another request for a model, a replica that
// the request lists as verified answers 204 with the replica's label and no
// document. The client takes the replica for the request without one. The
// request for a replica carries the cache hints and the SDK's name and
// version.
func TestAnotherRequestIsGivenAVerifiedReplicaWithoutItsDocument(t *testing.T) {
	var mu sync.Mutex
	var asked, hints, sdk []string
	documents := 0
	server := testutil.NewTLSServer(t, func(*tls.Config) {}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked, hints = append(asked, r.URL.RequestURI()), append(hints, r.Header.Get(hintsHeader))
		sdk = append(sdk, r.Header.Get("Tinfoil-SDK")+" "+r.Header.Get("Tinfoil-SDK-Version"))
		w.Header().Set(sealHeader, "first")
		w.Header().Set(repoHeader, "tinfoilsh/test")
		if listedAsVerified("first", strings.Split(r.URL.Query().Get("verified"), ",")) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		documents++
		_, _ = io.WriteString(w, "document")
	}))
	testutil.TrustInDefaultTransport(t, server.Roots())
	g := newRoutedGateway()
	g.ask = func(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (selection, error) {
		return fetchReplica(ctx, server.URL, c, nonce, exclude, verified)
	}

	require.Equal(t, "first", g.request(t, "Bearer one", "c=one; n=1"))
	require.Equal(t, "first", g.request(t, "Bearer two", "c=another; n=2"), "the request is sealed to the replica")
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"/replica-attestation/timestamped", "/replica-attestation/timestamped?verified=first"}, asked, "the second request lists the replica that the first one verified")
	require.Equal(t, []string{"c=one; n=1", "c=another; n=2"}, hints, "each with its cache hints")
	identity := sdkinfo.Name + " " + sdkinfo.Version()
	require.Equal(t, []string{identity, identity}, sdk)
	require.Equal(t, 1, documents, "the gateway sends no document for the second request")
	require.Equal(t, 1, g.verifications["first"], "and nothing is verified for it")
	require.Equal(t, replica{host: "first", ref: "tinfoilsh/test", model: sealTestModel}, g.remembered("c=another"), "the client remembers the replica for the request")
}

// A gateway that picks a replica and has no timestamped document of it
// answers with an error status and the replica's label. That is no refusal
// of the pick: the client asks with a nonce, and uses the replica of that
// answer.
func TestAReplicaNamedWithoutATimestampedDocumentIsAskedWithANonce(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	server := testutil.NewTLSServer(t, func(*tls.Config) {}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, r.URL.Path)
		w.Header().Set(sealHeader, "first")
		w.Header().Set(repoHeader, "tinfoilsh/test")
		if r.URL.Path == "/"+timestampedReplicaAttestationPath {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, "document")
	}))
	testutil.TrustInDefaultTransport(t, server.Roots())
	g := newRoutedGateway()
	g.ask = func(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (selection, error) {
		return fetchReplica(ctx, server.URL, c, nonce, exclude, verified)
	}

	req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
	require.NoError(t, err)
	req.Header.Set(modelHeader, sealTestModel)
	resp, err := g.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"/" + timestampedReplicaAttestationPath, "/" + replicaAttestationPath}, asked)
	require.Equal(t, []string{"first"}, g.sent, "the request is sealed to the replica of the answer to the nonce")
	require.Equal(t, 1, g.verifications["first"])
}

// An answer without a document selects a replica only when the request
// listed it and the client holds a valid verification of it under the policy
// resolved from the answer. Otherwise the gateway is asked again without the
// list, and the document of that answer is verified.
func TestAnAnswerWithoutADocumentThatSelectsNothingIsAskedAgain(t *testing.T) {
	askedAgain := [][]string{nil, {"first"}, nil}

	t.Run("a label that the request did not list", func(t *testing.T) {
		g := newRoutedGateway("first", "other")
		require.Equal(t, "first", g.request(t, "Bearer one", ""))
		g.bare = func(_ string, verified []string) bool { return len(verified) > 0 }
		require.Equal(t, "other", g.request(t, "Bearer one", "c=another"))
		require.Equal(t, askedAgain, g.listed)
		require.Equal(t, 1, g.verifications["other"], "the replica is verified from the document of the second answer")
	})

	t.Run("a verification that has expired", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := newRoutedGateway("first")
			g.bare = listedAsVerified
			require.Equal(t, "first", g.request(t, "Bearer one", ""))
			g.slow = 2 * time.Hour
			require.Equal(t, "first", g.request(t, "Bearer one", "c=another"))
			require.Equal(t, askedAgain, g.listed, "the verification was valid when the request listed it, and no longer when the answer came")
			require.Equal(t, 2, g.verifications["first"], "the replica is verified again from the document of the second answer")
		})
	})

	t.Run("a verification made under another reference", func(t *testing.T) {
		g := newRoutedGateway("first")
		g.policy, g.bare, g.project = gatewayPolicy{}, listedAsVerified, "tinfoil-inference/earlier"
		require.Equal(t, "first", g.request(t, "Bearer one", ""))
		g.mu.Lock()
		g.project = "tinfoil-inference/later"
		g.mu.Unlock()
		require.Equal(t, "first", g.request(t, "Bearer one", "c=another"))
		require.Equal(t, askedAgain, g.listed)
		require.Equal(t, 2, g.verifications["first"], "the replica is verified under the reference of the second answer")
		require.Equal(t, replica{host: "first", ref: "tinfoil-inference/later", model: sealTestModel}, g.remembered("c=another"))
	})

	t.Run("only once for a request", func(t *testing.T) {
		g := newRoutedGateway("first", "bad")
		require.Equal(t, "first", g.request(t, "Bearer one", ""))
		g.broken["bad"] = true
		g.bare = func(string, []string) bool { return true }
		req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
		require.NoError(t, err)
		req.Header.Set(modelHeader, sealTestModel)
		req.Header.Set(hintsHeader, "c=another")
		_, err = g.RoundTrip(req)
		require.ErrorIs(t, err, errs.ErrAttestation)
		require.Len(t, g.picks, 2+2*maxPickAttempts, "the answers without a document that follow are answers like any other, of which a request takes a bounded number")
		require.Equal(t, []string{"first"}, g.listed[1])
		for _, listed := range g.listed[2:] {
			require.Nil(t, listed, "the request lists no replica again")
		}
	})
}

// The list names the model's verified replicas from the one used most
// recently, and stops at maxVerifiedLabels of them.
func TestTheVerifiedListIsOrderedAndCapped(t *testing.T) {
	labels := make([]string, maxVerifiedLabels+2)
	for i := range labels {
		labels[i] = fmt.Sprintf("r%d", i)
	}
	g := newRoutedGateway(labels...)
	for i, label := range labels {
		require.Equal(t, label, g.request(t, "", fmt.Sprintf("c=conversation %d", i)))
	}
	require.Equal(t, "r0", g.request(t, "", "c=conversation 0"), "the first request's replica is used again")
	want := []string{"r0"}
	for i := len(labels) - 1; len(want) < maxVerifiedLabels; i-- {
		want = append(want, labels[i])
	}

	g.mu.Lock()
	g.answers, g.attempts = []string{"r1"}, 0
	g.bare = func(_ string, verified []string) bool { return len(verified) > 0 }
	g.mu.Unlock()
	require.Equal(t, "r1", g.request(t, "", "c=another conversation"))
	asks := len(g.listed)
	require.Equal(t, want, g.listed[asks-2])
	require.Nil(t, g.listed[asks-1], "a verified replica that the list had no room for is not taken without a document: the gateway is asked again")
	require.Equal(t, 1, g.verifications["r1"], "its verification still holds, so the document of the second answer is not verified")
}

// A replica that failed verification for a request is left out of the
// request's next answers, and of its list, though the client holds a
// verification of the replica's label under another reference.
func TestAnExcludedReplicaIsNotListedAsVerified(t *testing.T) {
	g := newRoutedGateway("shared")
	g.policy, g.project = gatewayPolicy{}, "tinfoil-inference/earlier"
	require.Equal(t, "shared", g.request(t, "Bearer one", ""))

	g.mu.Lock()
	g.project, g.broken["shared"] = "tinfoil-inference/later", true
	g.answers, g.attempts = []string{"shared", "good"}, 0
	g.mu.Unlock()
	require.Equal(t, "good", g.request(t, "Bearer one", "c=another"))
	require.Equal(t, [][]string{nil, {"shared"}, {"shared"}, nil}, g.listed, "the request with a nonce lists what the one before it listed, and the one after the failure leaves the replica out")
	require.Equal(t, []string{"shared"}, g.picks[3].exclude)
}

func TestARememberedReplicaThatNoLongerVerifiesIsReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newRoutedGateway("first", "second")
		require.Equal(t, "first", g.request(t, "Bearer one", "c=hints"))
		g.mu.Lock()
		g.broken["first"] = true
		g.mu.Unlock()
		require.Equal(t, "first", g.request(t, "Bearer one", "c=hints"), "a verification that is still valid is not made again")

		time.Sleep(2 * time.Hour)
		g.mu.Lock()
		g.broken["second"] = true
		g.mu.Unlock()
		req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
		require.NoError(t, err)
		req.Header.Set(modelHeader, sealTestModel)
		req.Header.Set(hintsHeader, "c=hints")
		_, err = g.RoundTrip(req)
		require.ErrorIs(t, err, errs.ErrAttestation, "neither the replica that the client remembers nor the one that the gateway names verifies")
		tried, picks := g.verifications["first"], len(g.picks)

		g.mu.Lock()
		g.broken["second"] = false
		g.mu.Unlock()
		require.Equal(t, "second", g.request(t, "Bearer one", "c=hints"), "a replica whose verification ran out and fails is forgotten for a new pick")
		require.Equal(t, tried, g.verifications["first"], "and is not tried again")
		require.Equal(t, "second", g.request(t, "Bearer one", "c=hints"))
		require.Len(t, g.picks, picks+1, "the replica that takes its place is remembered")
	})
}

func TestReverifyMovesOnFromAReplicaThatLosesItsVerification(t *testing.T) {
	g := newRoutedGateway("first", "second")
	report, err := g.EnsureVerified(context.Background(), sealTestModel)
	require.NoError(t, err)
	require.Equal(t, "first", report.VerifiedFacts.CodeTag())

	g.mu.Lock()
	g.broken["first"] = true
	g.mu.Unlock()
	report, err = g.Reverify(context.Background(), sealTestModel)
	require.NoError(t, err, "a replica whose verification an attestation failure discards is given up for another")
	require.Equal(t, "second", report.VerifiedFacts.CodeTag())
	require.Len(t, g.picks, 2, "the gateway is asked for the other replica")
	require.Equal(t, 3, g.verifications["first"], "the replica that lost its verification is not verified once more: one verification, and one that failed after its retry")

	g.mu.Lock()
	g.broken["second"] = true
	g.answers = []string{"second"}
	g.mu.Unlock()
	_, err = g.Reverify(context.Background(), sealTestModel)
	require.ErrorIs(t, err, errs.ErrAttestation, "with no replica that verifies the failure is the outcome")
}

func TestARequestForTheModelListGoesToTheGatewayAsItIs(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	var listed []*http.Request
	http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		listed = append(listed, req)
		return newResponse(http.StatusOK, `{"object":"list","data":[]}`), nil
	})
	g := newRoutedGateway("first")
	for _, target := range []string{"https://gateway.example/v1/models", "https://gateway.example/mount/openai/v1/models?limit=2"} {
		req, err := http.NewRequest(http.MethodGet, target, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer one")
		resp, err := g.RoundTrip(req)
		require.NoError(t, err, target)
		resp.Body.Close()
		sent := listed[len(listed)-1]
		require.Equal(t, target, sent.URL.String())
		require.Equal(t, "Bearer one", sent.Header.Get("Authorization"))
		require.Equal(t, []string{sdkinfo.Name, sdkinfo.Version()}, []string{sent.Header.Get("Tinfoil-SDK"), sent.Header.Get("Tinfoil-SDK-Version")}, "the gateway is told the SDK's name and version")
		require.Empty(t, req.Header.Values("Tinfoil-SDK"), "which the caller's request is not given")
		require.Empty(t, sent.Header.Values(sealHeader), "nothing is sealed, so no replica is named")
	}
	require.Len(t, listed, 2)
	require.Empty(t, g.picks, "the gateway is asked for no replica")

	for _, other := range []struct{ method, target string }{
		{http.MethodGet, "https://gateway.example/v1/models/some-model"},
		{http.MethodGet, "https://gateway.example/v1/modelsets"},
		{http.MethodPost, "https://gateway.example/v1/models"},
	} {
		req, err := http.NewRequest(other.method, other.target, nil)
		require.NoError(t, err)
		req.Header.Set(modelHeader, sealTestModel)
		resp, err := g.RoundTrip(req)
		require.NoError(t, err, other.target)
		resp.Body.Close()
	}
	require.Len(t, listed, 2, "any other request goes to a replica")
	require.Equal(t, []string{"first", "first", "first"}, g.sent)

	req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/models", strings.NewReader(`{"input":"private"}`))
	require.NoError(t, err)
	req.Header.Set(modelHeader, sealTestModel)
	resp, err := g.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Len(t, listed, 2, "a body is never sent to the gateway as it is")
	require.Len(t, g.sent, 4, "a request for the model list that carries a body goes to a replica")
}

func TestFetchReplicaAsksTheGatewayAndReadsItsAnswer(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	nonce := []byte(strings.Repeat("n", 32))
	c := caller{model: "m", authorization: "Bearer key"}
	hinted := caller{model: "m", authorization: "Bearer key", hints: "hints"}
	var asked *http.Request
	answer := func() *http.Response {
		resp := newResponse(http.StatusOK, "document")
		resp.Header.Set(sealHeader, "0123456789abcdef0123456789abcdef")
		resp.Header.Set(projectHeader, "tinfoil-inference/m")
		return resp
	}
	http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		asked = req
		return answer(), nil
	})

	selected, err := fetchReplica(context.Background(), "https://gateway.example/mount", hinted, nonce, []string{"a", "b"}, nil)
	require.NoError(t, err)
	label, entry, doc := selected.label, selected.entry, selected.doc
	require.Equal(t, "https://gateway.example/mount/replica-attestation?nonce="+hex.EncodeToString(nonce)+"&exclude=a,b", asked.URL.String())
	require.Equal(t, []string{"m", "Bearer key", "hints"}, []string{asked.Header.Get(modelHeader), asked.Header.Get("Authorization"), asked.Header.Get(hintsHeader)})
	require.Equal(t, "0123456789abcdef0123456789abcdef", label)
	require.Equal(t, CatalogEntry{Project: "tinfoil-inference/m", Hosts: []string{label}}, entry)
	require.Equal(t, "document", string(doc))

	_, err = fetchReplica(context.Background(), "https://gateway.example", caller{model: "m"}, nonce, nil, nil)
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/replica-attestation?nonce="+hex.EncodeToString(nonce), asked.URL.String())
	require.Empty(t, asked.Header.Values("Authorization"), "no credential is invented for a caller without one")
	require.Empty(t, asked.Header.Values(hintsHeader))

	selected, err = fetchReplica(context.Background(), "https://gateway.example/mount", hinted, nil, []string{"a", "b"}, nil)
	require.NoError(t, err)
	label, doc = selected.label, selected.doc
	require.Equal(t, "https://gateway.example/mount/replica-attestation/timestamped?exclude=a,b", asked.URL.String(), "without a nonce the timestamped document is asked for")
	require.Equal(t, []string{"m", "Bearer key", "hints"}, []string{asked.Header.Get(modelHeader), asked.Header.Get("Authorization"), asked.Header.Get(hintsHeader)})
	require.Equal(t, []string{"0123456789abcdef0123456789abcdef", "document"}, []string{label, string(doc)})
	_, err = fetchReplica(context.Background(), "https://gateway.example", caller{model: "m"}, nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/replica-attestation/timestamped", asked.URL.String())

	_, err = fetchReplica(context.Background(), "https://gateway.example", c, nonce, []string{"a"}, []string{"b", "c:8443"})
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/replica-attestation?nonce="+hex.EncodeToString(nonce)+"&exclude=a&verified=b,c%3A8443", asked.URL.String(), "the replicas that the client has verified are listed as the excluded ones are")
	_, err = fetchReplica(context.Background(), "https://gateway.example", c, nil, nil, []string{"b"})
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/replica-attestation/timestamped?verified=b", asked.URL.String())
	for status, without := range map[int]bool{http.StatusNoContent: true, http.StatusOK: false} {
		answer = func() *http.Response {
			resp := newResponse(status, "")
			resp.Header.Set(sealHeader, "b")
			resp.Header.Set(repoHeader, "tinfoilsh/m")
			return resp
		}
		selected, err = fetchReplica(context.Background(), "https://gateway.example", c, nonce, nil, []string{"b"})
		require.NoError(t, err)
		label, entry, doc = selected.label, selected.entry, selected.doc
		require.Equal(t, CatalogEntry{Repo: "tinfoilsh/m", Hosts: []string{"b"}}, entry, "an answer without a document names the replica and what to verify it against as any other")
		require.Equal(t, "b", label)
		require.Equal(t, without, doc == nil, "only a 204 is an answer without a document: an empty document is one that fails verification")
	}

	for name, change := range map[string]func(*http.Response){
		"no label":         func(resp *http.Response) { resp.Header.Del(sealHeader) },
		"two labels":       func(resp *http.Response) { resp.Header.Add(sealHeader, "another") },
		"an invalid label": func(resp *http.Response) { resp.Header.Set(sealHeader, "a/b") },
		"an error status":  func(resp *http.Response) { resp.StatusCode = http.StatusServiceUnavailable },
	} {
		answer = func() *http.Response {
			resp := newResponse(http.StatusOK, "document")
			resp.Header.Set(sealHeader, "label")
			change(resp)
			return resp
		}
		_, err = fetchReplica(context.Background(), "https://gateway.example", c, nonce, nil, nil)
		require.ErrorIs(t, err, errs.ErrNetwork, name)
	}
	answer = func() *http.Response { return newResponse(http.StatusNotFound, "") }
	_, err = fetchReplica(context.Background(), "https://gateway.example", c, nonce, nil, nil)
	require.ErrorIs(t, err, errs.ErrConfiguration, "a model that the gateway does not serve is the caller's to fix")
	_, err = fetchReplica(context.Background(), "https://gateway.example", c, nonce[:8], nil, nil)
	require.ErrorIs(t, err, errs.ErrConfiguration)

	answer = func() *http.Response {
		resp := newResponse(http.StatusServiceUnavailable, "no healthy replicas")
		resp.Header.Set("Retry-After", "7")
		return resp
	}
	var refused *refusal
	_, err = fetchReplica(context.Background(), "https://gateway.example", c, nonce, nil, nil)
	require.ErrorIs(t, err, errs.ErrNetwork)
	require.ErrorAs(t, err, &refused, "an error answer to a request with a nonce comes with its error")
	require.Equal(t, []string{"7", "no healthy replicas"}, []string{refused.answer.Header.Get("Retry-After"), string(refused.answer.Body)})
	_, err = fetchReplica(context.Background(), "https://gateway.example", c, nil, nil, nil)
	require.ErrorIs(t, err, errs.ErrNetwork)
	require.ErrorAs(t, err, new(*refusal), "an error answer to a request for a timestamped document that names no replica is the gateway's refusal of the pick")

	picked := answer
	answer = func() *http.Response {
		resp := picked()
		resp.Header.Set(sealHeader, "label")
		return resp
	}
	_, err = fetchReplica(context.Background(), "https://gateway.example", c, nil, nil, nil)
	require.ErrorIs(t, err, errs.ErrNetwork)
	require.False(t, errors.As(err, new(*refusal)), "one that names a replica is only a failure of that request")
	_, err = fetchReplica(context.Background(), "https://gateway.example", c, nonce, nil, nil)
	require.ErrorAs(t, err, new(*refusal), "which any error answer to a request with a nonce ends")
}

// The request for a replica carries the caller's credential, so a redirect of
// it is not followed, to another origin or to the gateway's own.
func TestFetchReplicaFollowsNoRedirect(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for _, kind := range []struct {
		asked string
		nonce []byte
	}{
		{"https://gateway.example/replica-attestation", []byte(strings.Repeat("n", document.NonceSize))},
		{"https://gateway.example/replica-attestation/timestamped", nil},
	} {
		for _, location := range []string{"https://elsewhere.example/replica-attestation", "https://gateway.example/elsewhere", "/elsewhere"} {
			var sent []string
			http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				target := *req.URL
				target.RawQuery = ""
				sent = append(sent, target.String())
				if target.String() == kind.asked {
					resp := newResponse(http.StatusFound, "")
					resp.Header.Set("Location", location)
					return resp, nil
				}
				resp := newResponse(http.StatusOK, "document")
				resp.Header.Set(sealHeader, "label")
				return resp, nil
			})
			_, err := fetchReplica(context.Background(), "https://gateway.example", caller{model: "m", authorization: "Bearer key", hints: "hints"}, kind.nonce, nil, nil)
			require.ErrorIs(t, err, errs.ErrNetwork, "%s to %s", kind.asked, location)
			require.Equal(t, []string{kind.asked}, sent, "nothing is sent to %s", location)
		}
	}
}

// pickGateway is an HTTPS gateway that answers requests for a replica, and
// counts the connections that it accepts and the paths that it is asked for.
type pickGateway struct {
	*httptest.Server
	connections atomic.Int32

	mu    sync.Mutex
	asked []string
}

// newPickGateway starts a gateway that answers with answer, over HTTP/2 when
// http2 is set, and that the default transport trusts until the test ends.
// Every httptest server presents the same certificate, so the default
// transport then trusts each of them.
func newPickGateway(t *testing.T, http2 bool, answer http.HandlerFunc) *pickGateway {
	t.Helper()
	p := &pickGateway{}
	p.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.asked = append(p.asked, r.URL.Path)
		p.mu.Unlock()
		answer(w, r)
	}))
	p.EnableHTTP2 = http2
	p.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			p.connections.Add(1)
		}
	}
	p.StartTLS()
	t.Cleanup(p.Close)
	roots := x509.NewCertPool()
	roots.AddCert(p.Certificate())
	testutil.TrustInDefaultTransport(t, roots)
	return p
}

// client returns a client that asks p for its replicas.
func (p *pickGateway) client() *routedGateway {
	g := newRoutedGateway()
	g.ask = func(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (selection, error) {
		return fetchReplica(ctx, p.URL, c, nonce, exclude, verified)
	}
	return g
}

// paths returns the paths that p was asked for, in order.
func (p *pickGateway) paths() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.asked)
}

// A request for a replica goes over a connection to the gateway that the
// default transport holds, as a client's sealed requests do, and opens none
// of its own.
func TestARequestForAReplicaOpensNoConnectionOfItsOwn(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		http2    bool
	}{{"HTTP/1.1", false}, {"HTTP/2.0", true}} {
		t.Run(tc.protocol, func(t *testing.T) {
			gateway := newPickGateway(t, tc.http2, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(sealHeader, "first")
				w.Header().Set(repoHeader, "tinfoilsh/test")
				_, _ = io.WriteString(w, r.Proto)
			})
			g := gateway.client()

			// A request over the default transport, which is what carries a
			// client's sealed requests to the gateway.
			resp, err := http.Get(gateway.URL + "/v1/models")
			require.NoError(t, err)
			protocol, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			require.NoError(t, err)
			require.Equal(t, tc.protocol, string(protocol))

			for _, hints := range []string{"c=one; n=1", "c=another; n=1", "c=a third; n=1"} {
				require.Equal(t, "first", g.request(t, "Bearer one", hints))
			}
			timestamped := "/" + timestampedReplicaAttestationPath
			require.Equal(t, []string{"/v1/models", timestamped, timestamped, timestamped}, gateway.paths(), "each request asks the gateway for its replica")
			require.Equal(t, int32(1), gateway.connections.Load(), "over the connection that the gateway's other requests use")
		})
	}
}

// A redirect of a request for a replica is refused on a shared connection
// too: nothing is asked of its target, on the gateway or on another origin,
// and nothing is sealed.
func TestARedirectedRequestForAReplicaReachesNoOtherTarget(t *testing.T) {
	replica := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(sealHeader, "first")
		w.Header().Set(repoHeader, "tinfoilsh/test")
		_, _ = io.WriteString(w, "document")
	}
	elsewhere := newPickGateway(t, true, replica)
	for _, location := range []string{"/elsewhere", elsewhere.URL + "/elsewhere"} {
		gateway := newPickGateway(t, true, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/elsewhere" {
				replica(w, r)
				return
			}
			w.Header().Set("Location", location)
			w.WriteHeader(http.StatusFound)
		})
		g := gateway.client()

		req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
		require.NoError(t, err)
		req.Header.Set(modelHeader, sealTestModel)
		req.Header.Set("Authorization", "Bearer key")
		_, err = g.RoundTrip(req)
		require.ErrorIs(t, err, errs.ErrNetwork, location)
		require.Equal(t, []string{"/" + timestampedReplicaAttestationPath, "/" + replicaAttestationPath}, gateway.paths(), "nothing follows the redirect to %s", location)
		require.Empty(t, elsewhere.paths(), location)
		require.Empty(t, g.sent, location)
		require.Equal(t, int32(1), gateway.connections.Load(), "both requests for a replica went over one connection")
	}
}

// The size bound of an attestation document holds on a shared connection: an
// answer above it fails the request, nothing is sealed, and the connection
// serves the request that comes next.
func TestAnOversizedAnswerToARequestForAReplicaIsRefused(t *testing.T) {
	var oversized atomic.Bool
	oversized.Store(true)
	chunk := make([]byte, 1<<20)
	gateway := newPickGateway(t, true, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(sealHeader, "first")
		w.Header().Set(repoHeader, "tinfoilsh/test")
		switch {
		case !oversized.Load():
			_, _ = io.WriteString(w, "document")
		case r.URL.Path == "/"+timestampedReplicaAttestationPath:
			// No timestamped document: the client asks with a nonce.
			w.WriteHeader(http.StatusBadGateway)
		default:
			for written := 0; written <= fetch.MaxDocumentBytes; written += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}
	})
	g := gateway.client()

	req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
	require.NoError(t, err)
	req.Header.Set(modelHeader, sealTestModel)
	_, err = g.RoundTrip(req)
	require.ErrorIs(t, err, errs.ErrNetwork)
	require.ErrorContains(t, err, fmt.Sprintf("exceeds %d bytes", fetch.MaxDocumentBytes))
	require.Empty(t, g.sent, "nothing is sealed to the replica of an answer that is too large")

	oversized.Store(false)
	require.Equal(t, "first", g.request(t, "", "after; n=1"))
	require.Equal(t, int32(1), gateway.connections.Load(), "the connection that carried the oversized answer serves the next request")
}

// A gateway client sends every request to its gateway over the connections
// that the default transport holds: the request for the model list, and the
// fetch of a replica's attestation through the gateway's relay route when
// the client verifies the replica again, with the retry of that fetch.
func TestAVerificationThroughTheGatewaysRelayOpensNoConnection(t *testing.T) {
	gateway := newPickGateway(t, true, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "{}")
	})
	tr, err := NewTransport(Config{
		BaseURL: gateway.URL,
		Catalog: func() Catalog {
			return Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: []string{"replica.example"}}}
		},
		ModelPins: map[string]ModelPin{sealTestModel: {Repo: "tinfoilsh/test"}},
	})
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet, gateway.URL+"/v1/models", nil)
	require.NoError(t, err)
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	require.NoError(t, err)

	_, err = tr.Reverify(t.Context(), sealTestModel)
	require.ErrorIs(t, err, errs.ErrAttestation, "the gateway relays nothing that verifies")
	const relayed = "/.well-known/tinfoil-attestation"
	require.Equal(t, []string{"/v1/models", relayed, relayed}, gateway.paths(), "the model list, then the replica's attestation and the retry of its fetch")
	require.Equal(t, int32(1), gateway.connections.Load(), "all over one connection to the gateway")
}
