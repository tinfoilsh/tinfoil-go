package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

// pickCall is one request for a replica that a routedGateway received, for
// the replica's timestamped document or for its answer to a nonce.
type pickCall struct {
	caller      caller
	prefix      string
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
		routes: &routes{pick: func(_ context.Context, c caller, prefix string, nonce []byte, exclude, verified []string) (string, CatalogEntry, []byte, error) {
			time.Sleep(g.slow)
			g.mu.Lock()
			defer g.mu.Unlock()
			g.picks = append(g.picks, pickCall{c, prefix, slices.Clone(exclude), nonce == nil})
			g.listed = append(g.listed, slices.Clone(verified))
			if nonce == nil {
				g.attempts++
				if g.noTimestamped {
					return "", CatalogEntry{}, nil, errs.Network(errors.New("no timestamped document"))
				}
			}
			label := g.answers[min(g.attempts, len(g.answers))-1]
			entry := CatalogEntry{Repo: "tinfoilsh/test", Hosts: []string{label}}
			if g.project != "" {
				entry = CatalogEntry{Project: g.project, Hosts: []string{label}}
			}
			if g.bare != nil && g.bare(label, verified) {
				return label, entry, nil, nil
			}
			return label, entry, []byte("document"), nil
		}},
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
// prefix, and returns the label of the replica that answered it.
func (g *routedGateway) request(t *testing.T, authorization, prefix string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
	require.NoError(t, err)
	req.Header.Set(modelHeader, sealTestModel)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	if prefix != "" {
		req.Header.Set(cachePrefixHeader, prefix)
	}
	resp, err := g.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sent[len(g.sent)-1]
}

func TestAGatewayThatPicksNamesAClientsFirstReplica(t *testing.T) {
	g := newRoutedGateway("first")
	require.Equal(t, "first", g.request(t, "Bearer one", "prefix"))
	require.Equal(t, []pickCall{{caller{sealTestModel, "Bearer one"}, "prefix", nil, true}}, g.picks, "the gateway is asked with what it routes a request by, for a timestamped document")
	require.Equal(t, 1, g.verifications["first"], "the replica is verified from the document that came with its label")

	require.Equal(t, "first", g.request(t, "Bearer one", "prefix"))
	require.Equal(t, "first", g.request(t, "Bearer one", "another prefix"))
	require.Equal(t, "first", g.request(t, "Bearer one", ""))
	require.Len(t, g.picks, 1, "a caller with a replica asks for no other")

	require.Equal(t, "first", g.request(t, "Bearer two", "prefix"))
	require.Equal(t, caller{sealTestModel, "Bearer two"}, g.picks[1].caller, "each credential is given its own replicas")
	require.Equal(t, 1, g.verifications["first"], "a replica that already verified is not verified again for another caller")

	_, err := g.EnsureVerified(context.Background(), sealTestModel)
	require.NoError(t, err)
	require.Equal(t, pickCall{caller: caller{model: sealTestModel}, timestamped: true}, g.picks[2], "without a request there is no credential and no prefix to ask with")
	require.Equal(t, [][]string{nil, {"first"}, {"first"}}, g.listed, "a first caller lists no replica as verified, and the next ones the replica that it verified, which a gateway may ignore")
}

func TestAClientKeepsTheReplicasAGatewayMovesItTo(t *testing.T) {
	g := newRoutedGateway("first")
	g.reply = func(label string) *http.Response {
		if label == "first" {
			return sealMismatch("second")
		}
		return nil
	}
	require.Equal(t, "second", g.request(t, "Bearer one", "moved"))
	require.Equal(t, []string{"first", "second"}, g.sent, "the request is sealed again to the replica that the gateway names")

	g.reply = nil
	require.Equal(t, "second", g.request(t, "Bearer one", "moved"), "a prefix stays on the replica it was moved to")
	for _, prefix := range []string{"p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"} {
		require.Equal(t, rank([]string{"first", "second"}, prefix, "")[0], g.request(t, "Bearer one", prefix), "another prefix goes to its own first of the replicas known")
	}
	require.Len(t, g.picks, 1, "replicas learnt from the gateway's answers need no new pick")
}

func TestAPickThatFailsVerificationIsLeftOutOfTheNext(t *testing.T) {
	g := newRoutedGateway("bad", "worse", "good")
	g.broken["bad"], g.broken["worse"] = true, true
	require.Equal(t, "good", g.request(t, "Bearer one", ""))
	c := caller{sealTestModel, "Bearer one"}
	require.Equal(t, []pickCall{
		{c, "", nil, true}, {c, "", nil, false},
		{c, "", []string{"bad"}, true}, {c, "", []string{"bad"}, false},
		{c, "", []string{"bad", "worse"}, true},
	}, g.picks, "a replica is left out once its answer to a nonce has failed too")
	require.Equal(t, []string{"good"}, g.sent, "nothing is sent to a replica that failed verification")
	require.Equal(t, "good", g.request(t, "Bearer two", ""))
	require.Equal(t, []string{"good"}, g.listed[len(g.listed)-1], "and it is not listed as verified for another caller")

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
	c := caller{sealTestModel, "Bearer one"}
	both := []pickCall{{c, "prefix", nil, true}, {c, "prefix", nil, false}}

	old := newRoutedGateway("first")
	old.noTimestamped = true
	require.Equal(t, "first", old.request(t, "Bearer one", "prefix"))
	require.Equal(t, both, old.picks, "a gateway without timestamped documents is asked with a nonce")
	require.Equal(t, 1, old.verifications["first"])

	g := newRoutedGateway("first")
	g.stale["first"] = true
	require.Equal(t, "first", g.request(t, "Bearer one", "prefix"))
	require.Equal(t, both, g.picks, "a replica whose timestamped document fails is asked to answer a nonce, and is not left out")
	require.Equal(t, 1, g.verifications["first"], "the replica is verified once, by its answer to the nonce")
}

// listedAsVerified is the answer of a gateway that knows the list of
// verified replicas: none of the document of a replica that the request
// lists.
func listedAsVerified(label string, verified []string) bool {
	return slices.Contains(verified, label)
}

// A gateway that selects, for a second caller of a model, a replica that the
// request lists as verified answers 204 with the replica's label and no
// document. The client takes the replica for the caller without one.
func TestASecondCallerIsGivenAVerifiedReplicaWithoutItsDocument(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	documents := 0
	server := testutil.NewTLSServer(t, func(*tls.Config) {}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, r.URL.RequestURI())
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
	g.routes = newRoutes(server.URL)

	require.Equal(t, "first", g.request(t, "Bearer one", ""))
	require.Equal(t, "first", g.request(t, "Bearer two", ""), "the request is sealed to the replica")
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"/replica-attestation/timestamped", "/replica-attestation/timestamped?verified=first"}, asked, "the second caller's request lists the replica that the first one verified")
	require.Equal(t, 1, documents, "the gateway sends no document to the second caller")
	require.Equal(t, 1, g.verifications["first"], "and nothing is verified for it")
	two := caller{sealTestModel, "Bearer two"}
	require.Equal(t, []replica{{host: "first", ref: "tinfoilsh/test", model: sealTestModel}}, g.routes.of(two), "the replica joins the caller's replicas")
}

// An answer without a document selects a replica only when the request
// listed it and the client holds a valid verification of it under the policy
// resolved from the answer. Otherwise the gateway is asked again without the
// list, and the document of that answer is verified.
func TestAnAnswerWithoutADocumentThatSelectsNothingIsAskedAgain(t *testing.T) {
	two := caller{sealTestModel, "Bearer two"}
	askedAgain := [][]string{nil, {"first"}, nil}

	t.Run("a label that the request did not list", func(t *testing.T) {
		g := newRoutedGateway("first", "other")
		require.Equal(t, "first", g.request(t, "Bearer one", ""))
		g.bare = func(_ string, verified []string) bool { return len(verified) > 0 }
		require.Equal(t, "other", g.request(t, "Bearer two", ""))
		require.Equal(t, askedAgain, g.listed)
		require.Equal(t, 1, g.verifications["other"], "the replica is verified from the document of the second answer")
	})

	t.Run("a verification that has expired", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := newRoutedGateway("first")
			g.bare = listedAsVerified
			require.Equal(t, "first", g.request(t, "Bearer one", ""))
			g.slow = 2 * time.Hour
			require.Equal(t, "first", g.request(t, "Bearer two", ""))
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
		require.Equal(t, "first", g.request(t, "Bearer two", ""))
		require.Equal(t, askedAgain, g.listed)
		require.Equal(t, 2, g.verifications["first"], "the replica is verified under the reference of the second answer")
		require.Equal(t, []replica{{host: "first", ref: "tinfoil-inference/later", model: sealTestModel}}, g.routes.of(two))
	})

	t.Run("only once for a request", func(t *testing.T) {
		g := newRoutedGateway("first", "bad")
		require.Equal(t, "first", g.request(t, "Bearer one", ""))
		g.broken["bad"] = true
		g.bare = func(string, []string) bool { return true }
		req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
		require.NoError(t, err)
		req.Header.Set(modelHeader, sealTestModel)
		req.Header.Set("Authorization", two.authorization)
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
		require.Equal(t, label, g.request(t, fmt.Sprintf("Bearer %d", i), ""))
	}
	require.Equal(t, "r0", g.request(t, "Bearer 0", ""), "the first caller uses its replica again")
	want := []string{"r0"}
	for i := len(labels) - 1; len(want) < maxVerifiedLabels; i-- {
		want = append(want, labels[i])
	}

	g.mu.Lock()
	g.answers, g.attempts = []string{"r1"}, 0
	g.bare = func(_ string, verified []string) bool { return len(verified) > 0 }
	g.mu.Unlock()
	require.Equal(t, "r1", g.request(t, "Bearer another", ""))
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
	require.Equal(t, "good", g.request(t, "Bearer two", ""))
	require.Equal(t, [][]string{nil, {"shared"}, {"shared"}, nil}, g.listed, "the request with a nonce lists what the one before it listed, and the one after the failure leaves the replica out")
	require.Equal(t, []string{"shared"}, g.picks[3].exclude)
}

func TestAKnownReplicaThatNoLongerVerifiesIsReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newRoutedGateway("first", "second")
		require.Equal(t, "first", g.request(t, "Bearer one", "prefix"))
		g.mu.Lock()
		g.broken["first"] = true
		g.mu.Unlock()
		require.Equal(t, "first", g.request(t, "Bearer one", "prefix"), "a verification that is still valid is not made again")

		time.Sleep(2 * time.Hour)
		require.Equal(t, "second", g.request(t, "Bearer one", "prefix"), "a replica whose verification ran out and fails is given up for a new pick")
		require.Len(t, g.picks, 2)
		require.Equal(t, "second", g.request(t, "Bearer one", "prefix"))
		require.Len(t, g.picks, 2, "the replica given up is not asked about again")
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

	label, entry, doc, err := fetchReplica(context.Background(), "https://gateway.example/mount", c, "prefix", nonce, []string{"a", "b"}, nil)
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/mount/replica-attestation?nonce="+hex.EncodeToString(nonce)+"&exclude=a,b", asked.URL.String())
	require.Equal(t, []string{"m", "Bearer key", "prefix"}, []string{asked.Header.Get(modelHeader), asked.Header.Get("Authorization"), asked.Header.Get(cachePrefixHeader)})
	require.Equal(t, "0123456789abcdef0123456789abcdef", label)
	require.Equal(t, CatalogEntry{Project: "tinfoil-inference/m", Hosts: []string{label}}, entry)
	require.Equal(t, "document", string(doc))

	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", caller{model: "m"}, "", nonce, nil, nil)
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/replica-attestation?nonce="+hex.EncodeToString(nonce), asked.URL.String())
	require.Empty(t, asked.Header.Values("Authorization"), "no credential is invented for a caller without one")
	require.Empty(t, asked.Header.Values(cachePrefixHeader))

	label, _, doc, err = fetchReplica(context.Background(), "https://gateway.example/mount", c, "prefix", nil, []string{"a", "b"}, nil)
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/mount/replica-attestation/timestamped?exclude=a,b", asked.URL.String(), "without a nonce the timestamped document is asked for")
	require.Equal(t, []string{"m", "Bearer key", "prefix"}, []string{asked.Header.Get(modelHeader), asked.Header.Get("Authorization"), asked.Header.Get(cachePrefixHeader)})
	require.Equal(t, []string{"0123456789abcdef0123456789abcdef", "document"}, []string{label, string(doc)})
	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", caller{model: "m"}, "", nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/replica-attestation/timestamped", asked.URL.String())

	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nonce, []string{"a"}, []string{"b", "c:8443"})
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/replica-attestation?nonce="+hex.EncodeToString(nonce)+"&exclude=a&verified=b,c%3A8443", asked.URL.String(), "the replicas that the client has verified are listed as the excluded ones are")
	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nil, nil, []string{"b"})
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/replica-attestation/timestamped?verified=b", asked.URL.String())
	for status, without := range map[int]bool{http.StatusNoContent: true, http.StatusOK: false} {
		answer = func() *http.Response {
			resp := newResponse(status, "")
			resp.Header.Set(sealHeader, "b")
			resp.Header.Set(repoHeader, "tinfoilsh/m")
			return resp
		}
		label, entry, doc, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nonce, nil, []string{"b"})
		require.NoError(t, err)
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
		_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nonce, nil, nil)
		require.ErrorIs(t, err, errs.ErrNetwork, name)
	}
	answer = func() *http.Response { return newResponse(http.StatusNotFound, "") }
	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nonce, nil, nil)
	require.ErrorIs(t, err, errs.ErrConfiguration, "a model that the gateway does not serve is the caller's to fix")
	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nonce[:8], nil, nil)
	require.ErrorIs(t, err, errs.ErrConfiguration)

	answer = func() *http.Response {
		resp := newResponse(http.StatusServiceUnavailable, "no healthy replicas")
		resp.Header.Set("Retry-After", "7")
		return resp
	}
	var refused *refusal
	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nonce, nil, nil)
	require.ErrorIs(t, err, errs.ErrNetwork)
	require.ErrorAs(t, err, &refused, "an error answer to a request with a nonce comes with its error")
	require.Equal(t, []string{"7", "no healthy replicas"}, []string{refused.answer.Header.Get("Retry-After"), string(refused.answer.Body)})
	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nil, nil, nil)
	require.ErrorIs(t, err, errs.ErrNetwork)
	require.False(t, errors.As(err, new(*refusal)), "an error answer to a request for a timestamped document is only a failure of that request")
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
			_, _, _, err := fetchReplica(context.Background(), "https://gateway.example", caller{model: "m", authorization: "Bearer key"}, "prefix", kind.nonce, nil, nil)
			require.ErrorIs(t, err, errs.ErrNetwork, "%s to %s", kind.asked, location)
			require.Equal(t, []string{kind.asked}, sent, "nothing is sent to %s", location)
		}
	}
}

func TestRoutesKeepABoundedNumberOfCallersAndReplicas(t *testing.T) {
	rs := &routes{}
	c := caller{model: "m"}
	for i := range maxCallerReplicas + 1 {
		rs.learn(c, replica{host: strings.Repeat("r", i+1)})
	}
	rs.learn(c, replica{host: "rr"})
	known := rs.of(c)
	require.Len(t, known, maxCallerReplicas)
	require.NotContains(t, known, replica{host: "r"}, "a full list gives up its oldest replica")
	rs.forget(c, replica{host: "rr"})
	require.NotContains(t, rs.of(c), replica{host: "rr"})
	only := caller{model: "one"}
	rs.learn(only, replica{host: "r"})
	rs.forget(only, replica{host: "r"})
	require.NotContains(t, rs.known, only.key(), "a caller without a replica left takes no place in the table")

	for i := range maxCallers {
		rs.learn(caller{model: "m", authorization: strings.Repeat("k", i+1)}, replica{host: "r"})
	}
	require.Len(t, rs.known, maxCallers, "a new caller takes the place of one other, not of all")
}

// Two answers for one caller may name one label under different repositories,
// which makes two replicas: each is tried once, under its own.
func TestReplicasThatShareALabelAreEachTriedOnce(t *testing.T) {
	g := newRoutedGateway("another")
	var tried []string
	build := g.build
	g.build = func(r replica) (*verifiedReplicaTransport, error) {
		rt, err := build(r)
		ensureVerified := rt.ensureVerified
		rt.ensureVerified = func(ctx context.Context) (*verify.VerificationReport, error) {
			tried = append(tried, r.ref)
			if r.ref == "tinfoilsh/earlier" {
				return nil, errs.Attestation(errors.New("replica does not verify"))
			}
			return ensureVerified(ctx)
		}
		return rt, err
	}
	c := caller{model: sealTestModel, authorization: "Bearer one"}
	earlier := replica{host: "shared", ref: "tinfoilsh/earlier", model: sealTestModel}
	later := replica{host: "shared", ref: "tinfoilsh/test", model: sealTestModel}
	g.routes.learn(c, earlier)
	g.routes.learn(c, later)

	require.Equal(t, "shared", g.request(t, "Bearer one", "prefix"))
	require.Equal(t, []string{earlier.ref, later.ref}, tried, "the second replica is tried, and the first only once")
	require.Empty(t, g.picks, "the second replica verifies, so the gateway is asked for no other")
	require.Equal(t, []replica{later}, g.routes.of(c), "only the replica that failed is forgotten")
}

// Each credential has its own replicas, kept under a digest of the
// Authorization header and never under the header.
func TestCallersAreKeptUnderADigestOfTheirCredential(t *testing.T) {
	g := newRoutedGateway("first", "second")
	for range 2 {
		require.Equal(t, "first", g.request(t, "Bearer one", ""))
		require.Equal(t, "second", g.request(t, "Bearer two", ""))
	}
	require.Len(t, g.picks, 2, "each credential keeps the replica that the gateway named for it")
	require.Equal(t, []string{"Bearer one", "Bearer two"}, []string{g.picks[0].caller.authorization, g.picks[1].caller.authorization}, "the request for a replica carries its own credential")

	require.Len(t, g.routes.known, 2)
	require.Contains(t, g.routes.known, callerKey{sealTestModel, sha256.Sum256([]byte("Bearer one"))})
	for key := range g.routes.known {
		require.NotContains(t, fmt.Sprintf("%s", key), "Bearer", "no key holds the header")
	}
}
