package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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

	mu            sync.Mutex
	picks         []pickCall
	attempts      int
	broken        map[string]bool
	verifications map[string]int
	sent          []string
	reply         func(label string) *http.Response
}

func newRoutedGateway(answers ...string) *routedGateway {
	g := &routedGateway{answers: answers, stale: map[string]bool{}, broken: map[string]bool{}, verifications: map[string]int{}}
	g.Transport = &Transport{
		policy: sealTestPolicy,
		routes: &routes{pick: func(_ context.Context, c caller, prefix string, nonce []byte, exclude []string) (string, CatalogEntry, []byte, error) {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.picks = append(g.picks, pickCall{c, prefix, slices.Clone(exclude), nonce == nil})
			if nonce == nil {
				g.attempts++
				if g.noTimestamped {
					return "", CatalogEntry{}, nil, errs.Network(errors.New("no timestamped document"))
				}
			}
			label := g.answers[min(g.attempts, len(g.answers))-1]
			return label, CatalogEntry{Repo: "tinfoilsh/test", Hosts: []string{label}}, nonce, nil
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

	label, entry, doc, err := fetchReplica(context.Background(), "https://gateway.example/mount", c, "prefix", nonce, []string{"a", "b"})
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/mount/replica-attestation?nonce="+hex.EncodeToString(nonce)+"&exclude=a,b", asked.URL.String())
	require.Equal(t, []string{"m", "Bearer key", "prefix"}, []string{asked.Header.Get(modelHeader), asked.Header.Get("Authorization"), asked.Header.Get(cachePrefixHeader)})
	require.Equal(t, "0123456789abcdef0123456789abcdef", label)
	require.Equal(t, CatalogEntry{Project: "tinfoil-inference/m", Hosts: []string{label}}, entry)
	require.Equal(t, "document", string(doc))

	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", caller{model: "m"}, "", nonce, nil)
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/replica-attestation?nonce="+hex.EncodeToString(nonce), asked.URL.String())
	require.Empty(t, asked.Header.Values("Authorization"), "no credential is invented for a caller without one")
	require.Empty(t, asked.Header.Values(cachePrefixHeader))

	label, _, doc, err = fetchReplica(context.Background(), "https://gateway.example/mount", c, "prefix", nil, []string{"a", "b"})
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/mount/replica-attestation/timestamped?exclude=a,b", asked.URL.String(), "without a nonce the timestamped document is asked for")
	require.Equal(t, []string{"m", "Bearer key", "prefix"}, []string{asked.Header.Get(modelHeader), asked.Header.Get("Authorization"), asked.Header.Get(cachePrefixHeader)})
	require.Equal(t, []string{"0123456789abcdef0123456789abcdef", "document"}, []string{label, string(doc)})
	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", caller{model: "m"}, "", nil, nil)
	require.NoError(t, err)
	require.Equal(t, "https://gateway.example/replica-attestation/timestamped", asked.URL.String())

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
		_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nonce, nil)
		require.ErrorIs(t, err, errs.ErrNetwork, name)
	}
	answer = func() *http.Response { return newResponse(http.StatusNotFound, "") }
	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nonce, nil)
	require.ErrorIs(t, err, errs.ErrConfiguration, "a model that the gateway does not serve is the caller's to fix")
	_, _, _, err = fetchReplica(context.Background(), "https://gateway.example", c, "", nonce[:8], nil)
	require.ErrorIs(t, err, errs.ErrConfiguration)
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
			_, _, _, err := fetchReplica(context.Background(), "https://gateway.example", caller{model: "m", authorization: "Bearer key"}, "prefix", kind.nonce, nil)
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

// Two access tokens of one subject share a cache salt and a cache prefix, and
// nothing else: each is its own caller, asks for its own replica and goes on
// to the gateway as it is.
func TestTokensOfOneSubjectShareACacheScopeAndNothingElse(t *testing.T) {
	type sealed struct{ authorization, prefix, salt string }
	var sent []sealed
	g := newRoutedGateway("first")
	g.secret = "test-secret"
	build := g.build
	g.build = func(r replica) (*verifiedReplicaTransport, error) {
		rt, err := build(r)
		next := rt.transport
		rt.transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			var fields map[string]json.RawMessage
			require.NoError(t, json.NewDecoder(req.Body).Decode(&fields))
			sent = append(sent, sealed{req.Header.Get("Authorization"), req.Header.Get(cachePrefixHeader), string(fields[cacheSaltField])})
			return next.RoundTrip(req)
		})
		return rt, err
	}
	first := "Bearer " + compactToken(specTokenHeader, specTokenPayload, "c2lnbmF0dXJl")
	renewed := "Bearer " + compactToken(specTokenHeader, specTokenPayload, "YW5vdGhlcg")
	for _, authorization := range []string{first, renewed} {
		req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/chat/completions", strings.NewReader(specCacheBody))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", authorization)
		resp, err := g.RoundTrip(req)
		require.NoError(t, err)
		resp.Body.Close()
	}
	scope := sealed{prefix: specCachePrefix, salt: `"` + specCacheSalt + `"`}
	require.Equal(t, []sealed{{first, scope.prefix, scope.salt}, {renewed, scope.prefix, scope.salt}}, sent, "each request goes on under its own token, with the salt and the prefix of the subject")

	require.Len(t, g.picks, 2, "a renewed token is another caller")
	require.Equal(t, []string{first, renewed}, []string{g.picks[0].caller.authorization, g.picks[1].caller.authorization}, "the request for a replica carries the token itself")
	require.Len(t, g.routes.known, 2)
	for _, authorization := range []string{first, renewed} {
		require.Contains(t, g.routes.known, callerKey{sealTestModel, sha256.Sum256([]byte(authorization))}, "a caller is kept under the digest of its Authorization header")
	}
}
