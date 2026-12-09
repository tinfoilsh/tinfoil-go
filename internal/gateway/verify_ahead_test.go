package gateway

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

const (
	// slowVerification is how long a replica that a test slows down takes to
	// verify, on the test's fake clock.
	slowVerification = 10 * time.Second
	// settle outlasts a failed verification's retry.
	settle = time.Minute
	// manyRequests is enough requests for every order of a few replicas to
	// come up.
	manyRequests = 64
)

// aheadGateway serves sealTestModel from hosts, each verified through a real
// transport: a verification takes the replica's delay and fails with its
// failure, if it has one. Requests reach no network: sent lists the replica
// that each was sealed to, which must hold a valid verification then.
type aheadGateway struct {
	*Transport
	mu        sync.Mutex
	delay     map[string]time.Duration
	failure   map[string]error
	fetches   map[string]int
	verifying int
	peak      int
	sent      []string
}

func newAheadGateway(t *testing.T, hosts ...string) *aheadGateway {
	g := &aheadGateway{delay: map[string]time.Duration{}, failure: map[string]error{}, fetches: map[string]int{}}
	g.Transport = &Transport{
		policy:  sealTestPolicy,
		catalog: staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: hosts}}),
		build: func(r replica) (*verifiedReplicaTransport, error) {
			keyed := transport.WithEHBP(nil, enclave.NewForTest(r.host, func() (*verify.VerificationReport, error) {
				g.mu.Lock()
				g.fetches[r.host]++
				g.verifying++
				g.peak = max(g.peak, g.verifying)
				delay, failure := g.delay[r.host], g.failure[r.host]
				g.mu.Unlock()
				time.Sleep(delay)
				g.mu.Lock()
				g.verifying--
				g.mu.Unlock()
				if failure != nil {
					return nil, failure
				}
				return replicaReport(r.host), nil
			}, nil))
			return newReplicaTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if keyed.CurrentVerification() == nil {
					t.Errorf("a request reached %s, which holds no valid verification", r.host)
				}
				g.mu.Lock()
				defer g.mu.Unlock()
				g.sent = append(g.sent, req.Header.Get(sealHeader))
				resp := newResponse(http.StatusNoContent, "")
				resp.Request = req
				return resp, nil
			}), keyed), nil
		},
	}
	return g
}

// verify verifies sealTestModel's replica at each of hosts.
func (g *aheadGateway) verify(t *testing.T, hosts ...string) {
	t.Helper()
	for _, host := range hosts {
		_, _, err := g.verified(context.Background(), replica{host: host, ref: "tinfoilsh/test", model: sealTestModel})
		require.NoError(t, err)
	}
}

func (g *aheadGateway) slow(hosts ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, host := range hosts {
		g.delay[host] = slowVerification
	}
}

// fail makes each verification of hosts fail with err, or pass if err is nil.
func (g *aheadGateway) fail(err error, hosts ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, host := range hosts {
		g.failure[host] = err
	}
}

// fetched returns how many times each replica's document was fetched.
func (g *aheadGateway) fetched() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return maps.Clone(g.fetches)
}

// running returns how many verifications run now, and the most that ran at once.
func (g *aheadGateway) running() (now, peak int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.verifying, g.peak
}

func (g *aheadGateway) sentTo() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string{}, g.sent...)
}

// send sends a request for sealTestModel with the cache prefix, if any, and
// returns the replica that it was sealed to.
func (g *aheadGateway) send(prefix string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/models", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set(modelHeader, sealTestModel)
	if prefix != "" {
		req.Header.Set(cachePrefixHeader, prefix)
	}
	resp, err := g.RoundTrip(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	return resp.Request.Header.Get(sealHeader), nil
}

func (g *aheadGateway) mustSend(t *testing.T, prefix string) string {
	t.Helper()
	host, err := g.send(prefix)
	require.NoError(t, err)
	return host
}

func exampleHosts(n int) []string {
	hosts := make([]string, n)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("replica-%d.example", i)
	}
	return hosts
}

func once(hosts ...string) map[string]int {
	counts := map[string]int{}
	for _, host := range hosts {
		counts[host] = 1
	}
	return counts
}

func TestRequestWithoutCachePrefixGoesToAVerifiedReplica(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hosts := []string{"a.example", "b.example", "c.example"}
		g := newAheadGateway(t, hosts...)
		g.verify(t, "a.example")
		g.slow("b.example", "c.example")

		start := time.Now()
		for range manyRequests {
			require.Equal(t, "a.example", g.mustSend(t, ""), "the verified replica serves the request")
		}
		require.Zero(t, time.Since(start), "no request waits for a verification")
		synctest.Wait()
		require.Equal(t, once(hosts...), g.fetched(), "the other replicas are verified in the background, each once")

		time.Sleep(slowVerification)
		synctest.Wait()
		start = time.Now()
		served := map[string]bool{}
		for range manyRequests {
			served[g.mustSend(t, "")] = true
		}
		require.Len(t, served, len(hosts), "requests spread over the replicas once they are verified")
		require.Zero(t, time.Since(start))
		require.Equal(t, once(hosts...), g.fetched(), "a valid verification is reused")
	})
}

func TestColdRequestVerifiesTheOtherReplicasInTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hosts := exampleHosts(2*maxVerifyAhead + 2)
		g := newAheadGateway(t, hosts...)
		g.slow(hosts...)

		start := time.Now()
		result := make(chan error, 1)
		go func() {
			_, err := g.send("")
			result <- err
		}()
		synctest.Wait()
		now, _ := g.running()
		require.Equal(t, 1, now, "nothing is verified in the background before the request has a replica")
		require.NoError(t, <-result)
		require.Equal(t, slowVerification, time.Since(start), "the request waits for one replica only")

		synctest.Wait()
		now, _ = g.running()
		require.Equal(t, maxVerifyAhead, now, "the other replicas are verified concurrently, up to the bound")
		time.Sleep(3 * slowVerification)
		synctest.Wait()
		require.Equal(t, once(hosts...), g.fetched(), "every replica is verified once")
		_, peak := g.running()
		require.Equal(t, maxVerifyAhead, peak)
	})
}

func TestConcurrentColdRequestsShareBackgroundVerifications(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const requests = 8
		hosts := exampleHosts(3 * maxVerifyAhead)
		g := newAheadGateway(t, hosts...)
		g.slow(hosts...)

		start := time.Now()
		results := make(chan error, requests)
		for range requests {
			go func() {
				_, err := g.send("")
				results <- err
			}()
		}
		for range requests {
			require.NoError(t, <-results)
		}
		require.Equal(t, slowVerification, time.Since(start), "each request waits for its own replica only")

		time.Sleep(time.Duration(len(hosts)) * slowVerification)
		synctest.Wait()
		require.Equal(t, once(hosts...), g.fetched(), "no replica is verified twice")
	})
}

// The bound on background verifications is the client's: a request for one
// model and an EnsureVerified of another, cold at the same time, share it.
func TestBackgroundVerificationsOfTwoModelsShareOneBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const other = "other-model"
		hosts := exampleHosts(4 * maxVerifyAhead)
		first, second := hosts[:len(hosts)/2], hosts[len(hosts)/2:]
		g := newAheadGateway(t)
		g.policy = gatewayPolicy{pins: map[string]pinnedModel{sealTestModel: {repo: "tinfoilsh/test"}, other: {repo: "tinfoilsh/other"}}}
		g.catalog = staticCatalog(Catalog{
			sealTestModel: {Repo: "tinfoilsh/test", Hosts: first},
			other:         {Repo: "tinfoilsh/other", Hosts: second},
		})
		g.slow(hosts...)

		results := make(chan error, 2)
		go func() {
			_, err := g.send("")
			results <- err
		}()
		go func() {
			_, err := g.EnsureVerified(context.Background(), other)
			results <- err
		}()
		synctest.Wait()
		now, _ := g.running()
		require.Equal(t, 2, now, "each caller waits for one replica of its model")
		require.NoError(t, <-results)
		require.NoError(t, <-results)
		synctest.Wait()
		now, _ = g.running()
		require.Equal(t, maxVerifyAhead, now, "the two calls share the client's bound")

		time.Sleep(time.Duration(len(hosts)) * slowVerification)
		synctest.Wait()
		require.Equal(t, once(hosts...), g.fetched(), "every replica of both models is verified once")
		_, peak := g.running()
		require.Equal(t, maxVerifyAhead, peak)
	})
}

// A replica that fails verification costs requests no wait and receives
// none; the requests that pass it over retry it in the background, so that
// it serves again once it verifies. With no replica verified, a request fails
// as it does when every replica is tried in turn.
func TestRequestWithoutCachePrefixPassesAFailedReplicaOver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const good, bad = "a.example", "b.example"
		rejected := errs.Attestation(errors.New("the document fails verification"))
		g := newAheadGateway(t, good, bad)
		g.verify(t, good)
		g.fail(rejected, bad)

		start := time.Now()
		for range manyRequests {
			require.Equal(t, good, g.mustSend(t, ""))
		}
		require.Zero(t, time.Since(start), "no request waits for the failed replica")
		time.Sleep(settle)
		require.Equal(t, 2, g.fetched()[bad], "the requests share one background attempt, which has one retry")

		for range manyRequests {
			require.Equal(t, good, g.mustSend(t, ""))
			time.Sleep(settle)
		}
		retries := g.fetched()[bad]/2 - 1
		require.Positive(t, retries, "a request that passes the failed replica over retries it")
		require.Less(t, retries, manyRequests, "a request that picks the verified replica does not")

		g.fail(nil, bad)
		served := map[string]bool{}
		for range manyRequests {
			served[g.mustSend(t, "")] = true
			synctest.Wait()
		}
		require.True(t, served[bad], "the replica serves again once it verifies")

		time.Sleep(2 * time.Hour)
		g.fail(rejected, good, bad)
		sent, fetched := g.sentTo(), g.fetched()
		_, err := g.send("")
		require.ErrorIs(t, err, errs.ErrAttestation)
		require.Equal(t, sent, g.sentTo(), "nothing is sealed to a replica that fails verification")
		time.Sleep(settle)
		for _, host := range []string{good, bad} {
			require.Equal(t, fetched[host]+2, g.fetched()[host], "the request tries each replica once, and nothing retries in the background")
		}
	})
}

func TestRequestWithCachePrefixKeepsItsReplica(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hosts := []string{"a.example", "b.example", "c.example"}
		order := rank(hosts, specCachePrefix, "")
		g := newAheadGateway(t, hosts...)
		g.verify(t, order[2])
		g.slow(order[0], order[1])

		start := time.Now()
		require.Equal(t, order[0], g.mustSend(t, specCachePrefix), "affinity chooses the replica, not which one is verified")
		require.Equal(t, slowVerification, time.Since(start), "the request waits for its replica")
		synctest.Wait()
		require.Equal(t, once(order[0], order[2]), g.fetched(), "no other replica is verified for it")
	})
}

// EnsureVerified returns with the model's first replica and verifies the
// others in the background, so that the requests that follow wait for none,
// whichever replica they pick. Calling it again verifies nothing again, not
// even a replica that failed.
func TestEnsureVerifiedVerifiesEveryReplica(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const calls = 8
		hosts := exampleHosts(2*maxVerifyAhead + 1)
		order := rank(hosts, sealTestModel, "")
		failing := order[len(order)-1]
		g := newAheadGateway(t, hosts...)
		g.slow(hosts...)
		g.fail(errs.Attestation(errors.New("the document fails verification")), failing)

		start := time.Now()
		report, err := g.EnsureVerified(context.Background(), sealTestModel)
		require.NoError(t, err)
		require.Equal(t, order[0], tag(report), "the report is of the model's first replica")
		require.Equal(t, slowVerification, time.Since(start), "it returns once one replica is verified")
		synctest.Wait()
		now, _ := g.running()
		require.Equal(t, maxVerifyAhead, now, "the other replicas are verified concurrently, up to the bound")

		time.Sleep(time.Duration(len(hosts)) * slowVerification)
		synctest.Wait()
		verified := once(hosts...)
		verified[failing] = 2
		require.Equal(t, verified, g.fetched(), "every replica is verified once, and the failed attempt has one retry")
		_, peak := g.running()
		require.Equal(t, maxVerifyAhead, peak)

		for range calls {
			again, err := g.EnsureVerified(context.Background(), sealTestModel)
			require.NoError(t, err)
			require.Equal(t, report, again)
			time.Sleep(settle)
		}
		require.Equal(t, verified, g.fetched(), "calling it again verifies nothing again, not even the replica that failed")

		start = time.Now()
		for i := range manyRequests {
			prefix := fmt.Sprintf("conversation-%d", i)
			if picked := rank(hosts, prefix, "")[0]; picked != failing {
				require.Equal(t, picked, g.mustSend(t, prefix), "a cache prefix keeps its replica")
			}
			require.NotEqual(t, failing, g.mustSend(t, ""))
		}
		require.Zero(t, time.Since(start), "no request waits for a verification")
		time.Sleep(settle)
		verified[failing] = g.fetched()[failing]
		require.Equal(t, verified, g.fetched(), "a valid verification is reused")
	})
}
