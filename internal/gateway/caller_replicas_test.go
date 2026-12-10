package gateway

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

// A chat request with poolTestPrompt from poolTestCaller, under
// poolTestSecret, has specCacheBody's first message and so carries
// specCachePrefix.
const (
	poolTestSecret = "test-secret"
	poolTestCaller = "Bearer test-api-key"
	poolTestPrompt = "hello"
	// poolTestRequests is enough requests for a pick outside a caller's
	// replicas to come up.
	poolTestRequests = 20
)

var poolTestHosts = []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "h.example"}

// sealPool is how a poolGateway treats one caller.
type sealPool struct {
	// serves are the replicas that the caller's requests are served from. A
	// request sealed to another gets a 412 for the first of them.
	serves []string
	// names is what that 412 lists as the caller's replicas; nil sends no
	// list.
	names []string
}

// poolGateway serves sealTestModel from poolTestHosts, each verified through
// a real transport, and each caller from its own replicas. It records the
// replicas that the client verified, and the replica that each attempt of the
// last request was sealed to.
type poolGateway struct {
	*Transport
	pools  map[string]sealPool // by Authorization
	moved  map[string]string   // cache prefix to the replica that serves it
	sealed []string
	prefix string

	mu       sync.Mutex
	verified []string
}

func newPoolGateway() *poolGateway {
	g := &poolGateway{pools: map[string]sealPool{}, moved: map[string]string{}}
	g.Transport = &Transport{
		policy:  sealTestPolicy,
		catalog: staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: poolTestHosts}}),
		secret:  poolTestSecret,
		build: func(r replica) (*verifiedReplicaTransport, error) {
			keyed := transport.WithEHBP(nil, enclave.NewForTest(r.host, func() (*verify.VerificationReport, error) {
				g.mu.Lock()
				defer g.mu.Unlock()
				g.verified = append(g.verified, r.host)
				return replicaReport(r.host), nil
			}, nil))
			return newReplicaTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return g.answer(r.host, req), nil
			}), keyed), nil
		},
	}
	return g
}

// answer serves a request sealed to host, or refuses it with a 412 for the
// replica that serves it.
func (g *poolGateway) answer(host string, req *http.Request) *http.Response {
	if req.Body != nil {
		req.Body.Close()
	}
	g.sealed = append(g.sealed, host)
	g.prefix = req.Header.Get(cachePrefixHeader)
	pool := g.pools[req.Header.Get(authorizationHeader)]
	target := g.moved[g.prefix]
	if target == "" && !slices.Contains(pool.serves, host) {
		target = pool.serves[0]
	}
	if target == "" || target == host {
		return newResponse(http.StatusNoContent, "")
	}
	resp := sealMismatch(target)
	if pool.names != nil {
		resp.Header.Set(sealReplicasHeader, strings.Join(pool.names, ", "))
	}
	return resp
}

// verifiedHosts returns the replicas that the client verified.
func (g *poolGateway) verifiedHosts() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.verified)
}

// poolTestBody is a chat request whose prompt_cache_key asks for a warm
// cache, so that it carries a cache prefix whatever its prompt's length.
func poolTestBody(prompt string) string {
	return `{"model":"` + sealTestModel + `","prompt_cache_key":"pool","messages":[{"role":"user","content":` + strconv.Quote(prompt) + `}]}`
}

// send sends a chat request with prompt, or a request without a cache prefix
// when prompt is empty, and returns the replicas that its attempts were sealed
// to, in order.
func (g *poolGateway) send(t *testing.T, authorization, prompt string) []string {
	t.Helper()
	g.sealed = nil
	req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/models", nil)
	require.NoError(t, err)
	req.Header.Set(modelHeader, sealTestModel)
	if prompt != "" {
		req, err = http.NewRequest(http.MethodPost, "https://gateway.example/v1/chat/completions", strings.NewReader(poolTestBody(prompt)))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(authorizationHeader, authorization)
	resp, err := g.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	return g.sealed
}

// prefixOf returns the cache prefix that authorization's chat request with
// prompt carries.
func prefixOf(t *testing.T, authorization, prompt string) string {
	t.Helper()
	_, prefix := sealCacheScope(t, poolTestSecret, authorization, poolTestBody(prompt))
	return prefix
}

// without returns poolTestHosts without excluded.
func without(excluded ...string) []string {
	return slices.DeleteFunc(slices.Clone(poolTestHosts), func(host string) bool { return slices.Contains(excluded, host) })
}

func TestSealStaysWithinTheCallersReplicas(t *testing.T) {
	order := rank(poolTestHosts, specCachePrefix, "")
	pool := order[len(order)-2:]
	g := newPoolGateway()
	g.pools[poolTestCaller] = sealPool{serves: pool, names: pool}
	require.Equal(t, []string{order[0], pool[0]}, g.send(t, poolTestCaller, poolTestPrompt), "the first pick is the catalog's")

	picked := map[string]string{}
	for i := range poolTestRequests {
		prompt := "prompt " + strconv.Itoa(i)
		sealed := g.send(t, poolTestCaller, prompt)
		require.Equal(t, rank(pool, g.prefix, "")[:1], sealed, "a new prefix is ranked among the caller's replicas")
		picked[sealed[0]] = prompt
		require.Len(t, g.send(t, poolTestCaller, ""), 1, "a request without a prefix is sealed once")
		require.Contains(t, pool, g.sealed[0], "to one of the caller's replicas")
	}
	require.Len(t, picked, len(pool), "prefixes spread over the caller's replicas")
	require.ElementsMatch(t, []string{order[0], pool[0], pool[1]}, g.verifiedHosts(), "no other replica was verified")

	// The gateway moves a prefix to the caller's other replica, where the
	// prefix then stays.
	prompt := picked[pool[0]]
	g.moved[prefixOf(t, poolTestCaller, prompt)] = pool[1]
	require.Equal(t, pool, g.send(t, poolTestCaller, prompt))
	require.Equal(t, pool[1:], g.send(t, poolTestCaller, prompt), "the replica remembered for a prefix comes first")
}

func TestSealReplicasOfOneCredentialDoNotNarrowAnother(t *testing.T) {
	const other = "Bearer other-api-key"
	order := rank(poolTestHosts, specCachePrefix, "")
	otherOrder := rank(poolTestHosts, prefixOf(t, other, poolTestPrompt), "")
	pool := without(order[0], otherOrder[0])[:2]
	g := newPoolGateway()
	g.pools[poolTestCaller] = sealPool{serves: pool, names: pool}
	g.pools[other] = sealPool{serves: poolTestHosts}
	require.Equal(t, []string{order[0], pool[0]}, g.send(t, poolTestCaller, poolTestPrompt))

	require.Equal(t, otherOrder[:1], g.send(t, other, poolTestPrompt), "another credential picks from the whole catalog")
	require.Len(t, g.send(t, poolTestCaller, "another prompt"), 1, "the first credential keeps its replicas")
	require.Contains(t, pool, g.sealed[0])
}

func TestEachCredentialKeepsItsOwnSealReplicas(t *testing.T) {
	const other = "Bearer other-api-key"
	order := rank(poolTestHosts, specCachePrefix, "")
	otherOrder := rank(poolTestHosts, prefixOf(t, other, poolTestPrompt), "")
	free := without(order[0], otherOrder[0])
	pool, otherPool := free[:2], free[2:4]
	g := newPoolGateway()
	g.pools[poolTestCaller] = sealPool{serves: pool, names: pool}
	g.pools[other] = sealPool{serves: otherPool, names: otherPool}
	require.Len(t, g.send(t, poolTestCaller, poolTestPrompt), 2)
	require.Len(t, g.send(t, other, poolTestPrompt), 2)

	for i := range poolTestRequests {
		prompt := "prompt " + strconv.Itoa(i)
		require.Len(t, g.send(t, poolTestCaller, prompt), 1, "the first caller still picks among its replicas")
		require.Contains(t, pool, g.sealed[0])
		require.Len(t, g.send(t, other, prompt), 1, "and the second among its own")
		require.Contains(t, otherPool, g.sealed[0])
	}
}

func TestSealReplicasFollowTheGatewaysLatestAnswer(t *testing.T) {
	order := rank(poolTestHosts, specCachePrefix, "")
	before, after := order[len(order)-2:], order[len(order)-4:len(order)-2]
	g := newPoolGateway()
	g.pools[poolTestCaller] = sealPool{serves: before, names: before}
	require.Equal(t, []string{order[0], before[0]}, g.send(t, poolTestCaller, poolTestPrompt))

	g.pools[poolTestCaller] = sealPool{serves: after, names: after}
	sealed := g.send(t, poolTestCaller, "another prompt")
	require.Len(t, sealed, 2)
	require.Contains(t, before, sealed[0], "the client learns of the change from a 412")
	for i := range poolTestRequests {
		sealed = g.send(t, poolTestCaller, "prompt "+strconv.Itoa(i))
		require.Equal(t, rank(after, g.prefix, "")[:1], sealed)
	}
	require.Equal(t, rank(after, specCachePrefix, "")[:1], g.send(t, poolTestCaller, poolTestPrompt),
		"a prefix leaves a remembered replica that no longer serves the caller")
}

func TestSealReplicasExpire(t *testing.T) {
	const later = "a later prompt"
	laterPrefix := prefixOf(t, poolTestCaller, later)
	order, laterOrder := rank(poolTestHosts, specCachePrefix, ""), rank(poolTestHosts, laterPrefix, "")
	pool := without(order[0], laterOrder[0])[:2]
	synctest.Test(t, func(t *testing.T) {
		g := newPoolGateway()
		g.pools[poolTestCaller] = sealPool{serves: pool, names: pool}
		require.Equal(t, []string{order[0], pool[0]}, g.send(t, poolTestCaller, poolTestPrompt))

		time.Sleep(sealReplicasLifetime - time.Nanosecond)
		require.Equal(t, rank(pool, laterPrefix, "")[:1], g.send(t, poolTestCaller, later))
		time.Sleep(time.Nanosecond)
		require.Equal(t, []string{laterOrder[0], pool[0]}, g.send(t, poolTestCaller, later), "after its lifetime the pick is the catalog's again")
		require.Len(t, g.send(t, poolTestCaller, "another prompt"), 1, "and that 412 names the replicas again")
	})
}

// An upload that can't be sent again returns its 412 to the caller, whose own
// retry is then sealed to one of its replicas.
func TestSealReplicasAreLearnedFromA412ThatIsNotFollowed(t *testing.T) {
	pool := poolTestHosts[:1]
	g := newPoolGateway()
	g.pools[poolTestCaller] = sealPool{serves: pool, names: pool}
	refused := 0
	for range poolTestRequests {
		req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/audio/transcriptions", &sealTestBody{Reader: strings.NewReader("upload")})
		require.NoError(t, err)
		req.Header.Set("Content-Type", "multipart/form-data; boundary=test")
		req.Header.Set(modelHeader, sealTestModel)
		req.Header.Set(authorizationHeader, poolTestCaller)
		resp, err := g.RoundTrip(req)
		require.NoError(t, err)
		resp.Body.Close()
		if resp.StatusCode == http.StatusPreconditionFailed {
			refused++
		}
	}
	require.LessOrEqual(t, refused, 1, "only an upload sent before the replicas were known is refused")
}

// The list is advice from an untrusted gateway: it selects among the
// catalog's hosts, and a host that only the list names is never used.
func TestSealReplicasOnlyNarrowTheCatalog(t *testing.T) {
	const later = "a later prompt"
	laterPrefix := prefixOf(t, poolTestCaller, later)
	order, laterOrder := rank(poolTestHosts, specCachePrefix, ""), rank(poolTestHosts, laterPrefix, "")
	pool := without(order[0], laterOrder[0])[:1]

	g := newPoolGateway()
	g.pools[poolTestCaller] = sealPool{serves: pool, names: []string{"outside.example", pool[0], "elsewhere.example"}}
	require.Equal(t, []string{order[0], pool[0]}, g.send(t, poolTestCaller, poolTestPrompt))
	for range poolTestRequests {
		require.Equal(t, pool, g.send(t, poolTestCaller, later))
		require.Equal(t, pool, g.send(t, poolTestCaller, ""))
	}
	require.ElementsMatch(t, []string{order[0], pool[0]}, g.verifiedHosts(), "only catalog hosts are verified")

	g = newPoolGateway()
	g.pools[poolTestCaller] = sealPool{serves: pool, names: []string{"outside.example"}}
	require.Equal(t, []string{order[0], pool[0]}, g.send(t, poolTestCaller, poolTestPrompt))
	require.Equal(t, []string{laterOrder[0], pool[0]}, g.send(t, poolTestCaller, later), "a list that names no catalog host leaves the whole catalog")
	require.ElementsMatch(t, []string{order[0], laterOrder[0], pool[0]}, g.verifiedHosts())
}
