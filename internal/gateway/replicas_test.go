package gateway

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// closeRecorder is a replica's connection that reports when its idle
// connections are closed.
type closeRecorder struct {
	http.RoundTripper
	closed func()
}

func (c closeRecorder) CloseIdleConnections() { c.closed() }

func TestTheReplicaUsedLeastRecentlyIsGivenUpForEveryCaller(t *testing.T) {
	// The gateway names r0 to one caller, r1 to two, and each later replica
	// to a caller of its own, until the client keeps maxReplicas.
	labels := []string{"r0", "r1", "r1"}
	for i := 2; i < maxReplicas; i++ {
		labels = append(labels, "r"+strconv.Itoa(i))
	}
	g := newRoutedGateway(append(labels, "one-more")...)
	var closed []string
	build := g.build
	g.build = func(r replica) (*verifiedReplicaTransport, error) {
		rt, err := build(r)
		rt.transport = closeRecorder{rt.transport, func() { closed = append(closed, r.host) }}
		return rt, err
	}
	credential := func(i int) string { return "Bearer " + strconv.Itoa(i) }
	known := func(i int) []replica { return g.routes.of(caller{sealTestModel, credential(i)}) }
	for i, label := range labels {
		require.Equal(t, label, g.request(t, credential(i), ""))
	}
	require.Len(t, g.Replicas(), maxReplicas)
	require.Equal(t, "r0", g.request(t, credential(0), ""), "r0 is used again, which leaves r1 as the replica used least recently")
	g.remember("moved to r0", "r0")
	g.remember("moved to r1", "r1")
	require.Empty(t, closed)

	require.Equal(t, "one-more", g.request(t, credential(len(labels)), ""))
	var kept []string
	for _, entry := range g.Replicas() {
		kept = append(kept, entry.Host)
	}
	require.Len(t, kept, maxReplicas, "a new replica takes the place of another")
	require.NotContains(t, kept, "r1", "the replica used least recently is given up")
	require.Contains(t, kept, "r0")
	require.Empty(t, known(1), "for every caller")
	require.Empty(t, known(2), "for every caller")
	require.Len(t, known(0), 1)
	require.Empty(t, g.reroutedHost("moved to r1"), "no prefix stays on a replica that was given up")
	require.Equal(t, "r0", g.reroutedHost("moved to r0"))
	require.Equal(t, []string{"r1"}, closed, "its idle connections are closed")

	g.mu.Lock()
	g.answers = []string{"r1"}
	g.mu.Unlock()
	require.Equal(t, "r1", g.request(t, credential(1), ""))
	require.Equal(t, 2, g.verifications["r1"], "a replica that was given up is verified again")
	require.Len(t, g.Replicas(), maxReplicas)
}

func TestTheReplicasOfACatalogAreBoundedToo(t *testing.T) {
	verifications := map[string]int{}
	seal := sealTestTransport(func(host string) (http.RoundTripper, error) {
		verifications[host]++
		return roundTripFunc(func(*http.Request) (*http.Response, error) {
			return newResponse(http.StatusNoContent, ""), nil
		}), nil
	})
	request := func(host string) {
		seal.catalog = staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: []string{host}}})
		req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
		require.NoError(t, err)
		req.Header.Set(modelHeader, sealTestModel)
		resp, err := seal.RoundTrip(req)
		require.NoError(t, err)
		resp.Body.Close()
	}
	for i := range maxReplicas + 1 {
		request("r" + strconv.Itoa(i))
	}
	require.Len(t, seal.enclaves.all(), maxReplicas)
	request("r" + strconv.Itoa(maxReplicas))
	require.Equal(t, 1, verifications["r"+strconv.Itoa(maxReplicas)], "a replica that the client keeps is not verified again")
	request("r0")
	require.Equal(t, 2, verifications["r0"], "the replica used least recently was given up, and is verified again")
	require.Len(t, seal.enclaves.all(), maxReplicas)
}
