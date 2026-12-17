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

func TestTheReplicaUsedLeastRecentlyIsGivenUp(t *testing.T) {
	// The gateway names r0 for one request, r1 for two, and each later
	// replica for a request of its own, until the client keeps maxReplicas.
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
	hints := func(i int) string { return "c=conversation " + strconv.Itoa(i) }
	for i, label := range labels {
		require.Equal(t, label, g.request(t, "", hints(i)))
	}
	require.Len(t, g.Replicas(), maxReplicas)
	require.Equal(t, "r0", g.request(t, "", hints(0)), "r0 is used again, which leaves r1 as the replica used least recently")
	require.Empty(t, closed)

	require.Equal(t, "one-more", g.request(t, "", hints(len(labels))))
	var kept []string
	for _, entry := range g.Replicas() {
		kept = append(kept, entry.Host)
	}
	require.Len(t, kept, maxReplicas, "a new replica takes the place of another")
	require.NotContains(t, kept, "r1", "the replica used least recently is given up")
	require.Contains(t, kept, "r0")
	require.Equal(t, []string{"r1"}, closed, "its idle connections are closed")

	picks := len(g.picks)
	require.Equal(t, "r1", g.request(t, "", hints(1)))
	require.Equal(t, 2, g.verifications["r1"], "a replica that was given up is verified again")
	require.Len(t, g.picks, picks, "for a request that the client remembers it for, without a new pick")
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
