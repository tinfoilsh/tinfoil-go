package gateway

import (
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// A rule with a lifetime sends a request to its replica only while that
// replica holds fewer than two of the client's requests in flight. A request
// that finds it busy asks the gateway as one that no rule covers, and the
// answer takes the rule's place when it states the rule's members. A replica
// that a request has left has room again.
func TestARuleWithALifetimeWhoseReplicaIsBusyAsksTheGateway(t *testing.T) {
	g := newRoutedGateway("first", "second")
	g.states(t, limitedRule)
	set := hinted("p=1", "t=2", "s=3")

	one, label := g.open(t, set)
	require.Equal(t, "first", label)
	two, label := g.open(t, set)
	require.Equal(t, "first", label, "with one request in flight to the rule's replica, the next goes by the rule")
	require.Len(t, g.picks, 1, "and asks for no replica")

	three, label := g.open(t, set)
	require.Equal(t, "second", label, "with two, the next goes where the gateway picks")
	require.Len(t, g.picks, 2)
	require.Equal(t, map[string][]string{"pts(1,2,3)": {"second"}}, held(g.Transport), "and the answer takes the rule's place")
	require.Equal(t, map[string]int{"first": 2, "second": 1}, inFlight(g.Transport))

	four, label := g.open(t, set)
	require.Equal(t, "second", label)
	three.Body.Close()
	five, label := g.open(t, set)
	require.Equal(t, "second", label, "a replica that a request has left has room for another")
	require.Len(t, g.picks, 2)

	for _, resp := range []*http.Response{one, two, four, five} {
		resp.Body.Close()
	}
	require.Empty(t, inFlight(g.Transport))
}

// A rule with a lifetime and several replicas sends a request to the replica
// that it chose when that one is not busy, and asks the gateway when it is,
// whatever the rule's other replicas hold.
func TestARuleWithALifetimeAsksForARequestThatChoosesABusyReplica(t *testing.T) {
	g := newRoutedGateway("first")
	g.states(t, limitedRule, "second")
	set := hinted("p=1", "t=2", "s=3")
	// Requests stay in flight to the first replica until it is busy, and
	// none to the second.
	for sent := 0; inFlight(g.Transport)["first"] < busyInFlight; sent++ {
		require.Less(t, sent, listedRequests, "no request chose the replica")
		if resp, label := g.open(t, set); label != "first" {
			resp.Body.Close()
		}
	}
	require.Equal(t, map[string]int{"first": busyInFlight}, inFlight(g.Transport))
	require.Len(t, g.picks, 1)

	sealed, asked := 0, 0
	for range listedRequests {
		picks := len(g.picks)
		label := g.request(t, "", set)
		if len(g.picks) == picks {
			require.Equal(t, "second", label, "a request that goes by the rule goes to the replica that is not busy")
			sealed++
			continue
		}
		require.Equal(t, "first", label, "a request that chose the busy replica goes where the gateway picks")
		asked++
	}
	require.GreaterOrEqual(t, sealed, listedShare, "the requests that chose the replica that is not busy ask for none")
	require.GreaterOrEqual(t, asked, listedShare, "and the others ask, though a replica of the rule is not busy")
	require.Equal(t, map[string][]string{"pts(1,2,3)": {"first", "second"}}, held(g.Transport))
	require.Equal(t, map[string]int{"first": busyInFlight}, inFlight(g.Transport), "a request that asked stays in flight to no replica")
}

// A request that a rule did not send to its busy replica goes there when the
// gateway picks that replica for it, and is in flight to it as any request
// that the gateway places.
func TestARequestThatAsksGoesToTheBusyReplicaThatTheGatewayPicks(t *testing.T) {
	g := newRoutedGateway("first")
	g.states(t, limitedRule)
	set := hinted("p=1", "t=2", "s=3")
	for range busyInFlight {
		g.open(t, set)
	}
	require.Len(t, g.picks, 1)

	resp, label := g.open(t, set)
	require.Equal(t, "first", label)
	require.Len(t, g.picks, 2, "the request asked for a replica")
	require.Equal(t, map[string]int{"first": busyInFlight + 1}, inFlight(g.Transport), "and is in flight to the one that the gateway picked")
	resp.Body.Close()
	require.Equal(t, map[string]int{"first": busyInFlight}, inFlight(g.Transport))
}

// A rule without a lifetime is used whatever its replicas hold: the rule of
// a prompt prefix that states none, and a conversation's own, which keeps
// the conversation on its replica while the rule that its first turn was
// sent by asks for the others.
func TestARuleWithoutALifetimeIsUsedHoweverBusyItsReplicasAre(t *testing.T) {
	t.Run("a rule that states none", func(t *testing.T) {
		g := newRoutedGateway("first", "second")
		g.states(t, "p t s")
		for range 2*busyInFlight + 1 {
			_, label := g.open(t, hinted("p=1", "t=2", "s=3"))
			require.Equal(t, "first", label)
		}
		require.Len(t, g.picks, 1)
	})

	t.Run("a conversation's own", func(t *testing.T) {
		g := newRoutedGateway("first", "second")
		g.states(t, limitedRule)
		conversation, other := hinted("p=1", "t=2", "s=3", "c=5"), hinted("p=1", "t=2", "s=3", "c=6")
		for range 2*busyInFlight + 1 {
			_, label := g.open(t, conversation)
			require.Equal(t, "first", label)
		}
		require.Len(t, g.picks, 1, "the turns of a conversation stay on its replica without asking")
		require.Equal(t, map[string]int{"first": 2*busyInFlight + 1}, inFlight(g.Transport))

		_, label := g.open(t, other)
		require.Equal(t, "second", label, "another conversation finds the replica busy with them, whichever rule sent them")
		require.Len(t, g.picks, 2)
	})
}

// A replica holds the requests of every model that it serves: the ones of
// another model that are in flight to it make it busy for a rule with a
// lifetime as the ones of the rule's own model do.
func TestTheRequestsOfEveryModelMakeAReplicaBusy(t *testing.T) {
	const other = "other-model"
	g := newRoutedGateway("first")
	g.policy = gatewayPolicy{pins: map[string]pinnedModel{sealTestModel: sealTestPolicy.pins[sealTestModel], other: sealTestPolicy.pins[sealTestModel]}}
	g.states(t, limitedRule)
	set := hinted("p=1", "t=2", "s=3")
	require.Equal(t, "first", g.request(t, "", set))
	for range busyInFlight {
		_, label := g.openFor(t, other, set)
		require.Equal(t, "first", label)
	}
	require.Equal(t, map[string]int{"first": busyInFlight}, inFlight(g.Transport))
	require.Len(t, g.picks, 2, "each model has its rule")

	g.open(t, set)
	require.Len(t, g.picks, 3, "a request for the first model finds the replica of its rule busy with the requests for the other")
	require.Equal(t, map[string]int{"first": busyInFlight + 1}, inFlight(g.Transport))
}

// A request that finds the rule that covers it busy asks at once: it does
// not go by a rule of fewer members. The answer is kept under the members
// that it states, as any answer is, and leaves the busy rule as it is when
// those are others.
func TestABusyRuleLeavesItsRequestsToTheGateway(t *testing.T) {
	g := newRoutedGateway("fewer", "picked")
	g.states(t, "p t")
	tools, prefix := hinted("p=1", "t=2", "s=9"), hinted("p=1", "t=2", "s=3")
	require.Equal(t, "fewer", g.request(t, "", tools))

	g.serves("fewer", http.StatusPreconditionFailed, names("first", limitedRule))
	for range busyInFlight {
		_, label := g.open(t, prefix)
		require.Equal(t, "first", label)
	}
	g.reply = nil
	require.Equal(t, map[string][]string{"pt(1,2)": {"fewer"}, "pts(1,2,3)": {"first"}}, held(g.Transport))
	require.Len(t, g.picks, 1)

	_, label := g.open(t, prefix)
	require.Equal(t, "picked", label, "the request goes where the gateway picks, not by the rule of fewer members")
	require.Len(t, g.picks, 2)
	require.Equal(t, map[string][]string{"pt(1,2)": {"picked"}, "pts(1,2,3)": {"first"}}, held(g.Transport), "the answer is kept under the members that it states")
}

// Of the requests that find a rule with a lifetime at one moment, as many go
// by it as its replica has room for, and the others ask the gateway: each
// counts on the replica before the next one decides.
func TestRequestsAtOneMomentFillARuleAndThenAsk(t *testing.T) {
	const burst = 16
	g := newRoutedGateway("first")
	g.states(t, limitedRule)
	set := hinted("p=1", "t=2", "s=3")
	g.request(t, "", set)

	var wg sync.WaitGroup
	for range burst {
		wg.Go(func() {
			req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
			if err != nil {
				return
			}
			req.Header.Set(modelHeader, sealTestModel)
			req.Header.Set(hintsHeader, set)
			g.RoundTrip(req)
		})
	}
	wg.Wait()
	require.Equal(t, map[string]int{"first": burst}, inFlight(g.Transport))
	require.Len(t, g.picks, 1+burst-busyInFlight, "the requests that the replica has no room for ask the gateway")
}
