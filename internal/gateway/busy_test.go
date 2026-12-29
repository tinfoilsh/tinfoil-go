package gateway

import (
	"net/http"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// A rule with a lifetime is used for a request only while one of its
// replicas holds fewer than two of the client's requests in flight. A
// request that finds them all busy asks the gateway as one that no rule
// covers, and the answer takes the rule's place when it states the rule's
// members. A replica that a request has left has room again.
func TestARuleWithALifetimeWhoseReplicasAreBusyAsksTheGateway(t *testing.T) {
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

// A rule with a lifetime and several replicas is used while one of them is
// not busy: a request goes to that one without asking, however many requests
// another holds.
func TestARuleWithALifetimeIsUsedWhileOneOfItsReplicasIsNotBusy(t *testing.T) {
	g := newRoutedGateway("first", "last")
	g.states(t, limitedRule)
	set := hinted("p=1", "t=2", "s=3")
	served := 0
	g.reply = func(label string) *http.Response {
		// The response to the request that makes the replica busy lists
		// another replica of the rule.
		if served++; served < busyInFlight {
			return nil
		}
		resp := newResponse(http.StatusNoContent, "")
		resp.Header = names(label, limitedRule, "second")
		return resp
	}
	for range busyInFlight {
		_, label := g.open(t, set)
		require.Equal(t, "first", label)
	}
	g.reply = nil
	require.Equal(t, map[string][]string{"pts(1,2,3)": {"first", "second"}}, held(g.Transport))

	for range busyInFlight {
		_, label := g.open(t, set)
		require.Equal(t, "second", label, "a request goes to the replica of the rule that is not busy")
	}
	require.Len(t, g.picks, 1, "without asking")

	_, label := g.open(t, set)
	require.Equal(t, "last", label, "and asks once every replica of the rule is busy")
	require.Len(t, g.picks, 2)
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
