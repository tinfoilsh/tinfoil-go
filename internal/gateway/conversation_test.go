package gateway

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// conversationTurns is how many later turns of a conversation a test sends.
// A choice at random among three replicas keeps them on one about once in
// three thousand million runs.
const conversationTurns = 20

// A request that names a conversation and that a replica serves by a rule
// which covers other conversations too keeps its conversation on that
// replica: its later turns go there without asking, whatever other replicas
// the rule lists.
func TestAConversationKeepsTheReplicaThatServedIt(t *testing.T) {
	g := newRulesGateway(t)
	tr := g.client()
	first, second, keyed := hinted("p=1", "t=2", "s=3", "u=4", "c=5"), hinted("p=1", "t=2", "s=3", "u=8", "c=9"), hinted("p=1", "t=2", "s=3", "k=7")
	replicas := []string{"ra", "rb", "rc"}

	g.answers(func(string) http.Header { return names("ra", limitedRule, "rb", "rc") }, nil)
	require.Equal(t, "ra", g.get(t, tr, first))
	require.Equal(t, map[string][]string{"pts(1,2,3)": replicas, "ptskuc(1,2,3,-,4,5)": {"ra"}}, held(tr), "the conversation of the request that got the answer is kept on the answer's replica")

	served := map[string]string{first: "ra"}
	for _, conversation := range []string{second, keyed} {
		served[conversation] = g.get(t, tr, conversation)
		require.Contains(t, replicas, served[conversation], "another conversation of the rule goes to one of its replicas")
	}
	require.Equal(t, map[string][]string{"pts(1,2,3)": replicas, "ptskuc(1,2,3,-,4,5)": {"ra"}, "ptskuc(1,2,3,-,8,9)": {served[second]}, "ptskuc(1,2,3,7,-,-)": {served[keyed]}}, held(tr), "and is kept on the one that served it")

	for range conversationTurns {
		for conversation, label := range served {
			require.Equal(t, label, g.get(t, tr, conversation), "the later turns of a conversation stay on its replica")
		}
	}
	require.Equal(t, 1, g.asked(), "and none of them asks for a replica")
}

// A conversation is kept on its replica without a lifetime: its later turns
// go there after the lifetime of the rule that its first turn was sent by,
// when another conversation of that rule asks for a replica.
func TestAConversationKeepsItsReplicaPastTheLifetimeOfItsRule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conversation, other := hinted("p=1", "t=2", "s=3", "c=5"), hinted("p=1", "t=2", "s=3", "c=6")
		g := newRoutedGateway("first", "second")
		g.states(t, limitedRule)
		require.Equal(t, "first", g.request(t, "", conversation))

		time.Sleep(2 * maxLifetimeSeconds * time.Second)
		require.Equal(t, "first", g.request(t, "", conversation))
		require.Len(t, g.picks, 1)
		require.Equal(t, "second", g.request(t, "", other))
		require.Len(t, g.picks, 2)
	})
}

// overlapping sends two requests for sealTestModel with the cache hints
// through g at one moment: both have reached a replica, and wait there,
// before either is answered. Each response that is then sent on answers
// answers one of the requests that wait at a replica, and a request that
// reaches a replica once answers is closed is answered as g answers. The two
// requests have ended once wait returns.
func (g *routedGateway) overlapping(t *testing.T, hints string) (answers chan<- *http.Response, wait func()) {
	t.Helper()
	held := make(chan *http.Response)
	g.through(func(string, *http.Request) (*http.Response, error) { return <-held, nil })
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
			if err != nil {
				return
			}
			req.Header.Set(modelHeader, sealTestModel)
			req.Header.Set(hintsHeader, hints)
			if resp, err := g.RoundTrip(req); err == nil {
				resp.Body.Close()
			}
		})
	}
	synctest.Wait()
	return held, wg.Wait
}

// A conversation keeps the rule that it has. Of two of its requests that are
// in flight at one moment, the response to one can state the rule of the
// conversation, or a seal redirect can move it: the response to the other,
// which the rule of the prefix sent, then leaves that rule as it is. A rule
// whose lifetime is over is none, and the replica that served the other
// request takes its place, without a lifetime.
func TestAConversationKeepsTheRuleThatItHas(t *testing.T) {
	const own = "ptskuc(1,2,3,-,-,5)"
	conversation := hinted("p=1", "t=2", "s=3", "c=5")
	stating := func(status int, answer http.Header) *http.Response {
		resp := newResponse(status, "")
		resp.Header = answer
		return resp
	}

	t.Run("a list that a response stated", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := newRoutedGateway("first")
			g.states(t, limitedRule)
			answers, wait := g.overlapping(t, conversation)
			answers <- stating(http.StatusNoContent, names("first", "p t s k u c", "second", "third"))
			synctest.Wait()
			require.Equal(t, []string{"first", "second", "third"}, held(g.Transport)[own])
			answers <- stating(http.StatusNoContent, nil)
			wait()
			require.Equal(t, map[string][]string{"pts(1,2,3)": {"first"}, own: {"first", "second", "third"}}, held(g.Transport))
		})
	})

	t.Run("a replica that a seal redirect named", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := newRoutedGateway("first")
			g.states(t, limitedRule)
			answers, wait := g.overlapping(t, conversation)
			answers <- stating(http.StatusPreconditionFailed, names("second", "p t s k u c"))
			synctest.Wait()
			require.Equal(t, []string{"second"}, held(g.Transport)[own])
			// The request that was moved, and the one that was not.
			for range 2 {
				answers <- stating(http.StatusNoContent, nil)
			}
			wait()
			require.Equal(t, map[string][]string{"pts(1,2,3)": {"first"}, own: {"second"}}, held(g.Transport))
		})
	})

	t.Run("a rule whose lifetime is over", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const short = "p t s k u c; max-age=60"
			g := newRoutedGateway("first")
			g.states(t, limitedRule)
			answers, wait := g.overlapping(t, conversation)
			answers <- stating(http.StatusNoContent, names("first", short, "second", "third"))
			synctest.Wait()
			require.Equal(t, []string{"first", "second", "third"}, held(g.Transport)[own])

			time.Sleep(time.Minute)
			answers <- stating(http.StatusNoContent, nil)
			wait()
			require.Equal(t, map[string][]string{"pts(1,2,3)": {"first"}, own: {"first"}}, held(g.Transport))

			close(answers)
			picks := len(g.picks)
			time.Sleep(2 * maxLifetimeSeconds * time.Second)
			require.Equal(t, "first", g.request(t, "", conversation), "the replica that took the rule's place has no lifetime")
			require.Len(t, g.picks, picks)
		})
	})
}

// The gateway's own rule on the response that keeps a conversation on its
// replica is read after that: a rule for the conversation alone replaces the
// one replica by its list, and any other rule leaves the conversation where
// it is.
func TestAResponseThatStatesARuleForItsConversationReplacesTheReplica(t *testing.T) {
	g := newRulesGateway(t)
	tr := g.client()
	listed, moved, unread := hinted("p=1", "t=2", "s=3", "c=5"), hinted("p=1", "t=2", "s=3", "c=6"), hinted("p=1", "t=2", "s=3", "c=7")
	g.answers(func(string) http.Header { return names("ra", limitedRule) }, func(label, hints string) http.Header {
		if label == "ra" && hints == moved {
			return names("rb", limitedRule, "ra")
		}
		return nil
	})
	g.states(func(label, hints string) http.Header {
		switch hints {
		case listed:
			return names(label, "p t s k u c", "rb", "rc")
		case unread:
			return names(label, "p t s k u c; max-age=0", "rb", "rc")
		}
		return names(label, limitedRule, "rd")
	})

	require.Equal(t, "ra", g.get(t, tr, listed))
	require.Equal(t, map[string][]string{"pts(1,2,3)": {"ra"}, "ptskuc(1,2,3,-,-,5)": {"ra", "rb", "rc"}}, held(tr), "the response's rule for the conversation gives it the replica that served it and the listed ones")

	require.Equal(t, "ra", g.get(t, tr, unread))
	require.Equal(t, []string{"ra"}, held(tr)["ptskuc(1,2,3,-,-,7)"], "a rule that does not read leaves the conversation on its replica")

	require.Equal(t, "rb", g.get(t, tr, moved))
	require.Equal(t, map[string][]string{"pts(1,2,3)": {"rb", "rd"}, "ptskuc(1,2,3,-,-,5)": {"ra", "rb", "rc"}, "ptskuc(1,2,3,-,-,6)": {"rb"}, "ptskuc(1,2,3,-,-,7)": {"ra"}}, held(tr), "a conversation that a seal redirect moves is kept on the replica that then served it, and a response's rule for the prefix leaves it there")
	require.Equal(t, 1, g.asked())
}

// Nothing is kept for the conversation of a request that was sent by a rule
// for its conversation alone, whose replicas stay as the gateway listed
// them, of a request that names no conversation, or of a request that no
// replica served: one that a seal redirect answers and that cannot be sent
// again.
func TestARequestThatKeepsNoConversation(t *testing.T) {
	t.Run("sent by a rule of every member", func(t *testing.T) {
		g := newRulesGateway(t)
		tr := g.client()
		g.answers(func(string) http.Header { return names("ra", "p t s k u c", "rb", "rc") }, nil)
		require.Equal(t, "ra", g.get(t, tr, hinted("p=1", "t=2", "s=3", "u=4", "c=5")))
		require.Equal(t, map[string][]string{"ptskuc(1,2,3,-,4,5)": {"ra", "rb", "rc"}}, held(tr))
	})

	t.Run("names no conversation", func(t *testing.T) {
		g := newRulesGateway(t)
		tr := g.client()
		g.answers(func(string) http.Header { return names("ra", limitedRule) }, nil)
		for _, request := range []string{hinted("p=1", "t=2", "s=3", "u=4"), hinted("p=1", "t=2", "s=3")} {
			require.Equal(t, "ra", g.get(t, tr, request))
		}
		require.Equal(t, map[string][]string{"pts(1,2,3)": {"ra"}}, held(tr))
		require.Equal(t, 1, g.asked())
	})

	t.Run("a seal redirect that the request cannot follow", func(t *testing.T) {
		g := newRulesGateway(t)
		tr := g.client()
		g.answers(func(string) http.Header { return names("ra", limitedRule) }, nil)
		require.Equal(t, "ra", g.get(t, tr, hinted("p=1", "t=2", "s=3")))
		g.answers(nil, func(string, string) http.Header { return names("rb", "p t s k u c") })
		// A body that cannot be read again.
		req, err := http.NewRequest(http.MethodPost, g.URL+"/v1/audio/speech", io.MultiReader(strings.NewReader("sound")))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set(modelHeader, sealTestModel)
		req.Header.Set(hintsHeader, hinted("p=1", "t=2", "s=3", "c=5"))
		resp, err := tr.RoundTrip(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusPreconditionFailed, resp.StatusCode)
		require.Equal(t, map[string][]string{"pts(1,2,3)": {"ra"}}, held(tr))
	})
}
