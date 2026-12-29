package gateway

import (
	"io"
	"net/http"
	"strings"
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
