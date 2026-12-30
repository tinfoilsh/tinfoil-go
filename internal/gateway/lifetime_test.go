package gateway

import (
	"context"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// ruleLifetime is the lifetime that the rules of these tests state, and
// limitedRule a rule of a prompt prefix that states it.
const (
	ruleLifetime = 300 * time.Second
	limitedRule  = "p t s; max-age=300"
)

// states makes g answer every request for a replica with the rule that
// stated writes as ruleHeader does, and with the further replicas also.
func (g *routedGateway) states(t *testing.T, stated string, also ...string) {
	t.Helper()
	covers, _, lifetime, ok := sealRule(http.Header{ruleHeader: {stated}})
	require.True(t, ok, "the rule %q does not read", stated)
	ask := g.ask
	g.ask = func(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (selection, error) {
		selected, err := ask(ctx, c, nonce, exclude, verified)
		selected.covers, selected.also, selected.lifetime = covers, also, lifetime
		return selected, err
	}
}

// serves makes the replica label answer g's requests with status and the
// headers answer, from now on.
func (g *routedGateway) serves(label string, status int, answer http.Header) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reply = func(served string) *http.Response {
		if served != label {
			return nil
		}
		resp := newResponse(status, "")
		resp.Header = answer.Clone()
		return resp
	}
}

// A rule can state a lifetime behind its members: a number of seconds, in
// decimal digits without a sign or a leading zero, from one second to a day.
// A rule without one reads as it did.
func TestTheLifetimeOfARuleIsRead(t *testing.T) {
	prefix := hintBit(0) | hintBit(1) | hintBit(2)
	for stated, want := range map[string]struct {
		covers   hintSet
		lifetime time.Duration
	}{
		"p t s":                    {prefix, 0},
		limitedRule:                {prefix, ruleLifetime},
		"p t s; max-age=1":         {prefix, time.Second},
		"p t s; max-age=86400":     {prefix, 24 * time.Hour},
		"p t s k u c; max-age=300": {allHints, ruleLifetime},
		"c; max-age=10":            {hintBit(5), 10 * time.Second},
	} {
		covers, also, lifetime, ok := sealRule(http.Header{ruleHeader: {stated}, alsoHeader: {"rb, rc"}})
		require.True(t, ok, stated)
		require.Equal(t, want.covers, covers, stated)
		require.Equal(t, want.lifetime, lifetime, stated)
		require.Equal(t, []string{"rb", "rc"}, also, stated)
	}
}

// unreadLifetimes are rules whose lifetime does not read as one is written.
var unreadLifetimes = map[string]string{
	"zero":                             "p t s; max-age=0",
	"a leading zero":                   "p t s; max-age=0300",
	"a second above the maximum":       "p t s; max-age=86401",
	"a number that no integer holds":   "p t s; max-age=99999999999999999999",
	"a plus sign":                      "p t s; max-age=+300",
	"a minus sign":                     "p t s; max-age=-300",
	"the parameter twice":              "p t s; max-age=300; max-age=300",
	"a second parameter":               "p t s; max-age=300; x=1",
	"another parameter":                "p t s; x=300",
	"a parameter without members":      "; max-age=300",
	"a parameter alone":                "max-age=300",
	"no space after the semicolon":     "p t s;max-age=300",
	"a space before the semicolon":     "p t s ; max-age=300",
	"two spaces after the semicolon":   "p t s;  max-age=300",
	"a unit after the number":          "p t s; max-age=300s",
	"a space after the number":         "p t s; max-age=300 ",
	"a member after the number":        "p t s; max-age=300 k",
	"no number":                        "p t s; max-age=",
	"a fraction":                       "p t s; max-age=300.0",
	"an exponent":                      "p t s; max-age=3e2",
	"digits that are not decimal ones": "p t s; max-age=３００",
	"the parameter's name in capitals": "p t s; Max-Age=300",
	"a semicolon alone":                "p t s; ",
	"an unknown member before it":      "p x; max-age=300",
}

// A lifetime that does not read as one makes the rule one that does not
// read: the answer then states no rule, no further replica and no lifetime,
// as an answer does whose lifetime reads and whose list does not.
func TestALifetimeThatDoesNotReadIsNoRule(t *testing.T) {
	unread := map[string]http.Header{"a list that does not read": {ruleHeader: {limitedRule}, alsoHeader: {"rb,rc"}}}
	for name, stated := range unreadLifetimes {
		unread[name] = http.Header{ruleHeader: {stated}, alsoHeader: {"rb, rc"}}
	}
	for name, answer := range unread {
		covers, also, lifetime, ok := sealRule(answer)
		require.False(t, ok, name)
		require.Equal(t, allHints, covers, name)
		require.Zero(t, lifetime, name)
		require.Empty(t, also, name)
	}
}

// An answer to a request for a replica, and a seal redirect, whose rule
// states a lifetime that does not read is one replica for the requests with
// the same value of every member, for good. The response of a served request
// that states such a rule changes nothing.
func TestAnAnswerWhoseLifetimeDoesNotReadNamesOneReplica(t *testing.T) {
	const own = "ptskuc(1,2,3,-,4,-)"
	request := hinted("p=1", "t=2", "s=3", "u=4")
	for name, stated := range unreadLifetimes {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := newRoutedGateway("first")
				ask := g.ask
				g.ask = func(ctx context.Context, c caller, nonce []byte, exclude, verified []string) (selection, error) {
					selected, err := ask(ctx, c, nonce, exclude, verified)
					selected.covers, selected.also, selected.lifetime, _ = sealRule(names(selected.label, stated, "listed"))
					return selected, err
				}
				require.Equal(t, "first", g.request(t, "", request))
				require.Equal(t, map[string][]string{own: {"first"}}, held(g.Transport), "the answer to a request for a replica")
				time.Sleep(2 * maxLifetimeSeconds * time.Second)
				require.Equal(t, "first", g.request(t, "", request), "the rule has no lifetime")
				require.Len(t, g.picks, 1)
			})
			synctest.Test(t, func(t *testing.T) {
				g := newRoutedGateway("first")
				g.states(t, "p t s")
				require.Equal(t, "first", g.request(t, "", request))

				g.serves("first", http.StatusNoContent, names("first", stated, "listed"))
				require.Equal(t, "first", g.request(t, "", request))
				require.Equal(t, map[string][]string{"pts(1,2,3)": {"first"}}, held(g.Transport), "the response of a served request")

				g.serves("first", http.StatusPreconditionFailed, names("moved", stated, "listed"))
				require.Equal(t, "moved", g.request(t, "", request))
				require.Equal(t, map[string][]string{"pts(1,2,3)": {"first"}, own: {"moved"}}, held(g.Transport), "a seal redirect")
				time.Sleep(2 * maxLifetimeSeconds * time.Second)
				require.Equal(t, "moved", g.request(t, "", request), "the rule has no lifetime")
				require.Len(t, g.picks, 1)
			})
		})
	}
}

// A rule that states a lifetime covers requests for that long from its
// answer on. A request after that asks the gateway as one that no rule
// covers, and the lifetime of the answer's rule starts with that answer.
func TestARuleIsFollowedForItsLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set, other := hinted("p=1", "t=2", "s=3", "u=4"), hinted("p=1", "t=2", "s=3", "u=8")
		g := newRoutedGateway("first", "second")
		g.states(t, limitedRule)
		require.Equal(t, "first", g.request(t, "", set))

		time.Sleep(ruleLifetime - time.Second)
		require.Equal(t, "first", g.request(t, "", other), "a request that the rule covers, before its lifetime is over")
		require.Len(t, g.picks, 1, "asks for no replica")

		time.Sleep(time.Second)
		require.Equal(t, "second", g.request(t, "", other), "once the lifetime is over the client asks")
		require.Len(t, g.picks, 2)
		require.Equal(t, map[string][]string{"pts(1,2,3)": {"second"}}, held(g.Transport), "and the answer takes the rule's place")

		time.Sleep(ruleLifetime - time.Second)
		require.Equal(t, "second", g.request(t, "", set), "for a lifetime that starts with that answer")
		require.Len(t, g.picks, 2)
		time.Sleep(time.Second)
		g.request(t, "", set)
		require.Len(t, g.picks, 3)
	})
}

// An answer for the members and the values of a rule replaces the rule and
// starts its lifetime again: the response of a served request and a seal
// redirect as an answer to a request for a replica. One that states no
// lifetime leaves a rule that does not end.
func TestAnAnswerStartsTheLifetimeOfItsRuleAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := hinted("p=1", "t=2", "s=3")
		g := newRoutedGateway("first", "last")
		g.states(t, limitedRule)
		require.Equal(t, "first", g.request(t, "", set))

		time.Sleep(ruleLifetime - time.Second)
		g.serves("first", http.StatusNoContent, names("first", limitedRule))
		require.Equal(t, "first", g.request(t, "", set))
		g.reply = nil
		time.Sleep(ruleLifetime - time.Second)
		require.Equal(t, "first", g.request(t, "", set), "the response of a served request that states the rule starts its lifetime again")
		require.Len(t, g.picks, 1)
		time.Sleep(time.Second)
		require.Equal(t, "last", g.request(t, "", set), "which ends as the first did")
		require.Len(t, g.picks, 2)

		time.Sleep(ruleLifetime - time.Second)
		g.serves("last", http.StatusPreconditionFailed, names("moved", limitedRule))
		require.Equal(t, "moved", g.request(t, "", set))
		g.reply = nil
		time.Sleep(ruleLifetime - time.Second)
		require.Equal(t, "moved", g.request(t, "", set), "a seal redirect that states the rule starts its lifetime again")
		require.Len(t, g.picks, 2)
		time.Sleep(time.Second)
		require.Equal(t, "last", g.request(t, "", set), "which ends too")
		require.Len(t, g.picks, 3)

		g.serves("last", http.StatusNoContent, names("last", "p t s"))
		require.Equal(t, "last", g.request(t, "", set))
		g.reply = nil
		time.Sleep(2 * maxLifetimeSeconds * time.Second)
		require.Equal(t, "last", g.request(t, "", set), "an answer without a lifetime leaves a rule that does not end")
		require.Len(t, g.picks, 3)
	})
}

// An answer that states another lifetime for a rule gives the rule that
// lifetime, shorter or longer than the one that it had.
func TestAnAnswerThatStatesAnotherLifetimeGivesItToTheRule(t *testing.T) {
	const shorter, shorterRule = time.Minute, "p t s; max-age=60"
	synctest.Test(t, func(t *testing.T) {
		set := hinted("p=1", "t=2", "s=3")
		g := newRoutedGateway("first", "second", "last")
		g.states(t, limitedRule)
		require.Equal(t, "first", g.request(t, "", set))

		g.serves("first", http.StatusNoContent, names("first", shorterRule))
		require.Equal(t, "first", g.request(t, "", set))
		g.reply = nil
		time.Sleep(shorter - time.Second)
		require.Equal(t, "first", g.request(t, "", set))
		require.Len(t, g.picks, 1)
		time.Sleep(time.Second)
		require.Equal(t, "second", g.request(t, "", set), "the rule ends with the shorter lifetime that an answer stated last")
		require.Len(t, g.picks, 2)

		g.serves("second", http.StatusNoContent, names("second", shorterRule))
		require.Equal(t, "second", g.request(t, "", set))
		time.Sleep(shorter - time.Second)
		g.serves("second", http.StatusNoContent, names("second", limitedRule))
		require.Equal(t, "second", g.request(t, "", set))
		g.reply = nil
		time.Sleep(ruleLifetime - time.Second)
		require.Equal(t, "second", g.request(t, "", set), "and lasts for the longer one that an answer stated last")
		require.Len(t, g.picks, 2)
		time.Sleep(time.Second)
		require.Equal(t, "last", g.request(t, "", set))
		require.Len(t, g.picks, 3)
	})
}

// The response of a served request whose rule does not read leaves the rule
// that its request was sent by as it is, with its replicas and its lifetime,
// which neither starts again nor ends.
func TestAResponseWhoseRuleDoesNotReadLeavesTheLifetimeOfARule(t *testing.T) {
	const elapsed = 100 * time.Second
	for name, stated := range map[string]http.Header{
		"a lifetime that does not read": names("first", unreadLifetimes["zero"], "listed"),
		"members that do not read":      names("first", "p x; max-age=60", "listed"),
		"a list that does not read":     {sealHeader: {"first"}, ruleHeader: {"p t s; max-age=60"}, alsoHeader: {"listed,other"}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				set := hinted("p=1", "t=2", "s=3")
				g := newRoutedGateway("first", "second")
				g.states(t, limitedRule)
				require.Equal(t, "first", g.request(t, "", set))

				time.Sleep(elapsed)
				g.serves("first", http.StatusNoContent, stated)
				require.Equal(t, "first", g.request(t, "", set))
				g.reply = nil
				require.Equal(t, map[string][]string{"pts(1,2,3)": {"first"}}, held(g.Transport))

				time.Sleep(ruleLifetime - elapsed - time.Second)
				require.Equal(t, "first", g.request(t, "", set), "the rule lasts for its lifetime")
				require.Len(t, g.picks, 1)
				time.Sleep(time.Second)
				require.Equal(t, "second", g.request(t, "", set), "and no longer")
				require.Len(t, g.picks, 2)
			})
		})
	}
}

// A rule that loses a replica that does not verify keeps its lifetime.
func TestARuleThatLosesAReplicaKeepsItsLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := hinted("p=1", "t=2", "s=3")
		g := newRoutedGateway("first", "last")
		g.states(t, limitedRule, "second", "third")
		g.broken["second"] = true
		answered := time.Now()
		require.Equal(t, "first", g.request(t, "", set))
		for sent := 0; g.verifications["second"] == 0; sent++ {
			require.Less(t, sent, listedRequests, "no request chose the replica")
			require.NotEqual(t, "second", g.request(t, "", set))
		}
		require.Equal(t, map[string][]string{"pts(1,2,3)": {"first", "third"}}, held(g.Transport))

		time.Sleep(time.Until(answered.Add(ruleLifetime - time.Second)))
		require.NotEqual(t, "last", g.request(t, "", set))
		require.Len(t, g.picks, 1)
		time.Sleep(time.Second)
		require.Equal(t, "last", g.request(t, "", set), "the rule ends when its lifetime is over")
		require.Len(t, g.picks, 2)
	})
}

// A rule that states no lifetime does not end.
func TestARuleWithoutALifetimeDoesNotEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set := hinted("p=1", "t=2", "s=3")
		g := newRoutedGateway("first", "second")
		g.states(t, "p t s")
		require.Equal(t, "first", g.request(t, "", set))
		time.Sleep(2 * maxLifetimeSeconds * time.Second)
		require.Equal(t, "first", g.request(t, "", set))
		require.Len(t, g.picks, 1)
	})
}

// A request that a rule covered until its lifetime was over is sent by the
// rule of fewer members that covers it, and asks for no replica.
func TestARuleWhoseLifetimeIsOverLeavesTheRulesOfFewerMembers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tools, prefix := hinted("p=1", "t=2", "s=9"), hinted("p=1", "t=2", "s=3")
		g := newRoutedGateway("first")
		g.states(t, "p t")
		require.Equal(t, "first", g.request(t, "", tools))

		g.serves("first", http.StatusPreconditionFailed, names("second", limitedRule))
		require.Equal(t, "second", g.request(t, "", prefix))
		g.reply = nil
		require.Equal(t, map[string][]string{"pt(1,2)": {"first"}, "pts(1,2,3)": {"second"}}, held(g.Transport))

		time.Sleep(ruleLifetime - time.Second)
		require.Equal(t, "second", g.request(t, "", prefix), "the rule of more members comes first while it lasts")
		time.Sleep(time.Second)
		require.Equal(t, "first", g.request(t, "", prefix), "and the rule of fewer members after that")
		require.Equal(t, map[string][]string{"pt(1,2)": {"first"}}, held(g.Transport), "a rule whose lifetime is over leaves the table")
		require.Len(t, g.picks, 1)
	})
}

// A request for a replica reads the lifetime of the rule that its answer
// states.
func TestFetchReplicaReadsTheLifetimeOfARule(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	stated := limitedRule
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		resp := newResponse(http.StatusOK, "document")
		resp.Header = names("ra", stated, "rb")
		return resp, nil
	})
	selected, err := fetchReplica(context.Background(), "https://gateway.example", caller{model: "m"}, nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, selection{label: "ra", entry: CatalogEntry{Hosts: []string{"ra"}}, doc: []byte("document"), covers: hintBit(0) | hintBit(1) | hintBit(2), also: []string{"rb"}, lifetime: ruleLifetime}, selected)

	stated = unreadLifetimes["zero"]
	selected, err = fetchReplica(context.Background(), "https://gateway.example", caller{model: "m"}, nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, selection{label: "ra", entry: CatalogEntry{Hosts: []string{"ra"}}, doc: []byte("document"), covers: allHints}, selected)
}
