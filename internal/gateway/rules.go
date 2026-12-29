package gateway

import (
	"math/bits"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/tinfoilsh/tinfoil-go/internal/fetch"
)

const (
	// ruleHeader names, in a gateway's answer that names a replica, the
	// members of the cache hints that the answer's routing rule covers:
	// every request for the model with this request's values of those
	// members goes to the answer's replicas.
	ruleHeader = "X-Tinfoil-Seal-Rule"
	// alsoHeader lists the further replicas of the answer's routing rule.
	alsoHeader = "X-Tinfoil-Seal-Also"
	// alsoSeparator stands between the labels in alsoHeader.
	alsoSeparator = ", "
	// hintLetters are the members of the cache hints that a routing rule
	// can cover, in the order that rules are matched in.
	hintLetters = "ptskuc"
	// allHints is the rule of an answer that names none: one for requests
	// with the same value of every member.
	allHints hintSet = 1<<len(hintLetters) - 1
	// maxRules is how many routing rules a Transport keeps.
	maxRules = 1 << 16
)

// hintSet is a set of the members in hintLetters. The first of them has the
// highest bit, so that among sets of one size the greater one is the one
// whose first differing member comes earlier.
type hintSet uint8

func hintBit(member int) hintSet { return 1 << (len(hintLetters) - 1 - member) }

// hintValues holds the value of each member in hintLetters for a request, ""
// for a member that the request's cache hints do not carry.
type hintValues [len(hintLetters)]string

// values returns the value of each member of c's cache hints that a routing
// rule can cover. A request without cache hints carries none of them.
func (c caller) values() (values hintValues) {
	for member := range strings.SplitSeq(c.hints, hintsSeparator) {
		name, value, _ := strings.Cut(member, "=")
		if i := strings.Index(hintLetters, name); len(name) == 1 && i >= 0 {
			values[i] = value
		}
	}
	return values
}

// ruleKey is what a Transport keeps the replicas of a routing rule under:
// the model, the members that the rule covers, and the value of each of them
// in the requests that the rule is for. A member that the rule does not
// cover has no value, as one that those requests do not carry.
type ruleKey struct {
	model  string
	covers hintSet
	values hintValues
}

func ruleKeyOf(model string, covers hintSet, values hintValues) ruleKey {
	for member := range values {
		if covers&hintBit(member) == 0 {
			values[member] = ""
		}
	}
	return ruleKey{model, covers, values}
}

// ruleOrder lists the sets of members in the order that a lookup tries the
// rules that cover them in: more members before fewer, and among sets of one
// size the one whose first differing member comes earlier in hintLetters.
var ruleOrder = func() []hintSet {
	order := make([]hintSet, 0, allHints)
	for set := allHints; set > 0; set-- {
		order = append(order, set)
	}
	slices.SortStableFunc(order, func(a, b hintSet) int {
		return bits.OnesCount8(uint8(b)) - bits.OnesCount8(uint8(a))
	})
	return order
}()

// rules is the table of routing rules that a gateway's answers gave: for
// each rule the replicas that the gateway named for it, the answer's own
// first. Its zero value is an empty table.
type rules struct {
	entries table[ruleKey, []replica]
	// held has the bit of every set of members that a rule was stored
	// under.
	held atomic.Uint64
}

// find returns the replicas of the rule that covers a request for model with
// values, and the key that the table holds them under: of the rules that
// match, the first in ruleOrder.
func (r *rules) find(model string, values hintValues) (ruleKey, []replica, bool) {
	held := r.held.Load()
	for _, covers := range ruleOrder {
		if held&(1<<covers) == 0 {
			continue
		}
		key := ruleKeyOf(model, covers, values)
		if replicas, ok := r.entries.load(key); ok {
			return key, replicas, true
		}
	}
	return ruleKey{}, nil, false
}

// store holds replicas, up to maxReplicas of them, as the replicas of the
// rule under key, in place of the ones that it had.
func (r *rules) store(key ruleKey, replicas []replica) {
	// The values are parts of a request's header, which the table must not
	// keep whole.
	for member, value := range key.values {
		key.values[member] = strings.Clone(value)
	}
	r.held.Or(1 << key.covers)
	r.entries.put(key, replicas[:min(len(replicas), maxReplicas)], maxRules, false)
}

// correct stores a gateway's answer to a request that was sent by the rule
// under sent: replicas under key. It drops the rule under sent when the
// answer shows it wrong, and keeps it when the answer is an exception inside
// it, which is a rule that covers every member of sent and more.
func (r *rules) correct(sent, key ruleKey, replicas []replica) {
	r.store(key, replicas)
	if exception := sent.covers != key.covers && sent.covers&key.covers == sent.covers; sent != key && !exception {
		r.entries.drop(sent)
	}
}

// forget removes failed, a replica that no longer verifies, from the rule
// under key, and the rule when it has no other replica.
func (r *rules) forget(key ruleKey, failed replica) {
	r.entries.change(key, func(replicas []replica) ([]replica, bool) {
		replicas = slices.DeleteFunc(slices.Clone(replicas), func(kept replica) bool { return kept == failed })
		return replicas, len(replicas) > 0
	})
}

// sealRule reads the routing rule of a gateway's answer that names a
// replica: the members that the rule covers, and the labels of the rule's
// further replicas. An answer without a rule, or whose rule or list does not
// read as one, has the rule allHints and no further replica, and sealRule
// reports that the answer states none.
func sealRule(answer http.Header) (hintSet, []string, bool) {
	rule, lists := answer.Values(ruleHeader), answer.Values(alsoHeader)
	if len(rule) != 1 || len(lists) > 1 {
		return allHints, nil, false
	}
	var covers hintSet
	next := 0
	for letter := range strings.SplitSeq(rule[0], " ") {
		// A letter that is unknown, repeated or out of order.
		member := strings.Index(hintLetters, letter)
		if len(letter) != 1 || member < next {
			return allHints, nil, false
		}
		covers |= hintBit(member)
		next = member + 1
	}
	if len(lists) == 0 {
		return covers, nil, true
	}
	also := strings.Split(lists[0], alsoSeparator)
	for _, label := range also {
		// A comma inside a value is a separator that is written otherwise.
		if strings.Contains(label, ",") || fetch.CheckHost(label) != nil {
			return allHints, nil, false
		}
	}
	return covers, also, true
}
