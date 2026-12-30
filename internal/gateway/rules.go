package gateway

import (
	"math/bits"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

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
	// lifetimeParameter leads, behind the members of a rule in ruleHeader,
	// the rule's lifetime: for how many seconds from its answer on the rule
	// holds. A rule without it holds until an answer replaces it.
	lifetimeParameter = "; max-age="
	// minLifetimeSeconds and maxLifetimeSeconds bound the lifetime that a
	// rule can state: a second and a day.
	minLifetimeSeconds = 1
	maxLifetimeSeconds = 86400
	// conversationLetters are the members of the cache hints that name a
	// conversation: a request that carries one of them is a turn of it.
	conversationLetters = "kc"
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

// conversation reports whether a request with these values names a
// conversation.
func (v hintValues) conversation() bool {
	for member, letter := range hintLetters {
		if v[member] != "" && strings.ContainsRune(conversationLetters, letter) {
			return true
		}
	}
	return false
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

// ruleEntry is what a Transport keeps of a routing rule: the replicas that
// the gateway named for it, the answer's own first, and when the rule's
// lifetime is over, which is the zero time for a rule without one.
type ruleEntry struct {
	replicas []replica
	expires  time.Time
}

// limited reports whether the entry's rule has a lifetime.
func (e ruleEntry) limited() bool { return !e.expires.IsZero() }

// expired reports whether the lifetime of the entry's rule is over.
func (e ruleEntry) expired() bool {
	return e.limited() && !time.Now().Before(e.expires)
}

// rules is the table of routing rules that a gateway's answers gave: for
// each rule the replicas that the gateway named for it, the answer's own
// first. Its zero value is an empty table.
type rules struct {
	entries table[ruleKey, ruleEntry]
	// held has the bit of every set of members that a rule was stored
	// under.
	held atomic.Uint64
}

// find returns the entry of the rule that covers a request for model with
// values, and the key that the table holds it under: of the rules that
// match, the first in ruleOrder. A rule whose lifetime is over matches no
// request, and leaves the table.
func (r *rules) find(model string, values hintValues) (ruleKey, ruleEntry, bool) {
	held := r.held.Load()
	for _, covers := range ruleOrder {
		if held&(1<<covers) == 0 {
			continue
		}
		key := ruleKeyOf(model, covers, values)
		kept, ok := r.entries.load(key)
		if !ok {
			continue
		}
		if !kept.expired() {
			return key, kept, true
		}
		// An answer may have replaced the rule since it was loaded.
		r.entries.change(key, func(kept ruleEntry) (ruleEntry, bool) { return kept, !kept.expired() })
	}
	return ruleKey{}, ruleEntry{}, false
}

// store holds replicas, up to maxReplicas of them, as the replicas of the
// rule under key, in place of the ones that it had. The rule holds for
// lifetime from now on, or until it is replaced when lifetime is zero.
func (r *rules) store(key ruleKey, replicas []replica, lifetime time.Duration) {
	r.put(key, replicas, lifetime, func(ruleEntry) bool { return false })
}

// offer holds replicas as the replicas of the rule under key, without a
// lifetime, unless the table holds that rule: a rule that is there stays as
// it is, with its replicas and its lifetime. A rule whose lifetime is over
// is not there. Whether the rule is there is decided in the step that holds
// the replicas.
func (r *rules) offer(key ruleKey, replicas []replica) {
	r.put(key, replicas, 0, func(held ruleEntry) bool { return !held.expired() })
}

// put holds replicas as store does, unless the table holds a rule under key
// that keep accepts, which then stays as it is.
func (r *rules) put(key ruleKey, replicas []replica, lifetime time.Duration, keep func(ruleEntry) bool) {
	// The values are parts of a request's header, which the table must not
	// keep whole.
	for member, value := range key.values {
		key.values[member] = strings.Clone(value)
	}
	kept := ruleEntry{replicas: replicas[:min(len(replicas), maxReplicas)]}
	if lifetime > 0 {
		kept.expires = time.Now().Add(lifetime)
	}
	r.held.Or(1 << key.covers)
	r.entries.putUnless(key, kept, maxRules, keep)
}

// correct stores a gateway's answer to a request that was sent by the rule
// under sent: replicas under key, for lifetime. It drops the rule under sent
// when the answer shows it wrong, and keeps it when the answer is an
// exception inside it, which is a rule that covers every member of sent and
// more.
func (r *rules) correct(sent, key ruleKey, replicas []replica, lifetime time.Duration) {
	r.store(key, replicas, lifetime)
	if exception := sent.covers != key.covers && sent.covers&key.covers == sent.covers; sent != key && !exception {
		r.entries.drop(sent)
	}
}

// forget removes failed, a replica that no longer verifies, from the rule
// under key, and the rule when it has no other replica.
func (r *rules) forget(key ruleKey, failed replica) {
	r.entries.change(key, func(kept ruleEntry) (ruleEntry, bool) {
		kept.replicas = slices.DeleteFunc(slices.Clone(kept.replicas), func(other replica) bool { return other == failed })
		return kept, len(kept.replicas) > 0
	})
}

// sealRule reads the routing rule of a gateway's answer that names a
// replica: the members that the rule covers, the labels of the rule's
// further replicas, and the rule's lifetime, which is zero for a rule that
// states none. An answer without a rule, or whose rule, lifetime or list
// does not read as one, has the rule allHints, no further replica and no
// lifetime, and sealRule reports that the answer states none.
func sealRule(answer http.Header) (hintSet, []string, time.Duration, bool) {
	rule, lists := answer.Values(ruleHeader), answer.Values(alsoHeader)
	if len(rule) != 1 || len(lists) > 1 {
		return allHints, nil, 0, false
	}
	letters, seconds, limited := strings.Cut(rule[0], lifetimeParameter)
	var lifetime time.Duration
	if limited {
		// ParseUint takes decimal digits alone, so no sign.
		n, err := strconv.ParseUint(seconds, 10, 64)
		if err != nil || strings.HasPrefix(seconds, "0") || n < minLifetimeSeconds || n > maxLifetimeSeconds {
			return allHints, nil, 0, false
		}
		lifetime = time.Duration(n) * time.Second
	}
	var covers hintSet
	next := 0
	for letter := range strings.SplitSeq(letters, " ") {
		// A letter that is unknown, repeated or out of order.
		member := strings.Index(hintLetters, letter)
		if len(letter) != 1 || member < next {
			return allHints, nil, 0, false
		}
		covers |= hintBit(member)
		next = member + 1
	}
	if len(lists) == 0 {
		return covers, nil, lifetime, true
	}
	also := strings.Split(lists[0], alsoSeparator)
	for _, label := range also {
		// A comma inside a value is a separator that is written otherwise.
		if strings.Contains(label, ",") || fetch.CheckHost(label) != nil {
			return allHints, nil, 0, false
		}
	}
	return covers, also, lifetime, true
}
