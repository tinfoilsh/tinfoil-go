package gateway

import (
	"crypto/subtle"
	"slices"
	"strings"
	"time"
)

// sealReplicasLifetime bounds how long a replica that joins a caller's
// replicas is left out of the client's picks; a 412 renews them sooner.
const sealReplicasLifetime = 5 * time.Minute

// callerReplicas are the replicas that a gateway named as serving a model to
// the caller with this authorization.
type callerReplicas struct {
	authorization string
	hosts         map[string]bool
	expires       time.Time
}

// rememberReplicas keeps the replicas that a 412 names for the caller.
func (t *Transport) rememberReplicas(model, authorization string, named []string) {
	if len(named) == 0 {
		return
	}
	hosts := map[string]bool{}
	for _, host := range strings.Split(strings.Join(named, ","), ",") {
		hosts[strings.TrimSpace(host)] = true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sealable == nil {
		t.sealable = map[string]callerReplicas{}
	}
	t.sealable[model] = callerReplicas{authorization, hosts, time.Now().Add(sealReplicasLifetime)}
}

// callerHosts returns the hosts among the replicas remembered for the caller,
// and hosts itself when none is: the gateway's answer narrows the choice among
// the catalog's hosts, and never adds one.
func (t *Transport) callerHosts(model, authorization string, hosts []string) []string {
	t.mu.Lock()
	known := t.sealable[model]
	t.mu.Unlock()
	if !time.Now().Before(known.expires) || subtle.ConstantTimeCompare([]byte(known.authorization), []byte(authorization)) != 1 {
		return hosts
	}
	if named := slices.DeleteFunc(slices.Clone(hosts), func(host string) bool { return !known.hosts[host] }); len(named) > 0 {
		return named
	}
	return hosts
}
