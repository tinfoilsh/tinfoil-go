package gateway

import (
	"slices"
	"strings"
	"time"
)

const (
	// sealReplicasLifetime is how long picks stay within the replicas that a
	// 412 named, so that a replica that joins a caller's replicas later is
	// picked again. The next 412 replaces the list sooner.
	sealReplicasLifetime = 5 * time.Minute
	// maxCallerReplicas bounds the callers whose replicas are remembered.
	maxCallerReplicas = 1024
)

// modelCaller is a model as one caller uses it, by its authorization.
type modelCaller struct{ model, authorization string }

// callerReplicas are the replicas that a gateway named as serving a caller.
type callerReplicas struct {
	hosts   map[string]bool
	expires time.Time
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
	if t.sealable == nil || len(t.sealable) == maxCallerReplicas {
		t.sealable = map[modelCaller]callerReplicas{}
	}
	t.sealable[modelCaller{model, authorization}] = callerReplicas{hosts, time.Now().Add(sealReplicasLifetime)}
}

// callerHosts returns the hosts among the replicas remembered for the caller,
// and hosts itself when none is: the gateway's answer narrows the choice among
// the catalog's hosts, and never adds one.
func (t *Transport) callerHosts(model, authorization string, hosts []string) []string {
	caller := modelCaller{model, authorization}
	t.mu.Lock()
	known := t.sealable[caller]
	if known.hosts != nil && !time.Now().Before(known.expires) {
		delete(t.sealable, caller)
	}
	t.mu.Unlock()
	if !time.Now().Before(known.expires) {
		return hosts
	}
	if named := slices.DeleteFunc(slices.Clone(hosts), func(host string) bool { return !known.hosts[host] }); len(named) > 0 {
		return named
	}
	return hosts
}
