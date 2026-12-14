package gateway

import (
	"container/list"
	"sync"
)

// maxReplicas is how many replicas a Transport keeps, each with its
// transport, its verification and its connections, whichever callers it
// serves.
const maxReplicas = 256

// keptReplica is a replica in a replicaTable, with its transport.
type keptReplica struct {
	replica   replica
	transport *verifiedReplicaTransport
}

// replicaTable holds the transports of at most maxReplicas replicas. Its zero
// value is an empty table.
type replicaTable struct {
	mu    sync.Mutex
	index map[replica]*list.Element
	// used lists the table's keptReplica values, the most recently used
	// first.
	used list.List
}

// load returns the transport that the table holds for r, which counts as a
// use of r.
func (rs *replicaTable) load(r replica) (*verifiedReplicaTransport, bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	e, ok := rs.index[r]
	if !ok {
		return nil, false
	}
	rs.used.MoveToFront(e)
	return e.Value.(keptReplica).transport, true
}

// loadOrStore returns the transport that the table holds for r, which is rt
// when it held none, and counts as a use of r. A table that then holds more
// than maxReplicas replicas drops the one used least recently, and returns it.
func (rs *replicaTable) loadOrStore(r replica, rt *verifiedReplicaTransport) (*verifiedReplicaTransport, *keptReplica) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if e, ok := rs.index[r]; ok {
		rs.used.MoveToFront(e)
		return e.Value.(keptReplica).transport, nil
	}
	if rs.index == nil {
		rs.index = map[replica]*list.Element{}
	}
	rs.index[r] = rs.used.PushFront(keptReplica{replica: r, transport: rt})
	if len(rs.index) <= maxReplicas {
		return rt, nil
	}
	last := rs.used.Remove(rs.used.Back()).(keptReplica)
	delete(rs.index, last.replica)
	return rt, &last
}

// all returns the replicas that the table holds.
func (rs *replicaTable) all() []keptReplica {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	kept := make([]keptReplica, 0, len(rs.index))
	for e := rs.used.Front(); e != nil; e = e.Next() {
		kept = append(kept, e.Value.(keptReplica))
	}
	return kept
}
