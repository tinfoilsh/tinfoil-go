package gateway

import (
	"container/list"
	"sync"
)

const (
	// maxReplicas is how many replicas a Transport keeps, each with its
	// transport, its verification and its connections.
	maxReplicas = 256
)

// table holds values by key up to a bound, past which it drops the entry
// used least recently. Its zero value is an empty table.
type table[K comparable, V any] struct {
	mu    sync.Mutex
	index map[K]*list.Element
	// used lists the table's entries, the most recently used first.
	used list.List
}

// entry is a key of a table with its value.
type entry[K comparable, V any] struct {
	key   K
	value V
}

// load returns the value that the table holds for key, which counts as a use
// of key.
func (t *table[K, V]) load(key K) (value V, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.index[key]
	if !ok {
		return value, false
	}
	t.used.MoveToFront(e)
	return e.Value.(entry[K, V]).value, true
}

// put holds value for key and returns it, or with keep the value that the
// table already holds for key, and counts as a use of key. A table that then
// holds more than bound entries drops the one used least recently, and
// returns it.
func (t *table[K, V]) put(key K, value V, bound int, keep bool) (V, *entry[K, V]) {
	return t.putUnless(key, value, bound, func(V) bool { return keep })
}

// putUnless is put that keeps the value that the table already holds for key
// when keep accepts that value, and holds value in its place when it does
// not. It asks keep and holds the value in one step, under the table's lock.
func (t *table[K, V]) putUnless(key K, value V, bound int, keep func(V) bool) (V, *entry[K, V]) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.index[key]; ok {
		t.used.MoveToFront(e)
		if held := e.Value.(entry[K, V]).value; keep(held) {
			return held, nil
		}
		e.Value = entry[K, V]{key, value}
		return value, nil
	}
	if t.index == nil {
		t.index = map[K]*list.Element{}
	}
	t.index[key] = t.used.PushFront(entry[K, V]{key, value})
	if len(t.index) <= bound {
		return value, nil
	}
	last := t.used.Remove(t.used.Back()).(entry[K, V])
	delete(t.index, last.key)
	return value, &last
}

// change replaces the value that the table holds for key by what f makes of
// it, or drops key when f reports that nothing is left to hold.
func (t *table[K, V]) change(key K, f func(V) (V, bool)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.index[key]
	if !ok {
		return
	}
	if value, keep := f(e.Value.(entry[K, V]).value); keep {
		e.Value = entry[K, V]{key, value}
		return
	}
	t.used.Remove(e)
	delete(t.index, key)
}

// drop removes key from the table.
func (t *table[K, V]) drop(key K) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.index[key]; ok {
		t.used.Remove(e)
		delete(t.index, key)
	}
}

// all returns the entries that the table holds, the most recently used
// first.
func (t *table[K, V]) all() []entry[K, V] {
	t.mu.Lock()
	defer t.mu.Unlock()
	entries := make([]entry[K, V], 0, len(t.index))
	for e := t.used.Front(); e != nil; e = e.Next() {
		entries = append(entries, e.Value.(entry[K, V]))
	}
	return entries
}
