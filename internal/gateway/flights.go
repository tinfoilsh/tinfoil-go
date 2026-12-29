package gateway

import (
	"io"
	"math/rand/v2"
	"net/http"
	"sync"
)

// busyInFlight is how many requests in flight make a replica busy: the
// model router's default cap on the requests in flight above its least
// loaded replica. A rule with a lifetime whose replicas are all busy is not
// used for a request, which the gateway then places.
const busyInFlight = 2

// flights counts, for each replica, the requests of a Transport that are in
// flight to it: a request from when the replica is chosen for it until its
// response has ended or it has failed there. Its zero value counts none.
type flights struct {
	mu     sync.Mutex
	counts map[replica]int
}

// begin counts one more request in flight to r.
func (f *flights) begin(r replica) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.add(r)
}

// add is begin for a caller that holds f.mu.
func (f *flights) add(r replica) {
	if f.counts == nil {
		f.counts = map[replica]int{}
	}
	f.counts[r]++
}

// end counts one request in flight to r less.
func (f *flights) end(r replica) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.counts[r] > 1 {
		f.counts[r]--
		return
	}
	delete(f.counts, r)
}

// take chooses the replica among replicas that holds the fewest requests in
// flight, or one at random of those that hold equally few, and counts one
// more request in flight to it. With idle, it takes that replica only while
// it is not busy, and reports whether it took one. It does all of this in
// one step, so that each of the requests that choose at one moment sees the
// choices before its own.
func (f *flights) take(replicas []replica, idle bool) (replica, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var chosen replica
	fewest, equal := 0, 0
	for _, r := range replicas {
		switch held := f.counts[r]; {
		case equal == 0 || held < fewest:
			chosen, fewest, equal = r, held, 1
		case held == fewest:
			// The nth of the replicas that hold equally few takes the place
			// of the one chosen once in n times, which leaves each of them
			// as likely as another.
			if equal++; rand.IntN(equal) == 0 {
				chosen = r
			}
		}
	}
	if idle && fewest >= busyInFlight {
		return replica{}, false
	}
	f.add(chosen)
	return chosen, true
}

// land ends the count of a request in flight to r when resp, its response,
// has ended: when its body has been read to its end or to an error, or is
// closed, and at once when it has no body.
func (f *flights) land(resp *http.Response, r replica) {
	if resp.Body == nil || resp.Body == http.NoBody {
		f.end(r)
		return
	}
	resp.Body = &flightBody{ReadCloser: resp.Body, end: sync.OnceFunc(func() { f.end(r) })}
}

// flightBody is the body of the response to a request in flight. It calls
// end when it has been read to its end or to an error, and when it is
// closed.
type flightBody struct {
	io.ReadCloser
	end func()
}

func (b *flightBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.end()
	}
	return n, err
}

func (b *flightBody) Close() error {
	defer b.end()
	return b.ReadCloser.Close()
}
