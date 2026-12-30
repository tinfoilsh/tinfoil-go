package gateway

import (
	"context"
	"io"
	"math/rand/v2"
	"net/http"
	"sync"
)

// busyInFlight is how many requests in flight make a replica busy: the
// model router's default cap on the requests in flight above its least
// loaded replica. A rule with a lifetime sends no request to a busy replica:
// the gateway places that request.
const busyInFlight = 2

// flights counts, for each replica, the requests of a Transport that are in
// flight to it: a request from when the replica is chosen for it until its
// response has ended, it has failed there, or its caller has given it up.
// Its zero value counts none.
type flights struct {
	mu sync.Mutex
	// counts has the requests in flight to each replica by its host: a
	// replica holds them whichever model they are for.
	counts map[string]int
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
		f.counts = map[string]int{}
	}
	f.counts[r.host]++
}

// end counts one request in flight to r less.
func (f *flights) end(r replica) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.counts[r.host] > 1 {
		f.counts[r.host]--
		return
	}
	delete(f.counts, r.host)
}

// take chooses one of replicas at random and counts one more request in
// flight to it. With idle, it takes that replica only when it is not busy,
// and reports whether it took it. The choice, the check and the count are
// one step, so that of the requests that choose a replica at one moment no
// more go to it than it has room for.
func (f *flights) take(replicas []replica, idle bool) (replica, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	chosen := replicas[rand.IntN(len(replicas))]
	if idle && f.counts[chosen.host] >= busyInFlight {
		return replica{}, false
	}
	f.add(chosen)
	return chosen, true
}

// land ends the count of a request in flight to r when resp, its response,
// has ended: when its body has been read to its end or to an error, or is
// closed, and at once when it has no body. It ends the count as well when
// ctx, the request's context, ends before that: the caller has then given
// the request up, and may never close the body. The count ends once.
func (f *flights) land(ctx context.Context, resp *http.Response, r replica) {
	if resp.Body == nil || resp.Body == http.NoBody {
		f.end(r)
		return
	}
	end := sync.OnceFunc(func() { f.end(r) })
	stop := context.AfterFunc(ctx, end)
	resp.Body = &flightBody{ReadCloser: resp.Body, end: func() {
		// Nothing waits for the context once the response has ended.
		stop()
		end()
	}}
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
