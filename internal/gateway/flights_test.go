package gateway

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

// inFlight returns how many requests tr counts as in flight to each replica
// that it counts any for, by the replica's label.
func inFlight(tr *Transport) map[string]int {
	tr.flights.mu.Lock()
	defer tr.flights.mu.Unlock()
	counts := map[string]int{}
	maps.Copy(counts, tr.flights.counts)
	return counts
}

// preloaded are the replicas that hold a request in flight before a test of
// how the count of a request ends sends its own.
var preloaded = []string{"first", "second", "third"}

// preload counts one request in flight to each replica in preloaded, so that
// a count that ends twice shows: a replica that holds no request holds none
// after that either.
func (g *routedGateway) preload() *routedGateway {
	for _, label := range preloaded {
		g.flights.begin(replica{host: label})
	}
	return g
}

// resting returns what a preloaded transport counts as in flight while the
// requests of a test are in flight to the replicas labelled in more, one to
// each label that is named.
func resting(more ...string) map[string]int {
	counts := map[string]int{}
	for _, label := range slices.Concat(preloaded, more) {
		counts[label]++
	}
	return counts
}

// open sends a request for sealTestModel with the cache hints, and returns
// its response, which stays in flight until the caller closes its body, and
// the label of the replica that answered it.
func (g *routedGateway) open(t *testing.T, hints string) (*http.Response, string) {
	t.Helper()
	return g.openFor(t, sealTestModel, hints)
}

// openFor is open for a request for model.
func (g *routedGateway) openFor(t *testing.T, model, hints string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
	require.NoError(t, err)
	req.Header.Set(modelHeader, model)
	req.Header.Set(hintsHeader, hints)
	resp, err := g.RoundTrip(req)
	require.NoError(t, err)
	g.mu.Lock()
	defer g.mu.Unlock()
	return resp, g.sent[len(g.sent)-1]
}

// watchedContext is a context that counts the functions that wait for its
// end, as context.AfterFunc makes one wait. It ends when the context that it
// is made of ends.
type watchedContext struct {
	context.Context
	done    chan struct{}
	waiting atomic.Int32
}

func watched(ctx context.Context) *watchedContext {
	c := &watchedContext{Context: ctx, done: make(chan struct{})}
	context.AfterFunc(ctx, func() { close(c.done) })
	return c
}

// Done returns a channel of the context's own, so that the context package
// registers what waits for the context's end through AfterFunc.
func (c *watchedContext) Done() <-chan struct{} { return c.done }

func (c *watchedContext) AfterFunc(f func()) func() bool {
	c.waiting.Add(1)
	stop := context.AfterFunc(c.Context, f)
	return func() bool {
		stopped := stop()
		if stopped {
			c.waiting.Add(-1)
		}
		return stopped
	}
}

// through makes each request that g sends to a replica go through send
// first: a response or an error that send returns for the replica's label is
// the outcome of the request, which then reaches no replica.
func (g *routedGateway) through(send func(label string, req *http.Request) (*http.Response, error)) {
	build := g.build
	g.build = func(r replica) (*verifiedReplicaTransport, error) {
		rt, err := build(r)
		if err != nil {
			return nil, err
		}
		replica := rt.transport
		rt.transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if resp, err := send(r.host, req); resp != nil || err != nil {
				return resp, err
			}
			return replica.RoundTrip(req)
		})
		return rt, nil
	}
}

// A request goes to a replica of its rule at random, whatever the replicas
// hold: one that holds more requests than the others is sent its share.
func TestARequestGoesToAReplicaOfItsRuleAtRandom(t *testing.T) {
	g := newRoutedGateway("first")
	g.states(t, "p t s k u c", "second", "third")
	empty := hinted("p=1")
	resp, label := g.open(t, empty)
	require.Equal(t, "first", label)

	used := map[string]int{}
	for range listedRequests {
		used[g.request(t, "", empty)]++
	}
	for _, label := range []string{"first", "second", "third"} {
		require.GreaterOrEqual(t, used[label], listedShare, "the requests spread over the rule's replicas: %v", used)
	}
	require.Len(t, g.picks, 1, "and none of them asks for a replica")
	resp.Body.Close()
	require.Empty(t, inFlight(g.Transport))
}

// A request is in flight to a replica from when the replica is chosen for
// it until its response has ended, or until it has failed there. However it
// ends, it ends once, and leaves nothing counted.
func TestARequestThatHasEndedIsNoLongerInFlight(t *testing.T) {
	failure := errors.New("the request failed")
	empty := hinted("p=1")
	upload := func(t *testing.T, getBody func() (io.ReadCloser, error)) *http.Request {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/audio/speech", io.MultiReader(strings.NewReader("sound")))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set(modelHeader, sealTestModel)
		req.Header.Set(hintsHeader, empty)
		req.GetBody = getBody
		return req
	}
	answering := func(body io.Reader) func(string) *http.Response {
		return func(string) *http.Response {
			resp := newResponse(http.StatusOK, "")
			resp.Body = io.NopCloser(body)
			return resp
		}
	}

	t.Run("a response that is closed", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		g.reply = answering(strings.NewReader("answer"))
		resp, _ := g.open(t, empty)
		other, _ := g.open(t, empty)
		require.Equal(t, resting("first", "first"), inFlight(g.Transport))
		resp.Body.Close()
		resp.Body.Close()
		require.Equal(t, resting("first"), inFlight(g.Transport), "a body that is closed twice ends one request")
		other.Body.Close()
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("a response that is read to its end", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		g.reply = answering(strings.NewReader("answer"))
		resp, _ := g.open(t, empty)
		other, _ := g.open(t, empty)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, "answer", string(body))
		require.Equal(t, resting("first"), inFlight(g.Transport))
		resp.Body.Close()
		require.Equal(t, resting("first"), inFlight(g.Transport), "closing it then ends no other request")
		other.Body.Close()
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("a response whose body fails", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		g.reply = answering(iotest.ErrReader(failure))
		resp, _ := g.open(t, empty)
		_, err := io.ReadAll(resp.Body)
		require.ErrorIs(t, err, failure)
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("a response without a body", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		g.reply = func(string) *http.Response {
			resp := newResponse(http.StatusNoContent, "")
			resp.Body = http.NoBody
			return resp
		}
		resp, _ := g.open(t, empty)
		require.True(t, resp.Body == http.NoBody, "the response keeps the body that says that it has none")
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("a request that fails", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		g.through(func(string, *http.Request) (*http.Response, error) { return nil, failure })
		_, err := g.RoundTrip(upload(t, nil))
		require.ErrorIs(t, err, failure)
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("a request that is sent again", func(t *testing.T) {
		for name, rejections := range map[string]int{"and answered": 1, "and fails": 2} {
			t.Run(name, func(t *testing.T) {
				g := newRoutedGateway("first").preload()
				attempts := 0
				build := g.build
				g.build = func(r replica) (*verifiedReplicaTransport, error) {
					rt, err := build(r)
					if err != nil {
						return nil, err
					}
					replica := rt.transport
					// As a replica's requests are sent: once more after a
					// key rejection.
					rt.transport = transport.WithReplay(roundTripFunc(func(req *http.Request) (*http.Response, error) {
						if attempts++; attempts <= rejections {
							return nil, testKeyRejection{failure}
						}
						return replica.RoundTrip(req)
					}), transport.IsKeyRejection)
					return rt, nil
				}
				req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
				require.NoError(t, err)
				req.Header.Set(modelHeader, sealTestModel)
				resp, err := g.RoundTrip(req)
				require.Equal(t, 2, attempts)
				if rejections == attempts {
					require.True(t, transport.IsKeyRejection(err), "the request fails as its last attempt did: %v", err)
					require.Equal(t, resting(), inFlight(g.Transport))
					return
				}
				require.NoError(t, err)
				require.Equal(t, resting("first"), inFlight(g.Transport), "the request counts once, however often it is sent")
				resp.Body.Close()
				require.Equal(t, resting(), inFlight(g.Transport))
			})
		}
	})

	t.Run("a request that its caller cancels", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := newRoutedGateway("first").preload()
			g.through(func(_ string, req *http.Request) (*http.Response, error) {
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			ctx, cancel := context.WithCancel(t.Context())
			failed := make(chan error, 1)
			go func() {
				_, err := g.RoundTrip(upload(t, nil).WithContext(ctx))
				failed <- err
			}()
			synctest.Wait()
			require.Equal(t, resting("first"), inFlight(g.Transport), "the request is in flight while its replica has not answered")
			cancel()
			require.ErrorIs(t, <-failed, context.Canceled)
			require.Equal(t, resting(), inFlight(g.Transport))
		})
	})

	t.Run("a response that its caller gives up", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		ctx, cancel := context.WithCancel(t.Context())
		reads, writes := io.Pipe()
		context.AfterFunc(ctx, func() { writes.CloseWithError(ctx.Err()) })
		g.reply = answering(reads)
		resp, _ := g.open(t, empty)
		go writes.Write([]byte("partial"))
		_, err := io.ReadFull(resp.Body, make([]byte, len("partial")))
		require.NoError(t, err)
		require.Equal(t, resting("first"), inFlight(g.Transport), "the request is in flight while its response has not ended")
		cancel()
		_, err = io.ReadAll(resp.Body)
		require.ErrorIs(t, err, context.Canceled)
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("a request that its caller gives up", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := newRoutedGateway("first").preload()
			g.reply = answering(strings.NewReader("answer"))
			send := func(ctx context.Context) *http.Response {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://gateway.example/v1/files", nil)
				require.NoError(t, err)
				req.Header.Set(modelHeader, sealTestModel)
				resp, err := g.RoundTrip(req)
				require.NoError(t, err)
				return resp
			}

			ctx, cancel := context.WithCancel(t.Context())
			resp := send(ctx)
			require.Equal(t, resting("first"), inFlight(g.Transport))
			cancel()
			synctest.Wait()
			require.Equal(t, resting(), inFlight(g.Transport), "the request is in flight no longer, though nothing read or closed its response")
			resp.Body.Close()
			require.Equal(t, resting(), inFlight(g.Transport), "and closing the response then ends no other request")

			ctx, cancel = context.WithCancel(t.Context())
			request := watched(ctx)
			resp = send(request)
			require.EqualValues(t, 1, request.waiting.Load(), "the count waits for the end of the request's context")
			resp.Body.Close()
			require.Zero(t, request.waiting.Load(), "until the response has ended")
			require.Equal(t, resting(), inFlight(g.Transport))
			cancel()
			synctest.Wait()
			require.Equal(t, resting(), inFlight(g.Transport), "the end of the context then ends no other request")
		})
	})

	t.Run("a seal redirect", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		g.serves("first", http.StatusPreconditionFailed, names("second", ""))
		resp, label := g.open(t, empty)
		require.Equal(t, "second", label)
		require.Equal(t, resting("second"), inFlight(g.Transport), "the request is in flight to the replica that it moved to, and no longer to the one that it left")
		resp.Body.Close()
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("seal redirects without end", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		g.reply = func(label string) *http.Response {
			if label == "first" {
				return sealMismatch("second")
			}
			return sealMismatch("first")
		}
		_, err := g.RoundTrip(upload(t, func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("sound")), nil }))
		require.ErrorIs(t, err, errs.ErrNetwork)
		require.Len(t, g.sent, maxSealRedirects+1)
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("a seal redirect to a replica that does not verify", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := newRoutedGateway("first").preload()
			g.broken["second"] = true
			g.serves("first", http.StatusPreconditionFailed, names("second", ""))
			_, err := g.RoundTrip(upload(t, func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("sound")), nil }))
			require.ErrorIs(t, err, errs.ErrAttestation)
			require.Equal(t, resting(), inFlight(g.Transport))
		})
	})

	t.Run("a seal redirect that the request cannot follow", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		g.serves("first", http.StatusPreconditionFailed, names("second", ""))
		resp, err := g.RoundTrip(upload(t, nil))
		require.NoError(t, err)
		require.Equal(t, http.StatusPreconditionFailed, resp.StatusCode)
		require.Equal(t, resting("first"), inFlight(g.Transport))
		resp.Body.Close()
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("a seal redirect of a body that cannot be read again", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		g.serves("first", http.StatusPreconditionFailed, names("second", ""))
		_, err := g.RoundTrip(upload(t, func() (io.ReadCloser, error) { return nil, failure }))
		require.ErrorIs(t, err, failure)
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("a replica of a rule that does not verify", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := newRoutedGateway("first").preload()
			g.states(t, "p t s k u c", "second")
			g.broken["second"] = true
			for sent := 0; g.verifications["second"] == 0; sent++ {
				require.Less(t, sent, listedRequests, "no request chose the replica")
				require.Equal(t, "first", g.request(t, "", empty))
			}
			require.Equal(t, resting(), inFlight(g.Transport), "the request that chose the replica is in flight to it no longer")
		})
	})

	t.Run("a request for a replica that fails", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		g.broken["first"] = true
		_, err := g.RoundTrip(upload(t, nil))
		require.ErrorIs(t, err, errs.ErrAttestation)
		require.Equal(t, resting(), inFlight(g.Transport))
	})

	t.Run("a verification that no request started", func(t *testing.T) {
		g := newRoutedGateway("first").preload()
		for _, ensure := range []func(context.Context, string) (*verify.VerificationReport, error){g.EnsureVerified, g.Reverify, g.EnsureVerified} {
			_, err := ensure(t.Context(), sealTestModel)
			require.NoError(t, err)
			require.Equal(t, resting(), inFlight(g.Transport))
		}
	})

	t.Run("a caller's catalog", func(t *testing.T) {
		g := newRoutedGateway().preload()
		g.ask = nil
		g.catalog = staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: []string{"first"}}})
		var fails error
		g.through(func(string, *http.Request) (*http.Response, error) { return nil, fails })
		resp, _ := g.open(t, empty)
		require.Equal(t, resting("first"), inFlight(g.Transport))
		resp.Body.Close()
		fails = failure
		_, err := g.RoundTrip(upload(t, nil))
		require.ErrorIs(t, err, failure)
		require.Equal(t, resting(), inFlight(g.Transport))
	})
}

// Requests of every outcome at once leave nothing counted as in flight, and
// each ends once.
func TestRequestsInFlightUnderConcurrentRequests(t *testing.T) {
	const callers, requests = 16, 48
	failure := errors.New("the request failed")
	g := newRoutedGateway("first").preload()
	g.states(t, "p t s k u c", "second", "third")
	var mu sync.Mutex
	sent := 0
	g.through(func(label string, _ *http.Request) (*http.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		// Every fifth request fails, and every seventh is moved on from the
		// replica that it reached.
		switch sent++; {
		case sent%5 == 0:
			return nil, failure
		case sent%7 == 0 && label != "third":
			return sealMismatch("third"), nil
		}
		return nil, nil
	})
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			for range requests {
				req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/files", nil)
				if err != nil {
					continue
				}
				req.Header.Set(modelHeader, sealTestModel)
				req.Header.Set(hintsHeader, hinted("p=1"))
				if resp, err := g.RoundTrip(req); err == nil {
					resp.Body.Close()
				}
			}
		})
	}
	wg.Wait()
	require.Equal(t, resting(), inFlight(g.Transport))
}
