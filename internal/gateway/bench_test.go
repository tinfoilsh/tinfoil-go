package gateway

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const (
	// A turn of the benchmark's conversation is an answer and the question
	// that follows it, of these sizes.
	benchmarkAnswerBytes   = 200
	benchmarkQuestionBytes = 100
)

// benchmarkChatBody returns the body of a chat request of at least size
// bytes: a system message, a first question, and turns up to the size.
func benchmarkChatBody(size int) []byte {
	var b bytes.Buffer
	b.WriteString(`{"model":"` + sealTestModel + `","messages":[{"role":"system","content":"You answer briefly."},{"role":"user","content":"A first question."}`)
	turn := `,{"role":"assistant","content":"` + strings.Repeat("a", benchmarkAnswerBytes) + `"},{"role":"user","content":"` + strings.Repeat("q", benchmarkQuestionBytes) + `"}`
	for b.Len() < size {
		b.WriteString(turn)
	}
	b.WriteString(`]}`)
	return b.Bytes()
}

// What a client does to a chat request before it selects a replica: it reads
// the model, refuses repeated members, sets the cache members and computes
// the cache hints. The cost grows with the body.
func BenchmarkPrepare(b *testing.B) {
	for _, size := range []int{4 << 10, 64 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			tr := &Transport{secret: hintsTestSecret}
			body := benchmarkChatBody(size)
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/chat/completions", bytes.NewReader(body))
				if err != nil {
					b.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				if err := tr.prepare(req); err != nil {
					b.Fatal(err)
				}
				if req.Header.Get(hintsHeader) == "" {
					b.Fatal("the request has no cache hints")
				}
			}
		})
	}
}

// How a client selects the replica of a request that it remembers one for,
// from as many goroutines as there are processors: the memory, the replica
// table and the check that the replica's verification is still valid, with
// nothing asked of the gateway.
func BenchmarkRememberedReplica(b *testing.B) {
	g := newRoutedGateway("first")
	c := caller{model: sealTestModel, hints: "v=1; p=aa; u=bb; n=100"}
	if _, _, _, err := g.candidate(context.Background(), c); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, _, _, err := g.candidate(context.Background(), c); err != nil {
				b.Error(err)
				return
			}
		}
	})
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.picks) != 1 {
		b.Fatalf("the gateway was asked %d times, want once", len(g.picks))
	}
}
