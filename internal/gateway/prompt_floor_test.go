package gateway

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

const (
	floorTestSecret = "test-secret"
	// floorTestCaller's cache salt under floorTestSecret is specCacheSalt.
	floorTestCaller = "Bearer test-api-key"
	// floorTestRequests is enough requests for a random pick to reach more
	// than one replica.
	floorTestRequests = 32
)

// The floor applies to the router's measure of an endpoint's prompt: the
// string bytes of tools and of every message's content.
func TestCachePrefixNeedsAPromptAtTheFloor(t *testing.T) {
	for name, tc := range map[string]struct {
		path string
		// body is a request whose prompt measures counted bytes more than
		// filler.
		body    func(filler string) string
		counted int
	}{
		"chat": {"/v1/chat/completions", func(filler string) string {
			return `{"model":"test-model","messages":[{"role":"system","content":"sys"},{"role":"user","content":"` + filler + `"}]}`
		}, len("sys")},
		"chat with tools and content parts": {"/v1/chat/completions", func(filler string) string {
			return `{"model":"test-model","tools":[{"type":"function","function":{"name":"f"}}],"messages":[{"role":"user","content":[{"type":"text","text":"` + filler + `"}]}]}`
		}, len("function") + len("f") + len("text")},
		"completions": {"/v1/completions", func(filler string) string {
			return `{"model":"test-model","prompt":["` + filler + `","end"]}`
		}, len("end")},
		"responses": {"/v1/responses", func(filler string) string {
			return `{"model":"test-model","instructions":"ins","input":[{"role":"user","content":"` + filler + `"}]}`
		}, len("ins")},
		"responses with a text input, under a mounted gateway": {"/mount/v1/responses", func(filler string) string {
			return `{"model":"test-model","input":"` + filler + `"}`
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			scope := func(body string) string {
				salt, prefix := sealCacheScopeAt(t, tc.path, floorTestSecret, floorTestCaller, body)
				require.JSONEq(t, `"`+specCacheSalt+`"`, string(salt), "the floor leaves the cache salt")
				return prefix
			}
			under := tc.body(strings.Repeat("x", minPrefixPromptBytes-tc.counted-1))
			require.Empty(t, scope(under), "a prompt under the floor carries no prefix")
			require.NotEmpty(t, scope(tc.body(strings.Repeat("x", minPrefixPromptBytes-tc.counted))), "a prompt at the floor carries one")
			require.NotEmpty(t, scope(`{"prompt_cache_key":"key",`+under[1:]), "and so does a request with a prompt_cache_key")
			require.Empty(t, scope(`{"prompt_cache_key":"",`+under[1:]), "unless the key is empty")
		})
	}

	long := strings.Repeat("x", minPrefixPromptBytes)
	_, prefix := sealCacheScopeAt(t, "/v1/chat/completions", floorTestSecret, floorTestCaller,
		`{"model":"test-model","prompt":"`+long+`","input":"`+long+`","messages":[{"role":"user","content":"hello"}]}`)
	require.Empty(t, prefix, "members of another endpoint's request are not part of the prompt")
}

// A prompt under the floor goes to any replica, as a request without a prefix
// does; a prompt at the floor goes to its prefix's replica.
func TestPromptsUnderTheFloorAreNotKeptOnOneReplica(t *testing.T) {
	hosts := []string{"a.example", "b.example", "c.example", "d.example"}
	// sealedTo returns the replica that a new client seals a chat request
	// with prompt to, and the request's cache prefix.
	sealedTo := func(prompt string) (host, prefix string) {
		seal := &Transport{
			policy:  sealTestPolicy,
			catalog: staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: hosts}}),
			secret:  floorTestSecret,
			build: func(r replica) (*verifiedReplicaTransport, error) {
				keyed := transport.WithEHBP(nil, enclave.NewForTest(r.host, func() (*verify.VerificationReport, error) {
					return replicaReport(r.host), nil
				}, nil))
				return newReplicaTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
					req.Body.Close()
					host, prefix = r.host, req.Header.Get(cachePrefixHeader)
					return newResponse(http.StatusNoContent, ""), nil
				}), keyed), nil
			},
		}
		body := `{"model":"test-model","messages":[{"role":"user","content":"` + prompt + `"}]}`
		req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/chat/completions", strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		resp, err := seal.RoundTrip(req)
		require.NoError(t, err)
		resp.Body.Close()
		return host, prefix
	}

	picked := map[string]bool{}
	for range floorTestRequests {
		host, _ := sealedTo("hello")
		picked[host] = true
	}
	require.Greater(t, len(picked), 1, "a short prompt is sent to more than one replica")

	for range floorTestRequests {
		host, prefix := sealedTo(strings.Repeat("x", minPrefixPromptBytes))
		require.Equal(t, rank(hosts, prefix, "")[0], host, "a long prompt is sent to its prefix's replica")
	}
}
