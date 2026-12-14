package tinfoil

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/stretchr/testify/require"
)

// TestGatewayEndpointsJoinUnderItsURL runs a gateway client against a fake
// gateway that records what it is sent: the request for a replica, the model
// list and the OpenAI request all join under the gateway's URL, as under an
// EHBP ProxyURL, whether or not it has a path and ends with a slash.
func TestGatewayEndpointsJoinUnderItsURL(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for _, tc := range []struct {
		gatewayURL, root string
	}{
		{"", "https://inference-gateway.tinfoil.sh/"},
		{"https://gateway.example", "https://gateway.example/"},
		{"https://gateway.example/", "https://gateway.example/"},
		{"https://gateway.example/mount", "https://gateway.example/mount/"},
		{"https://gateway.example/mount/", "https://gateway.example/mount/"},
	} {
		t.Run(tc.gatewayURL, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var mu sync.Mutex
				var fetched []string
				http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					mu.Lock()
					fetched = append(fetched, req.URL.String())
					mu.Unlock()
					if req.URL.String() == tc.root+"v1/models" {
						return &http.Response{
							StatusCode: http.StatusOK,
							Body:       io.NopCloser(strings.NewReader(`{"object": "list", "data": [{"id": "m", "project": "tinfoil-inference/m"}]}`)),
							Request:    req,
						}, nil
					}
					return nil, errors.New("no replica in this test")
				})
				gw, err := NewGatewayHTTPClient(&GatewayOptions{
					ModelPins: map[string]ModelPin{"m": {Project: "tinfoil-inference/m"}},
					URL:       tc.gatewayURL,
				})
				require.NoError(t, err)
				require.Empty(t, fetched, "a gateway client is built without network I/O")
				require.Equal(t, strings.TrimSuffix(tc.root, "/"), strings.TrimSuffix(gw.BaseURL(), "/"))

				var sent []string
				client, err := NewOpenAIClient(gw, option.WithMaxRetries(0),
					option.WithMiddleware(func(req *http.Request, next option.MiddlewareNext) (*http.Response, error) {
						sent = append(sent, req.URL.String())
						return next(req)
					}))
				require.NoError(t, err)
				require.Equal(t, tc.root+"v1/", client.BaseURL())
				_, err = client.Chat.Completions.New(context.Background(), openai.ChatCompletionNewParams{
					Model:    "m",
					Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("hello")},
				})
				require.ErrorIs(t, err, ErrNetwork, "the gateway names no replica")
				require.Equal(t, []string{tc.root + "v1/chat/completions"}, sent, "the request joins the API path under the gateway's URL")
				mu.Lock()
				defer mu.Unlock()
				require.NotEmpty(t, fetched)
				for i, u := range fetched {
					want := []string{"replica-attestation/timestamped", "replica-attestation?nonce="}[i%2]
					require.True(t, strings.HasPrefix(u, tc.root+want), "the gateway is asked for a replica under its URL, by a timestamped document and then by a nonce: %s", u)
				}
				fetched = nil
				mu.Unlock()
				listed, err := gw.Get(tc.root + "v1/models")
				mu.Lock()
				require.NoError(t, err)
				body, err := io.ReadAll(listed.Body)
				listed.Body.Close()
				require.NoError(t, err)
				require.Contains(t, string(body), `"id": "m"`, "the model list is the gateway's answer")
				require.Equal(t, []string{tc.root + "v1/models"}, fetched, "a request for the model list goes to the gateway as it is")
			})
		})
	}
}

// A request for the model list is not sealed, so the client's origin binding
// alone keeps it, and the credential that it carries, on the gateway: a
// redirect to plain HTTP or to another origin is refused before it is sent.
func TestAModelListRequestIsNotFollowedOffTheGateway(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for _, location := range []string{"http://gateway.example/v1/models", "https://elsewhere.example/v1/models"} {
		var sent []string
		http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			sent = append(sent, req.URL.String())
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {location}}, Body: http.NoBody, Request: req}, nil
		})
		gw, err := NewGatewayHTTPClient(&GatewayOptions{URL: "https://gateway.example/"})
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodGet, "https://gateway.example/v1/models", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer key")
		_, err = gw.Do(req)
		require.ErrorIs(t, err, ErrConfiguration, location)
		require.ErrorContains(t, err, "refusing to send request")
		require.Equal(t, []string{"https://gateway.example/v1/models"}, sent, "the redirect to %s is not followed", location)
	}
}
