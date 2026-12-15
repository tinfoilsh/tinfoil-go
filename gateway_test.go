package tinfoil

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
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

const jsonType = "application/json"

// A gateway answers 404 to a request for a replica of a model that it does
// not serve. The client reports that as a configuration error that a caller
// can tell from every other one, so that a server in front of the client can
// answer its own caller with 404.
func TestAModelThatTheGatewayDoesNotServeIsToldApart(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	server := testutil.NewTLSServer(t, func(*tls.Config) {}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		if r.Header.Get("X-Tinfoil-Model") != "elsewhere" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Tinfoil-Seal", "replica")
		w.Header().Set("X-Tinfoil-Project", "another-namespace/elsewhere")
		_, _ = io.WriteString(w, "document")
	}))
	testutil.TrustInDefaultTransport(t, server.Roots())
	gw, err := NewGatewayHTTPClient(&GatewayOptions{URL: server.URL})
	require.NoError(t, err)
	completions := server.URL + "/v1/chat/completions"

	_, err = gw.EnsureVerified(t.Context(), "unserved")
	require.ErrorIs(t, err, ErrModelNotServed)
	testutil.RequireCategory(t, err, ErrConfiguration)
	mu.Lock()
	require.Equal(t, []string{"/replica-attestation/timestamped", "/replica-attestation"}, asked, "the gateway answered 404 for a timestamped document and for a nonce")
	mu.Unlock()
	_, err = gw.Reverify(t.Context(), "unserved")
	require.ErrorIs(t, err, ErrModelNotServed)
	_, err = gw.Post(completions, jsonType, strings.NewReader(`{"model": "unserved"}`))
	require.ErrorIs(t, err, ErrModelNotServed, "the error of a request tells it as well")
	require.ErrorIs(t, err, ErrConfiguration)
	require.Empty(t, gw.Replicas(), "nothing is verified")

	withCatalog, err := NewGatewayHTTPClient(&GatewayOptions{URL: server.URL, Catalog: func() Catalog { return Catalog{} }})
	require.NoError(t, err)
	for name, other := range map[string]func() error{
		"a model that the gateway serves from a project that the client does not trust": func() error {
			_, err := gw.EnsureVerified(t.Context(), "elsewhere")
			return err
		},
		"a body that repeats its model": func() error {
			_, err := gw.Post(completions, jsonType, strings.NewReader(`{"model": "unserved", "model": "unserved"}`))
			return err
		},
		"a catalog that lacks the model, which may only have no replica": func() error {
			_, err := withCatalog.EnsureVerified(t.Context(), "unserved")
			return err
		},
	} {
		err := other()
		require.ErrorIs(t, err, ErrConfiguration, name)
		require.NotErrorIs(t, err, ErrModelNotServed, name)
	}
}

// A request that names no model has no replica to be sealed to. The client
// refuses it before it asks the gateway, which would answer as it answers
// for a model that it does not serve.
func TestARequestThatNamesNoModelIsRefusedBeforeTheGateway(t *testing.T) {
	var asked atomic.Int64
	server := testutil.NewTLSServer(t, func(*tls.Config) {}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.NotFound(w, r)
	}))
	testutil.TrustInDefaultTransport(t, server.Roots())
	gw, err := NewGatewayHTTPClient(&GatewayOptions{URL: server.URL})
	require.NoError(t, err)
	withCatalog, err := NewGatewayHTTPClient(&GatewayOptions{URL: server.URL, Catalog: func() Catalog { return Catalog{} }})
	require.NoError(t, err)
	post := func(client *GatewayHTTPClient, body string) func() error {
		return func() error {
			_, err := client.Post(server.URL+"/v1/chat/completions", jsonType, strings.NewReader(body))
			return err
		}
	}
	for name, refused := range map[string]func() error{
		"a body that is not JSON":                     post(gw, "not JSON"),
		"a JSON body without a model":                 post(gw, `{"messages": []}`),
		"a JSON body with a blank model":              post(gw, `{"model": " "}`),
		"a body that is not JSON, with a catalog":     post(withCatalog, "not JSON"),
		"a JSON body without a model, with a catalog": post(withCatalog, `{"messages": []}`),
		"a verification of no model": func() error {
			_, err := gw.EnsureVerified(t.Context(), "")
			return err
		},
		"another verification of no model": func() error {
			_, err := gw.Reverify(t.Context(), "")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := refused()
			testutil.RequireCategory(t, err, ErrConfiguration)
			require.NotErrorIs(t, err, ErrModelNotServed)
			require.ErrorContains(t, err, "names no model")
		})
	}
	require.Zero(t, asked.Load(), "the gateway is asked nothing")
}
