package tinfoil

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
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

type gatewayAnswer struct {
	status int
	header map[string]string
	body   string
}

// The answers of a gateway that refuses to select a replica: for a model that
// it does not serve, and for one without a healthy replica. A gateway that
// selects a replica names it: with a document that does not verify, or
// without the timestamped document that it does not have.
var (
	unknownModel  = gatewayAnswer{http.StatusNotFound, map[string]string{"Content-Type": jsonType, "X-Request-Id": "selection"}, `{"error":{"message":"unknown model","type":"invalid_request_error"}}`}
	noReplica     = gatewayAnswer{http.StatusServiceUnavailable, map[string]string{"Content-Type": jsonType, "Retry-After": "7"}, `{"error":{"message":"no healthy replicas","type":"server_error"}}`}
	unverifiable  = gatewayAnswer{http.StatusOK, map[string]string{"X-Tinfoil-Seal": "replica", "X-Tinfoil-Project": "tinfoil-inference/m"}, "not an attestation document"}
	noTimestamped = gatewayAnswer{http.StatusBadGateway, map[string]string{"X-Tinfoil-Seal": "replica", "X-Tinfoil-Project": "tinfoil-inference/m"}, "no timestamped document"}
)

// refusingGateway is a fake gateway that selects no replica. It answers the
// request for a replica's timestamped document with one answer and every
// other request with another, and records the requests that it receives.
type refusingGateway struct {
	*testutil.TLSServer
	mu       sync.Mutex
	received []string
}

func newRefusingGateway(t *testing.T, timestamped, other gatewayAnswer) *refusingGateway {
	t.Helper()
	g := &refusingGateway{}
	g.TLSServer = testutil.NewTLSServer(t, func(*tls.Config) {}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.received = append(g.received, r.Method+" "+r.URL.Path)
		g.mu.Unlock()
		answer := other
		if r.URL.Path == "/replica-attestation/timestamped" {
			answer = timestamped
		}
		for name, value := range answer.header {
			w.Header().Set(name, value)
		}
		w.WriteHeader(answer.status)
		_, _ = io.WriteString(w, answer.body)
	}))
	testutil.TrustInDefaultTransport(t, g.Roots())
	return g
}

// requests returns the method and path of each request that g received.
func (g *refusingGateway) requests() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.received)
}

// What a refusingGateway receives from a client that asks it for a replica
// and sends nothing else: the request that a refusal of the pick ends, and
// the two of a selection that goes on to a nonce.
var (
	refusedPick = []string{"GET /replica-attestation/timestamped"}
	selection   = []string{"GET /replica-attestation/timestamped", "GET /replica-attestation"}
)

// A gateway that refuses to select a replica for a request has answered the
// request: its error answer names no replica, and the client returns it as
// the request's response, asks nothing more, and verifies and seals nothing.
func TestAGatewaysRefusalToSelectAReplicaIsTheRequestsResponse(t *testing.T) {
	for name, refusal := range map[string]gatewayAnswer{
		"a model that the gateway does not serve": unknownModel,
		"a model without a healthy replica":       noReplica,
	} {
		t.Run(name, func(t *testing.T) {
			g := newRefusingGateway(t, refusal, unverifiable)
			gw, err := NewGatewayHTTPClient(&GatewayOptions{URL: g.URL})
			require.NoError(t, err)
			resp, err := gw.Post(g.URL+"/v1/chat/completions", jsonType, strings.NewReader(`{"model":"m","messages":[]}`))
			require.NoError(t, err, "the gateway's answer is no SDK error")
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, refusal.status, resp.StatusCode)
			require.Equal(t, fmt.Sprintf("%d %s", refusal.status, http.StatusText(refusal.status)), resp.Status)
			require.Equal(t, refusal.body, string(body))
			for name, value := range refusal.header {
				require.Equal(t, value, resp.Header.Get(name), name)
			}
			require.Equal(t, refusedPick, g.requests(), "the refusal is final: one request, and nothing sealed or sent on")
			require.Empty(t, gw.Replicas(), "nothing is verified")
		})
	}
}

// A gateway that selected a replica has not refused the pick: when the
// replica's timestamped document fails verification, or the gateway names the
// replica in an error answer because it has no such document, the client asks
// with a nonce, and the gateway's refusal of that request is the request's
// response.
func TestAGatewaysRefusalOfTheRequestWithANonceIsTheResponse(t *testing.T) {
	for name, timestamped := range map[string]gatewayAnswer{
		"a timestamped document that fails verification": unverifiable,
		"a replica without a timestamped document":       noTimestamped,
	} {
		t.Run(name, func(t *testing.T) {
			g := newRefusingGateway(t, timestamped, noReplica)
			gw, err := NewGatewayHTTPClient(&GatewayOptions{URL: g.URL})
			require.NoError(t, err)
			resp, err := gw.Post(g.URL+"/v1/chat/completions", jsonType, strings.NewReader(`{"model":"m","messages":[]}`))
			require.NoError(t, err)
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			require.Equal(t, noReplica.status, resp.StatusCode)
			require.Equal(t, noReplica.body, string(body), "the answer to the request with a nonce, not to the one for a timestamped document")
			require.Equal(t, noReplica.header["Retry-After"], resp.Header.Get("Retry-After"))
			require.Equal(t, selection, g.requests())
		})
	}
}

// Through an OpenAIClient the gateway's refusal is the library's API error,
// as an error status of the API is, and no SDK error.
func TestAGatewaysRefusalIsAnAPIErrorThroughAnOpenAIClient(t *testing.T) {
	for name, refusal := range map[string]gatewayAnswer{
		"a model that the gateway does not serve": unknownModel,
		"a model without a healthy replica":       noReplica,
	} {
		t.Run(name, func(t *testing.T) {
			g := newRefusingGateway(t, refusal, unverifiable)
			gw, err := NewGatewayHTTPClient(&GatewayOptions{URL: g.URL})
			require.NoError(t, err)
			client, err := NewOpenAIClient(gw, option.WithMaxRetries(0))
			require.NoError(t, err)
			_, err = client.Chat.Completions.New(t.Context(), openai.ChatCompletionNewParams{
				Model:    "m",
				Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("hello")},
			})
			var apiErr *openai.Error
			require.ErrorAs(t, err, &apiErr)
			require.Equal(t, refusal.status, apiErr.StatusCode)
			require.Equal(t, refusal.header["Retry-After"], apiErr.Response.Header.Get("Retry-After"))
			var sdkErr *Error
			require.False(t, errors.As(err, &sdkErr), "no SDK error: %v", err)
			for _, category := range []error{ErrConfiguration, ErrNetwork, ErrAttestation} {
				require.NotErrorIs(t, err, category)
			}
			require.Equal(t, refusedPick, g.requests())
		})
	}
}

// A verification that no request started has no response to carry the
// gateway's refusal, which is an error as before: a configuration error for
// a model that the gateway does not serve, and a network error otherwise.
func TestAGatewaysRefusalOfAVerificationIsAnError(t *testing.T) {
	for _, tc := range []struct {
		name     string
		refusal  gatewayAnswer
		category error
	}{
		{"a model that the gateway does not serve", unknownModel, ErrConfiguration},
		{"a model without a healthy replica", noReplica, ErrNetwork},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newRefusingGateway(t, tc.refusal, unverifiable)
			gw, err := NewGatewayHTTPClient(&GatewayOptions{URL: g.URL})
			require.NoError(t, err)
			_, err = gw.EnsureVerified(t.Context(), "m")
			testutil.RequireCategory(t, err, tc.category)
			require.IsType(t, &Error{}, err, "the SDK error itself, which holds no answer")
			_, err = gw.Reverify(t.Context(), "m")
			testutil.RequireCategory(t, err, tc.category)
			require.IsType(t, &Error{}, err)
		})
	}
}

// A redirect is not the gateway's answer to the caller's request: the request
// for a replica carries the credential, so nothing follows it, and the
// caller's request fails with a network error.
func TestAGatewaysRedirectOfASelectionIsANetworkError(t *testing.T) {
	for name, redirect := range map[string]gatewayAnswer{
		"a redirect":                      {http.StatusFound, map[string]string{"Location": "/elsewhere"}, ""},
		"a status that redirects nowhere": {http.StatusNotModified, map[string]string{"Content-Type": jsonType}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			g := newRefusingGateway(t, redirect, redirect)
			gw, err := NewGatewayHTTPClient(&GatewayOptions{URL: g.URL})
			require.NoError(t, err)
			resp, err := gw.Post(g.URL+"/v1/chat/completions", jsonType, strings.NewReader(`{"model":"m","messages":[]}`))
			testutil.RequireCategory(t, err, ErrNetwork)
			require.Nil(t, resp)
			require.Equal(t, selection, g.requests(), "a redirect is no refusal of the pick, so both requests are made, and nothing is sent on or to the redirect's target")
		})
	}
}

// A replica that fails verification is what a request fails with, though the
// gateway then refuses to select another one: its refusal does not replace
// the failure. A later request for a replica that fails in another way is
// reported as it is.
func TestAGatewaysRefusalDoesNotReplaceAReplicasFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		later    gatewayAnswer
		category error
		// excluded is the exclude parameter of each request to the gateway.
		excluded []string
	}{
		{"a refusal to select another replica", noReplica, ErrAttestation, []string{"", "", "replica"}},
		{"a redirect of the next selection", gatewayAnswer{http.StatusFound, map[string]string{"Location": "/elsewhere"}, ""}, ErrNetwork, []string{"", "", "replica", "replica"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var excluded []string
			server := testutil.NewTLSServer(t, func(*tls.Config) {}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				exclude := r.URL.Query().Get("exclude")
				mu.Lock()
				excluded = append(excluded, exclude)
				mu.Unlock()
				answer := unverifiable
				if exclude != "" {
					answer = tc.later
				}
				for name, value := range answer.header {
					w.Header().Set(name, value)
				}
				w.WriteHeader(answer.status)
				_, _ = io.WriteString(w, answer.body)
			}))
			testutil.TrustInDefaultTransport(t, server.Roots())
			gw, err := NewGatewayHTTPClient(&GatewayOptions{URL: server.URL})
			require.NoError(t, err)

			resp, err := gw.Post(server.URL+"/v1/chat/completions", jsonType, strings.NewReader(`{"model":"m","messages":[]}`))
			testutil.RequireCategory(t, err, tc.category)
			require.Nil(t, resp)
			mu.Lock()
			require.Equal(t, tc.excluded, excluded, "the gateway is asked again once the replica that failed is left out")
			mu.Unlock()

			_, err = gw.EnsureVerified(t.Context(), "m")
			testutil.RequireCategory(t, err, tc.category)
		})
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
			require.ErrorContains(t, err, "names no model")
		})
	}
	require.Zero(t, asked.Load(), "the gateway is asked nothing")
}
