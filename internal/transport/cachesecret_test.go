package transport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/cachesecret"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
)

// The root secret of these tests, and the secret and the salt that a body
// carries for it: the client specification's vector.
const (
	testRootSecret = "test-secret"
	testSentSecret = "KqdnLRGE_WzkenhJak71wArWVJYxTL01IFGkqxcX3Q4"
	testSentSalt   = "F2pNViQ1aUPagy4IE_5pVQqz2FJKADsdYuTEsV0tFes"
)

func captureTransport(secret string, gotBody *[]byte, gotReq **http.Request) *userCacheSecretTransport {
	return &userCacheSecretTransport{
		secret: secret,
		transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Body != nil {
				b, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, err
				}
				*gotBody = b
			}
			if gotReq != nil {
				*gotReq = req
			}
			return newResponse(http.StatusOK, "ok"), nil
		}),
	}
}

func postJSONRequest(t *testing.T, url, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestUserCacheSecretTransportInjects(t *testing.T) {
	paths := []string{
		"/v1/chat/completions",
		"/v1/completions",
		"/v1/responses",
		"/api/v1/chat/completions", // proxy base URL with a path prefix
		"/chat/completions",        // custom base URL without a /v1 root
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			var got []byte
			var sent *http.Request
			transport := captureTransport(testRootSecret, &got, &sent)

			req := postJSONRequest(t, "https://enclave.example.com"+path, `{"model":"m"}`)
			resp, err := transport.RoundTrip(req)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)

			var body map[string]any
			require.NoError(t, json.Unmarshal(got, &body))
			require.Equal(t, testSentSecret, body[cachesecret.Field])

			// Length metadata and the replayable body must describe the
			// injected bytes: retries below this layer (EHBP key rotation)
			// re-send via GetBody.
			require.Equal(t, int64(len(got)), sent.ContentLength)
			require.Equal(t, strconv.Itoa(len(got)), sent.Header.Get("Content-Length"))
			require.NotNil(t, sent.GetBody)
			replay, err := sent.GetBody()
			require.NoError(t, err)
			replayed, err := io.ReadAll(replay)
			require.NoError(t, err)
			require.Equal(t, got, replayed)
		})
	}
}

// A body that fails to read while the secret is added fails the request as
// the HTTP stack would: with a network error.
func TestUserCacheSecretTransportBodyReadFailureIsANetworkError(t *testing.T) {
	var got []byte
	cause := errors.New("read failed")
	req := postJSONRequest(t, "https://enclave.example.com/v1/chat/completions", "")
	req.Body = io.NopCloser(iotest.ErrReader(cause))
	_, err := captureTransport("s1", &got, nil).RoundTrip(req)
	testutil.RequireCategory(t, err, errs.ErrNetwork)
	require.ErrorIs(t, err, cause)
}

func TestUserCacheSecretTransportSkipsIneligibleRequests(t *testing.T) {
	t.Run("non-allowlisted endpoint forwards the body untouched", func(t *testing.T) {
		for _, path := range []string{"/v1/embeddings", "/embeddings"} {
			var got []byte
			transport := captureTransport("s1", &got, nil)
			const raw = `{"model":"m","input":"text"}`
			_, err := transport.RoundTrip(postJSONRequest(t, "https://enclave.example.com"+path, raw))
			require.NoError(t, err)
			require.Equal(t, raw, string(got))
		}
	})

	t.Run("GET with no body is forwarded as-is", func(t *testing.T) {
		transport := captureTransport("s1", nil, nil)
		req, err := http.NewRequest(http.MethodGet, "https://enclave.example.com/v1/models", nil)
		require.NoError(t, err)
		resp, err := transport.RoundTrip(req)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("missing resolved secret skips injection", func(t *testing.T) {
		var got []byte
		transport := captureTransport("", &got, nil)
		const raw = `{"model":"m"}`
		_, err := transport.RoundTrip(postJSONRequest(t, "https://enclave.example.com/v1/chat/completions", raw))
		require.NoError(t, err)
		require.Equal(t, raw, string(got))
	})
}

func TestUserCacheSecretTransportInjectsIntoStreamingBody(t *testing.T) {
	var got []byte
	var sent *http.Request
	transport := captureTransport(testRootSecret, &got, &sent)
	req, err := http.NewRequest(
		http.MethodPost,
		"https://enclave.example.com/v1/chat/completions",
		io.NopCloser(strings.NewReader(`{"model":"m"}`)),
	)
	require.NoError(t, err)
	require.Nil(t, req.GetBody)

	_, err = transport.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, `{"cache_salt":"`+testSentSalt+`","model":"m","user_cache_secret":"`+testSentSecret+`"}`, string(got))
	require.Equal(t, int64(len(got)), sent.ContentLength)
	require.NotNil(t, sent.GetBody)
	replay, err := sent.GetBody()
	require.NoError(t, err)
	replayed, err := io.ReadAll(replay)
	require.NoError(t, err)
	require.Equal(t, got, replayed)
}

// The body carries the secret derived from its own non-empty string, and
// otherwise from the client-level secret, in place of whatever the caller
// wrote. The root secret itself is never sent.
func TestUserCacheSecretTransportReplacesTheCallersValue(t *testing.T) {
	for name, tc := range map[string]struct{ client, raw string }{
		"a per-request secret":         {"client-level", `{"model":"m","user_cache_secret":"test-secret"}`},
		"a caller's salt":              {testRootSecret, `{"model":"m","cache_salt":"the caller's"}`},
		"an empty string":              {testRootSecret, `{"model":"m","seed":9007199254740993,"user_cache_secret":""}`},
		"an escaped name":              {testRootSecret, `{"model":"m","user_cache_secre\u0074":""}`},
		"a value that is not a string": {testRootSecret, `{"model":"m","user_cache_secret":null}`},
		"a repeated member":            {testRootSecret, `{"user_cache_secret":"","user_cache_secret":""}`},
	} {
		t.Run(name, func(t *testing.T) {
			var got []byte
			var sent *http.Request
			transport := captureTransport(tc.client, &got, &sent)
			_, err := transport.RoundTrip(postJSONRequest(t, "https://enclave.example.com/v1/chat/completions", tc.raw))
			require.NoError(t, err)

			var body map[string]any
			decoder := json.NewDecoder(bytes.NewReader(got))
			decoder.UseNumber()
			require.NoError(t, decoder.Decode(&body))
			require.Equal(t, testSentSecret, body[cachesecret.Field])
			require.Equal(t, testSentSalt, body[cachesecret.SaltField])
			require.Equal(t, 1, strings.Count(string(got), cachesecret.Field), "one member carries it")
			if seed, ok := body["seed"]; ok {
				require.Equal(t, json.Number("9007199254740993"), seed)
			}
			replay, err := sent.GetBody()
			require.NoError(t, err)
			replayed, err := io.ReadAll(replay)
			require.NoError(t, err)
			require.Equal(t, got, replayed)
		})
	}

	var got []byte
	_, err := captureTransport("client-level", &got, nil).RoundTrip(postJSONRequest(t, "https://enclave.example.com/v1/chat/completions", `{"model":"m"}`))
	require.NoError(t, err)
	require.NotContains(t, string(got), "client-level", "the root secret never leaves the client")
	require.Contains(t, string(got), `"user_cache_secret":"XgDuBfDS57rbdc35Cm4dQ4tapfnikYuzJzrnC3HicuY"`, "another root secret gives another secret")
}

func TestUserCacheSecretTransportNonObjectBodies(t *testing.T) {
	// The trailing '}' / ']' cases are the regression: dec.More() reports
	// "no more elements" at either byte, so they used to be re-marshaled
	// with the trailing bytes silently dropped.
	for _, raw := range []string{
		`not json`,
		`[1,2,3]`,
		`null`,
		`{"model":"m"} trailing`,
		`{"model":"m"}}`,
		`{"model":"m"}]`,
		`{"model":"m"}} garbage`,
	} {
		t.Run(raw, func(t *testing.T) {
			var got []byte
			transport := captureTransport("s1", &got, nil)
			_, err := transport.RoundTrip(postJSONRequest(t, "https://enclave.example.com/v1/chat/completions", raw))
			require.NoError(t, err)
			require.Equal(t, raw, string(got), "bodies the router-side schema would reject must be forwarded untouched")
		})
	}
}

func TestUserCacheSecretTransportInvalidUTF8(t *testing.T) {
	raw := []byte{'{', '"', 'x', '"', ':', '"', 0xff, '"', '}'}
	var got []byte
	transport := captureTransport(testRootSecret, &got, nil)
	req, err := http.NewRequest(
		http.MethodPost,
		"https://enclave.example.com/v1/chat/completions",
		bytes.NewReader(raw),
	)
	require.NoError(t, err)
	_, err = transport.RoundTrip(req)
	require.NoError(t, err)
	require.Equal(t, `{"cache_salt":"`+testSentSalt+`","user_cache_secret":"`+testSentSecret+`","x":"`+"\xff"+`"}`, string(got), "a byte that is not valid UTF-8 is sent as it is")
}

func TestUserCacheSecretTransportAllowsTrailingWhitespace(t *testing.T) {
	// Trailing whitespace is not trailing data: strict JSON parsers accept
	// it, so the injection must too — clients routinely end bodies with \n.
	var got []byte
	transport := captureTransport(testRootSecret, &got, nil)
	_, err := transport.RoundTrip(postJSONRequest(t,
		"https://enclave.example.com/v1/chat/completions", "{\"model\":\"m\"}\n\t "))
	require.NoError(t, err)

	var body map[string]any
	require.NoError(t, json.Unmarshal(got, &body))
	require.Equal(t, testSentSecret, body[cachesecret.Field])
}

func TestUserCacheSecretTransportPreservesNumberPrecision(t *testing.T) {
	// 2^53+1 is not representable as float64; naive decoding would corrupt it.
	var got []byte
	transport := captureTransport("s1", &got, nil)
	_, err := transport.RoundTrip(postJSONRequest(t,
		"https://enclave.example.com/v1/chat/completions", `{"model":"m","seed":9007199254740993}`))
	require.NoError(t, err)
	require.Contains(t, string(got), `"seed":9007199254740993`)
}

// TestUserCacheSecretThroughOpenAIClient drives the real OpenAI client through
// the transport to a local server, pinning that the secret rides requests
// exactly as the SDK builds them, and that a per-request field set via
// request options is the root secret in the client-level secret's place.
func TestUserCacheSecretThroughOpenAIClient(t *testing.T) {
	var received map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v1/chat/completions", r.URL.Path)
		require.NoError(t, json.NewDecoder(r.Body).Decode(&received))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer server.Close()

	httpClient := &http.Client{Transport: &userCacheSecretTransport{
		secret:    testRootSecret,
		transport: http.DefaultTransport,
	}}
	oai := openai.NewClient(
		option.WithAPIKey("test"),
		option.WithBaseURL(server.URL+"/v1/"),
		option.WithHTTPClient(httpClient),
	)

	params := openai.ChatCompletionNewParams{
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("hi")},
		Model:    "m",
	}

	_, err := oai.Chat.Completions.New(context.Background(), params)
	require.NoError(t, err)
	require.Equal(t, testSentSecret, received[cachesecret.Field])

	_, err = oai.Chat.Completions.New(context.Background(), params,
		option.WithJSONSet(cachesecret.Field, "end-user-7"))
	require.NoError(t, err)
	require.Equal(t, "T1aAirm078YkkydDp_LNSi72nr8drxC5LmwN4TIl_YE", received[cachesecret.Field],
		"a per-request field must be the root secret that the body's secret is derived from")

	_, err = oai.Chat.Completions.New(context.Background(), params,
		option.WithJSONSet(cachesecret.Field, ""))
	require.NoError(t, err)
	require.Equal(t, testSentSecret, received[cachesecret.Field],
		"an empty per-request field must leave the client-level secret as the root")
}

func TestCacheSecretBodyCanReplay(t *testing.T) {
	var bodies []string
	read := func(body io.ReadCloser) {
		raw, err := io.ReadAll(body)
		require.NoError(t, err)
		body.Close()
		bodies = append(bodies, string(raw))
	}
	transport := WithCacheSecret(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		read(req.Body)
		// The enclave stack below replays the body once after a key rejection.
		require.NotNil(t, req.GetBody)
		replay, err := req.GetBody()
		require.NoError(t, err)
		read(replay)
		return newResponse(http.StatusOK, "ok"), nil
	}), testRootSecret)
	req, err := http.NewRequest(http.MethodPost, "https://enclave.example/v1/chat/completions", io.NopCloser(strings.NewReader(`{"model":"gpt-oss-120b"}`)))
	require.NoError(t, err)
	require.Nil(t, req.GetBody)
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Len(t, bodies, 2)
	require.Equal(t, bodies[0], bodies[1])
	var fields map[string]any
	require.NoError(t, json.Unmarshal([]byte(bodies[1]), &fields))
	require.Equal(t, testSentSecret, fields[cachesecret.Field])
}

func TestCacheSecretClosesIdleConnections(t *testing.T) {
	inner := &idleCountingTransport{}
	transport := WithCacheSecret(inner, "cache-secret")
	transport.(interface{ CloseIdleConnections() }).CloseIdleConnections()
	require.Equal(t, 1, inner.closes)
}
