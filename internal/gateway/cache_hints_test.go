package gateway

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const hintsTestSecret = "test-secret"

// hintsOf returns the cache hints of a request with body to path, as the
// replica receives them, under the root secret test-secret. A body that
// names no model is given one.
func hintsOf(t *testing.T, path, body string) string {
	t.Helper()
	if !strings.Contains(body, `"model"`) {
		body = `{"model":"test-model",` + body[1:]
	}
	_, hints := sealCacheScopeAt(t, path, hintsTestSecret, "", body)
	return hints
}

// tokensOf returns the members of the cache hints of a request with body to
// path by name.
func tokensOf(t *testing.T, path, body string) map[string]string {
	t.Helper()
	tokens := map[string]string{}
	for _, member := range strings.Split(hintsOf(t, path, body), "; ") {
		name, value, ok := strings.Cut(member, "=")
		require.True(t, ok, member)
		tokens[name] = value
	}
	return tokens
}

// The vectors of the client specification.
func TestCacheHintsVectors(t *testing.T) {
	const path = "/v1/chat/completions"
	require.Equal(t, specCacheHints, hintsOf(t, path, specCacheBody))
	long := `{"model":"test-model","messages":[{"role":"user","content":"` + strings.Repeat("word ", 400) + `"}]}`
	require.Equal(t, "v=1; p=2887dac03c29918ecc3f73d87cbdcb32; u=5e9ba26abd879cd7f132ab411c54cb89; c=b2ba624e9fd5a2fa25182d000a0c3017; n=2064", hintsOf(t, path, long),
		"the first token of the user message covers its first bytes, and the second all of it")
}

// A token stands for one field of the body, whatever the other fields are,
// and is left out when the body has nothing for it. The version, the
// partition and the size are always there.
func TestCacheHintsHaveATokenForEachFieldOfTheBody(t *testing.T) {
	const path = "/v1/chat/completions"
	spec := tokensOf(t, path, specCacheBody)
	for name, tc := range map[string]struct {
		body string
		// same are the tokens that the body shares with specCacheBody, and
		// other the ones that it has with another value.
		same, other string
	}{
		"nothing but a model":                        {`{"model":"test-model"}`, "vp", ""},
		"a prompt_cache_key":                         {`{"prompt_cache_key":"spec"}`, "vpk", ""},
		"an empty prompt_cache_key":                  {`{"prompt_cache_key":""}`, "vp", ""},
		"a prompt_cache_key of no text":              {`{"prompt_cache_key":7}`, "vp", ""},
		"another prompt_cache_key":                   {`{"prompt_cache_key":"other"}`, "vp", "k"},
		"tools, with their members in another order": {`{"tools":[{"n":1.5,"name":"f","strict":true}]}`, "vpt", ""},
		"other tools":                                {`{"tools":[{"name":"g"}]}`, "vp", "t"},
		"no tools in the list":                       {`{"tools":[]}`, "vp", ""},
		"a system message":                           {`{"messages":[{"role":"system","content":"sys"}]}`, "vps", ""},
		"a developer message":                        {`{"messages":[{"role":"developer","content":"sys"}]}`, "vps", ""},
		"another system message":                     {`{"messages":[{"role":"system","content":"other"}]}`, "vp", "s"},
		"a user message":                             {`{"messages":[{"role":"user","content":"hello"}]}`, "vpuc", ""},
		"a later turn":                               {`{"messages":[{"role":"user","content":"hello"},{"role":"assistant","content":"hi"},{"role":"user","content":"more"}]}`, "vpuc", ""},
		"another first user message":                 {`{"messages":[{"role":"user","content":"other"}]}`, "vp", "uc"},
		"an assistant message alone":                 {`{"messages":[{"role":"assistant","content":"hello"}]}`, "vp", ""},
		"every field, and a sampling parameter":      {`{"temperature":0.5,` + specCacheBody[1:], "vpktsuc", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := tokensOf(t, path, tc.body)
			require.Len(t, got, len(tc.same)+len(tc.other)+1, "%v", got)
			for _, token := range tc.same {
				require.Equal(t, spec[string(token)], got[string(token)], "%c", token)
			}
			for _, token := range tc.other {
				require.Len(t, got[string(token)], 2*hintsTokenBytes, "%c", token)
				require.NotEqual(t, spec[string(token)], got[string(token)], "%c", token)
			}
			require.Contains(t, got, "n")
		})
	}
	_, hints := sealCacheScope(t, "other-secret", "", specCacheBody)
	for name, token := range spec {
		if name != "v" && name != "n" {
			require.NotContains(t, hints, token, "another root secret gives another %s", name)
		}
	}
}

// The size is the length of the body that the caller sent, and each field
// has a window of its own: a field that grows past its window keeps its
// token, and the token of the whole first user message changes.
func TestCacheHintsCountTheBodyAndBoundEachField(t *testing.T) {
	const path = "/v1/chat/completions"
	body := func(system, user string) string {
		return `{"model":"test-model","messages":[{"role":"system","content":"` + system + `"},{"role":"user","content":"` + user + `"}]}`
	}
	short := body("sys", "hello")
	require.Equal(t, "148", tokensOf(t, path, short+strings.Repeat(" ", 148-len(short)))["n"], "the size counts every byte of the body")

	fills := strings.Repeat("s", hintsFieldBytes)
	base := tokensOf(t, path, body(fills, "first "+fills+" one end"))
	more := tokensOf(t, path, body(fills+" and more", "first "+fills+" another end"))
	require.Equal(t, base["s"], more["s"], "what lies past the window of the system message changes nothing")
	require.Equal(t, base["u"], more["u"], "nor what lies past the window of the first user message")
	require.NotEqual(t, base["c"], more["c"], "which the token of the whole message covers")
	require.NotEqual(t, base["n"], more["n"])
	require.NotEmpty(t, base["u"], "a system message that fills its window leaves the user message its own")
	require.NotEqual(t, base["u"], tokensOf(t, path, body(fills, "other "+fills))["u"])
}

// Each endpoint names its fields in its own way. In a Responses body the
// system field is the instructions, and without them the first system or
// developer item of the input.
func TestCacheHintsOfEachEndpoint(t *testing.T) {
	spec := tokensOf(t, "/v1/chat/completions", specCacheBody)
	for name, tc := range map[string]struct{ path, body, same string }{
		"responses: instructions and the first user input": {"/v1/responses", `{"instructions":"sys","input":[{"role":"user","content":"hello"},{"role":"assistant","content":"hi"}]}`, "vpsuc"},
		"responses: a developer item of the input":         {"/v1/responses", `{"input":[{"role":"developer","content":"sys"},{"role":"user","content":"hello"}]}`, "vpsuc"},
		"responses: a system item of the input":            {"/v1/responses", `{"input":[{"role":"user","content":"hello"},{"role":"system","content":"sys"}]}`, "vpsuc"},
		"responses: instructions before an item":           {"/v1/responses", `{"instructions":"sys","input":[{"role":"developer","content":"other"},{"role":"user","content":"hello"}]}`, "vpsuc"},
		"responses: a text input":                          {"/mount/v1/responses", `{"input":"hello"}`, "vpuc"},
		"completions: the prompt":                          {"/v1/completions", `{"prompt":"hello","messages":[{"role":"system","content":"sys"}]}`, "vpuc"},
	} {
		t.Run(name, func(t *testing.T) {
			got := tokensOf(t, tc.path, tc.body)
			require.Len(t, got, len(tc.same)+1, "%v", got)
			for _, token := range tc.same {
				require.Equal(t, spec[string(token)], got[string(token)], "%c", token)
			}
		})
	}
	const embedded = `{"model":"test-model","input":"hello"}`
	require.Equal(t, "v=1; p="+spec["p"]+"; n="+strconv.Itoa(len(embedded)), hintsOf(t, "/v1/embeddings", embedded), "an endpoint that carries no cache secret has the partition and the size alone")
}
