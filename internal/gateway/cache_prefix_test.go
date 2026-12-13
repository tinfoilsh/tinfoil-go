package gateway

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// prefixOf returns the cache prefix of a request with body to path.
func prefixOf(t *testing.T, path, body string) string {
	t.Helper()
	_, prefix := sealCacheScopeAt(t, path, floorTestSecret, floorTestCaller, body)
	return prefix
}

// A prefix covers the prompt_cache_key, the tools, the system message and the
// first user message, as the model router's routing key does.
func TestCachePrefixCoversWhatTheRouterKeysOn(t *testing.T) {
	const path = "/v1/chat/completions"
	long := strings.Repeat("x", minPrefixPromptBytes)
	chat := func(tools, system, user, rest string) string {
		return `{"model":"test-model","tools":` + tools + `,"messages":[{"role":"system","content":"` + system +
			`"},{"role":"user","content":"` + user + `"}` + rest + `]}`
	}
	const tool = `[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]`
	base := prefixOf(t, path, chat(tool, "be brief", "first question "+long, ""))
	require.NotEmpty(t, base)

	require.Equal(t, base, prefixOf(t, path, chat(tool, "be brief", "first question "+long,
		`,{"role":"assistant","content":"an answer"},{"role":"user","content":"a second question"}`)), "later turns of a conversation keep its prefix")
	require.Equal(t, base, prefixOf(t, path, chat(`[{"function":{"parameters":{"type":"object"},"name":"lookup"},"type":"function"}]`,
		"be brief", "first question "+long, "")), "the order of an object's members changes nothing")
	require.Equal(t, base, prefixOf(t, path, strings.Replace(chat(tool, "be brief", "first question "+long, ""),
		`"role":"system"`, `"role":"developer"`, 1)), "either role names the system message")
	require.Equal(t, base, prefixOf(t, path, strings.Replace(chat(tool, "be brief", "first question "+long, ""),
		`"model":"test-model"`, `"model":"test-model","temperature":0.5`, 1)), "what is not prompt is not covered")

	for change, body := range map[string]string{
		"another first user message": chat(tool, "be brief", "another question "+long, ""),
		"another system message":     chat(tool, "be thorough", "first question "+long, ""),
		"other tools":                chat(`[{"type":"function","function":{"name":"search"}}]`, "be brief", "first question "+long, ""),
		"a prompt_cache_key":         `{"prompt_cache_key":"tenant-a",` + chat(tool, "be brief", "first question "+long, "")[1:],
	} {
		require.NotEqual(t, base, prefixOf(t, path, body), change)
		require.NotEmpty(t, prefixOf(t, path, body), change)
	}
	require.NotEqual(t, prefixOf(t, path, `{"prompt_cache_key":"tenant-a",`+chat(tool, "be brief", "first question "+long, "")[1:]),
		prefixOf(t, path, `{"prompt_cache_key":"tenant-b",`+chat(tool, "be brief", "first question "+long, "")[1:]))

	// The three fields share one window, as in the router: a system message
	// that fills it leaves the first user message out, so the conversations
	// of one application share a prefix.
	fills := strings.Repeat("s", prefixWindowBytes)
	require.Equal(t, prefixOf(t, path, chat("null", fills, "one question "+long, "")),
		prefixOf(t, path, chat("null", fills, "another question "+long, "")))
	require.NotEqual(t, prefixOf(t, path, chat("null", fills[:prefixWindowBytes/2], "one question "+long, "")),
		prefixOf(t, path, chat("null", fills[:prefixWindowBytes/2], "another question "+long, "")))
	require.Equal(t, prefixOf(t, path, chat("null", "be brief", "same start "+long+" one end", "")),
		prefixOf(t, path, chat("null", "be brief", "same start "+long+" another end", "")), "what lies past the window changes nothing")
}

func TestCachePrefixOfEachEndpoint(t *testing.T) {
	long := strings.Repeat("x", minPrefixPromptBytes)
	for name, tc := range map[string]struct{ path, body, other string }{
		"responses: instructions and the first user input": {
			"/v1/responses",
			`{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"first ` + long + `"}]}`,
			`{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"other ` + long + `"}]}`,
		},
		"responses: a text input": {
			"/v1/responses",
			`{"model":"test-model","input":"first ` + long + `"}`,
			`{"model":"test-model","input":"other ` + long + `"}`,
		},
		"completions: the prompt": {
			"/v1/completions",
			`{"model":"test-model","prompt":"first ` + long + `"}`,
			`{"model":"test-model","prompt":"other ` + long + `"}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.NotEmpty(t, prefixOf(t, tc.path, tc.body))
			require.NotEqual(t, prefixOf(t, tc.path, tc.body), prefixOf(t, tc.path, tc.other))
			require.Equal(t, prefixOf(t, tc.path, tc.body), prefixOf(t, tc.path, `{"max_tokens":5,`+tc.body[1:]))
		})
	}
	require.Equal(t,
		prefixOf(t, "/v1/responses", `{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"first `+long+`"}]}`),
		prefixOf(t, "/v1/responses", `{"model":"test-model","instructions":"be brief","input":[{"role":"user","content":"first `+long+`"},{"role":"assistant","content":"answer"}]}`),
		"later input items keep the prefix")
}

// The vector of the client specification, and the bytes that a prefix is the
// HMAC of: the prompt_cache_key and the three flattened fields, each behind
// its length.
func TestCachePrefixVector(t *testing.T) {
	require.Equal(t, specCachePrefix, prefixOf(t, "/v1/chat/completions", specCacheBody))
	input := func(members string) string {
		var fields map[string]json.RawMessage
		require.NoError(t, json.Unmarshal([]byte(members), &fields))
		return string(prefixInput("/v1/chat/completions", fields))
	}
	require.Equal(t,
		"\x00\x00\x00\x04spec"+"\x00\x00\x00\x00"+"\x00\x00\x00\x00"+"\x00\x00\x00\x09\x00\x00\x00\x05hello",
		input(specCacheBody))
	require.Equal(t,
		"\x00\x00\x00\x01k"+
			"\x00\x00\x00\x2b\x00\x00\x00\x01n\x00\x00\x00\x031.5\x00\x00\x00\x04name\x00\x00\x00\x01f\x00\x00\x00\x06strict\x00\x00\x00\x04true"+
			"\x00\x00\x00\x07\x00\x00\x00\x03sys"+
			"\x00\x00\x00\x00",
		input(`{"prompt_cache_key":"k","tools":[{"strict":true,"name":"f","n":1.5}],"messages":[{"role":"system","content":"sys"}]}`),
		"object members go by name, and each name and scalar behind its length")
	require.Contains(t, input(`{"prompt_cache_key":"k","tools":[{"n":1.50e0,"big":12345678901234567890}]}`),
		"\x00\x00\x00\x03big\x00\x00\x00\x1412345678901234567890\x00\x00\x00\x01n\x00\x00\x00\x061.50e0", "a number is its token in the body")
}
