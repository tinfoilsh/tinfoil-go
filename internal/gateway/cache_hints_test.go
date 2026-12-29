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

// hintsFlagsAndSize are the members that every request with a prompt has
// beside its version and its tokens.
const hintsFlagsAndSize = "whn"

// The vectors of the client specification, and a chat about an inline image.
func TestCacheHintsVectors(t *testing.T) {
	const chat, partition = "/v1/chat/completions", "v=1; p=2887dac03c29918ecc3f73d87cbdcb32"
	require.Equal(t, specCacheHints, hintsOf(t, chat, specCacheBody))
	user := func(content string) string {
		return `{"model":"test-model","messages":[{"role":"user","content":"` + content + `"}]}`
	}
	image := "data:image/png;base64," + strings.Repeat("A", 2978)
	for name, tc := range map[string]struct{ path, body, want string }{
		"a user message past the window of its first token": {chat,
			user(strings.Repeat("word ", 400)),
			partition + "; u=5e9ba26abd879cd7f132ab411c54cb89; c=0cee1ab4509002beb63336f382c086db; w=0; h=0; n=2000"},
		"a user message past the window of its second token": {chat,
			user(strings.Repeat("word ", 4000)),
			partition + "; u=5e9ba26abd879cd7f132ab411c54cb89; c=efdd3a1b9358c2931a88922ee0c61b30; w=0; h=0; n=20000"},
		"a longer one that is the same in that window": {chat,
			user(strings.Repeat("word ", 4001)),
			partition + "; u=5e9ba26abd879cd7f132ab411c54cb89; c=f54ea6bbccacdf54935d965ea3f45800; w=0; h=0; n=20005"},
		"a later turn of a chat under a long system prompt": {chat,
			`{"messages":[{"role":"system","content":"` + strings.Repeat("a", 2000) + `"},{"role":"user","content":"hello"},{"role":"assistant","content":"hi"},{"role":"user","content":"more"}]}`,
			partition + "; s=71840e758bdcc92cb31ab96007aebe89; u=547ca5cd239b55d21b629ae556826be4; c=4e84d293459efbb1816bd017270502cc; w=1; h=1; n=2011"},
		"a completion": {"/v1/completions",
			`{"prompt":"Once upon a time","prompt_cache_key":"k1"}`,
			partition + "; k=c6c8382c3855a533575591dd2f536be9; s=34b6e5c20c9d73bdcabcb0062a9587b6; w=0; h=0; n=16"},
		"a response that continues a stored one": {"/v1/responses",
			`{"instructions":"be brief","input":[{"role":"user","content":"hi"}],"previous_response_id":"resp_1"}`,
			partition + "; s=20873254bb5b9b6807929e1c61395538; w=0; h=1; n=10"},
		"a chat about an inline image": {chat,
			`{"messages":[{"role":"user","content":[{"type":"text","text":"what is this"},{"type":"image_url","image_url":{"url":"` + image + `"}}]}]}`,
			partition + "; u=e864fa5539fc1119fa278c0af972b644; c=f0527772aa35f487f85c2da51c787936; w=0; h=0; n=12"},
	} {
		require.Equal(t, tc.want, hintsOf(t, tc.path, tc.body), name)
	}
}

// A token stands for one field of the body, whatever the other fields are,
// and is left out when the body has nothing for it. The version, the
// partition, the two flags and the size are always there.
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
			require.Len(t, got, len(tc.same)+len(tc.other)+len(hintsFlagsAndSize), "%v", got)
			for _, token := range tc.same {
				require.Equal(t, spec[string(token)], got[string(token)], "%c", token)
			}
			for _, token := range tc.other {
				require.Len(t, got[string(token)], 2*hintsTokenBytes, "%c", token)
				require.NotEqual(t, spec[string(token)], got[string(token)], "%c", token)
			}
			for _, member := range hintsFlagsAndSize {
				require.Contains(t, got, string(member))
			}
		})
	}
	_, hints := sealCacheScope(t, "other-secret", "", specCacheBody)
	for name, token := range spec {
		if !strings.Contains("v"+hintsFlagsAndSize, name) {
			require.NotContains(t, hints, token, "another root secret gives another %s", name)
		}
	}
}

// Each field has a window of its own: a field that grows past its window
// keeps its token. The token of the conversation covers a longer window of
// the first user message and the length of the whole message, which tells
// apart two messages that differ past that window unless they are as long as
// each other.
func TestCacheHintsBoundEachField(t *testing.T) {
	const path = "/v1/chat/completions"
	body := func(system, user string) string {
		return `{"model":"test-model","messages":[{"role":"system","content":"` + system + `"},{"role":"user","content":"` + user + `"}]}`
	}
	fills := strings.Repeat("s", hintsFieldBytes)
	base := tokensOf(t, path, body(fills, "first "+fills+" one end"))
	more := tokensOf(t, path, body(fills+" and more", "first "+fills+" another end"))
	require.Equal(t, base["s"], more["s"], "what lies past the window of the system message changes nothing")
	require.Equal(t, base["u"], more["u"], "nor what lies past the window of the first user message")
	require.NotEqual(t, base["c"], more["c"], "which the token of the conversation covers")
	require.NotEmpty(t, base["u"], "a system message that fills its window leaves the user message its own")
	require.NotEqual(t, base["u"], tokensOf(t, path, body(fills, "other "+fills))["u"])

	conversation := func(user string) string { return tokensOf(t, path, body("sys", user))["c"] }
	// The window of 16,384 bytes holds the first bytes of a message behind
	// their length, which takes 4 of them.
	const held = 16380
	message := strings.Repeat("m", 2*held)
	changed := func(at int) string { return message[:at] + "M" + message[at+1:] }
	require.Equal(t, conversation(message), conversation(changed(held)), "a message that is as long, and the same in its window, has the same token")
	require.NotEqual(t, conversation(message), conversation(changed(held-1)), "the last byte of the window changes it")
	require.NotEqual(t, conversation(message), conversation(message+"m"), "and so does the length of a message that differs past its window alone")
}

// The size is that of the prompt's text: the strings of the tools and, of
// each message or input item, the text of its content, its tool calls, its
// arguments and the text of its output. Names, numbers, what a content part
// holds beside text, and the rest of the body do not count.
func TestCacheHintsCountTheTextOfThePrompt(t *testing.T) {
	const chat, responses, completions = "/v1/chat/completions", "/v1/responses", "/v1/completions"
	const image = `"data:image/png;base64,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`
	for name, tc := range map[string]struct {
		path, body string
		size       int
	}{
		"chat: the content of every message": {chat,
			`{"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"},{"role":"assistant","content":"hi"}]}`,
			len("sys") + len("hello") + len("hi")},
		"chat: neither the other members nor the spaces of the body": {chat,
			`{"temperature":0.5, "metadata":{"note":"unread"}, "messages":[ {"role":"user","content":"hello","name":"someone"} ]}`,
			len("hello")},
		"chat: the strings of the tools, without names and numbers": {chat,
			`{"tools":[{"type":"function","function":{"name":"f","strict":true,"limit":12345}}],"messages":[{"role":"user","content":"hello"}]}`,
			len("function") + len("f") + len("hello")},
		"chat: the text parts of a content, without an inline image": {chat,
			`{"messages":[{"role":"user","content":[{"type":"text","text":"what is this"},{"type":"image_url","image_url":{"url":` + image + `}}]}]}`,
			len("what is this")},
		"chat: a tool call and the output of the tool": {chat,
			`{"messages":[{"role":"user","content":"hello"},{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"f","arguments":"{\"q\":1}"}}]},{"role":"tool","tool_call_id":"call_1","content":"result"}]}`,
			len("hello") + len("call_1") + len("function") + len("f") + len(`{"q":1}`) + len("result")},
		"chat: messages that are no list": {chat,
			`{"messages":{"content":"hello","note":"x"}}`,
			len("hello") + len("x")},
		"responses: the instructions and a text input": {responses,
			`{"instructions":"be brief","input":"hello"}`,
			len("be brief") + len("hello")},
		"responses: the text, the arguments and the outputs of the input items": {responses,
			`{"instructions":"be brief","input":[{"role":"user","content":[{"type":"input_text","text":"hello"},{"type":"input_image","image_url":` + image + `}]},{"type":"function_call","call_id":"call_1","name":"f","arguments":"{\"q\":1}"},{"type":"function_call_output","call_id":"call_1","output":"result"},{"type":"function_call_output","call_id":"call_2","output":[{"type":"input_text","text":"more"},{"type":"input_image","image_url":` + image + `}]}]}`,
			len("be brief") + len("hello") + len(`{"q":1}`) + len("result") + len("more")},
		"completions: the prompt": {completions,
			`{"prompt":"Once upon a time"}`,
			len("Once upon a time")},
		"completions: a list of prompts": {completions,
			`{"prompt":["one","two"]}`,
			len("one") + len("two")},
		"completions: the prompt alone, whatever messages the body carries": {completions,
			`{"prompt":"hi","messages":[{"role":"assistant","content":[{"type":"image_url","image_url":{"url":` + image + `}}],"tool_calls":[{"id":"call_1"}]}]}`,
			len("hi")},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, strconv.Itoa(tc.size), tokensOf(t, tc.path, tc.body)["n"])
		})
	}
}

// A request says whether its tools and its system prompt fill a window
// together, each flattened for itself, which is a prefix that conversations
// share. A flattening counts the length before each of its strings, and can
// end up to one such length short of its window.
func TestCacheHintsSayWhetherThePrefixFillsAWindow(t *testing.T) {
	const chat, responses, completions = "/v1/chat/completions", "/v1/responses", "/v1/completions"
	// A window counts as filled from 1,020 bytes. A string flattens to
	// itself behind a length of 4 bytes, so one of 1,016 bytes is the
	// shortest that fills a window, and tools flattens to 13 bytes.
	const fills = 1016
	const tools, toolsBytes = `"tools":[{"name":"f"}]`, 13
	text := func(size int) string { return `"` + strings.Repeat("s", size) + `"` }
	system := func(content string) string { return `"messages":[{"role":"system","content":` + content + `}]` }
	for name, tc := range map[string]struct{ path, body, filled string }{
		"nothing before a long user message":                  {chat, `{"messages":[{"role":"user","content":` + text(4*hintsFieldBytes) + `}]}`, hintsNo},
		"a system prompt that is one byte short":              {chat, `{` + system(text(fills-1)) + `}`, hintsNo},
		"a system prompt that fills the window":               {chat, `{` + system(text(fills)) + `}`, hintsYes},
		"a system prompt past the window":                     {chat, `{` + system(text(4*hintsFieldBytes)) + `}`, hintsYes},
		"tools and a system prompt, one byte short together":  {chat, `{` + tools + `,` + system(text(fills-toolsBytes-1)) + `}`, hintsNo},
		"tools and a system prompt that fill it together":     {chat, `{` + tools + `,` + system(text(fills-toolsBytes)) + `}`, hintsYes},
		"a system prompt whose flattening ends short of it":   {chat, `{` + system(`[`+text(fills+1)+`,"more"]`) + `}`, hintsYes},
		"responses: instructions that are one byte short":     {responses, `{"instructions":` + text(fills-1) + `,"input":"hello"}`, hintsNo},
		"responses: instructions that fill the window":        {responses, `{"instructions":` + text(fills) + `,"input":"hello"}`, hintsYes},
		"completions: a prompt that is one byte short":        {completions, `{"prompt":` + text(fills-1) + `}`, hintsNo},
		"completions: a prompt, in the system prompt's place": {completions, `{"prompt":` + text(fills) + `}`, hintsYes},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.filled, tokensOf(t, tc.path, tc.body)["w"])
		})
	}
}

// A request says whether it continues a conversation: its messages or its
// input items hold a turn of the model, or it continues a stored response.
func TestCacheHintsSayWhetherARequestContinuesAConversation(t *testing.T) {
	const chat, responses, completions = "/v1/chat/completions", "/v1/responses", "/v1/completions"
	for name, tc := range map[string]struct{ path, body, later string }{
		"chat: a first turn":                      {chat, `{"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hello"}]}`, hintsNo},
		"chat: a message of the assistant":        {chat, `{"messages":[{"role":"user","content":"hello"},{"role":"assistant","content":"hi"},{"role":"user","content":"more"}]}`, hintsYes},
		"chat: the output of a tool alone":        {chat, `{"messages":[{"role":"user","content":"hello"},{"role":"tool","content":"result"}]}`, hintsNo},
		"responses: a text input":                 {responses, `{"input":"hello"}`, hintsNo},
		"responses: a first turn":                 {responses, `{"input":[{"role":"developer","content":"sys"},{"role":"user","content":"hello"}]}`, hintsNo},
		"responses: a message of the assistant":   {responses, `{"input":[{"role":"user","content":"hello"},{"role":"assistant","content":"hi"}]}`, hintsYes},
		"responses: a call of a tool":             {responses, `{"input":[{"role":"user","content":"hello"},{"type":"function_call","call_id":"call_1","name":"f","arguments":"{}"}]}`, hintsYes},
		"responses: reasoning":                    {responses, `{"input":[{"role":"user","content":"hello"},{"type":"reasoning","summary":[]}]}`, hintsYes},
		"responses: the output of a tool alone":   {responses, `{"input":[{"type":"function_call_output","call_id":"call_1","output":"result"}]}`, hintsNo},
		"responses: a stored response":            {responses, `{"input":"more","previous_response_id":"resp_1"}`, hintsYes},
		"responses: no stored response":           {responses, `{"input":"hello","previous_response_id":null}`, hintsNo},
		"completions: a prompt":                   {completions, `{"prompt":"Once upon a time"}`, hintsNo},
		"completions: a stored response":          {completions, `{"prompt":"Once upon a time","previous_response_id":"resp_1"}`, hintsNo},
		"completions: a message of the assistant": {completions, `{"prompt":"Once upon a time","messages":[{"role":"assistant","content":"hi"}]}`, hintsYes},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.later, tokensOf(t, tc.path, tc.body)["h"])
		})
	}
}

// Each endpoint names its fields in its own way. In a Responses body the
// system field is the instructions, and without them the first system or
// developer item of the input, and a body that continues a stored response
// has no first user message. The prompt of a completion stands in the system
// prompt's place, and no message of that body is read for a token.
func TestCacheHintsOfEachEndpoint(t *testing.T) {
	spec := tokensOf(t, "/v1/chat/completions", specCacheBody)
	for name, tc := range map[string]struct{ path, body, same string }{
		"responses: instructions and the first user input": {"/v1/responses", `{"instructions":"sys","input":[{"role":"user","content":"hello"},{"role":"assistant","content":"hi"}]}`, "vpsuc"},
		"responses: a developer item of the input":         {"/v1/responses", `{"input":[{"role":"developer","content":"sys"},{"role":"user","content":"hello"}]}`, "vpsuc"},
		"responses: a system item of the input":            {"/v1/responses", `{"input":[{"role":"user","content":"hello"},{"role":"system","content":"sys"}]}`, "vpsuc"},
		"responses: instructions before an item":           {"/v1/responses", `{"instructions":"sys","input":[{"role":"developer","content":"other"},{"role":"user","content":"hello"}]}`, "vpsuc"},
		"responses: a text input":                          {"/mount/v1/responses", `{"input":"hello"}`, "vpuc"},
		"responses: the input after a stored response":     {"/v1/responses", `{"instructions":"sys","input":[{"role":"user","content":"hello"}],"previous_response_id":"resp_1"}`, "vps"},
		"responses: a text input after a stored response":  {"/v1/responses", `{"input":"hello","previous_response_id":"resp_1"}`, "vp"},
		"completions: the prompt":                          {"/v1/completions", `{"prompt":"sys","messages":[{"role":"system","content":"other"},{"role":"user","content":"hello"}]}`, "vps"},
	} {
		t.Run(name, func(t *testing.T) {
			got := tokensOf(t, tc.path, tc.body)
			require.Len(t, got, len(tc.same)+len(hintsFlagsAndSize), "%v", got)
			for _, token := range tc.same {
				require.Equal(t, spec[string(token)], got[string(token)], "%c", token)
			}
		})
	}
	const embedded = `{"model":"test-model","input":"hello"}`
	require.Equal(t, "v=1; p="+spec["p"]+"; n="+strconv.Itoa(len(embedded)), hintsOf(t, "/v1/embeddings", embedded), "an endpoint that carries no cache secret has the partition and the size of the body alone")
}
