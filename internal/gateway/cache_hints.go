package gateway

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/tinfoilsh/tinfoil-go/internal/errs"
)

const (
	// The cache hints of a request tell a gateway which requests belong
	// together without telling it what they say: a token for the cache
	// partition and one for each field that the model router keys a request
	// on, each a keyed hash under a key that is derived from the root
	// secret, and the size of the body. A request with a prompt also says
	// whether its tools and system prompt fill a window, whether it
	// continues a conversation, and the size of its prompt's text in place
	// of the body's.
	hintsHeader    = "X-Tinfoil-Cache-Hints"
	hintsDomainTag = "tinfoil/client-cache-hints/v1"
	hintsVersion   = "v=1"
	// unknownSize stands for the size of a body that is not known.
	unknownSize = -1
	// hintsSeparator stands between the header's members.
	hintsSeparator = "; "
	// hintsSetMember leads whether the tools and the system prompt fill a
	// window together, which is a prefix that conversations share, and
	// hintsTurnMember whether the request continues a conversation, each as
	// hintsYes or hintsNo.
	hintsSetMember  = hintsSeparator + "w="
	hintsTurnMember = hintsSeparator + "h="
	hintsYes        = "1"
	hintsNo         = "0"
	// hintsSizeMember leads the size, the header's last member.
	hintsSizeMember = hintsSeparator + "n="
	hintsTokenBytes = 16
	// hintsFieldBytes is how much of the tools, of the system message and of
	// the first user message a token covers, each for itself. One more token
	// covers hintsConversationBytes of the first user message and the length
	// of the whole message.
	hintsFieldBytes     = 1024
	promptCacheKeyField = "prompt_cache_key"
	chatCompletionsPath = "/chat/completions"
	completionsPath     = "/completions"
	responsesPath       = "/responses"
	// hintsConversationBytes is how much of the first user message the token
	// of the conversation covers.
	hintsConversationBytes = 16 * hintsFieldBytes
	// hintsFrameBytes is the length that stands before each name and scalar
	// of a flattened value. A flattening that fills its window can end up to
	// this much short of it.
	hintsFrameBytes = 4
	// previousResponseField names the stored response that a response
	// request continues.
	previousResponseField = "previous_response_id"
)

// cacheHints returns the cache hints of a request to path whose body has
// fields, under secret, the root secret. A token is left out when the body
// has nothing for it. The two flags and the size are always there, and the
// size is that of the prompt's text, as the model router counts a prompt:
// the strings of the tools and of the prompt's fields, without what a
// content part holds beside text, such as an image.
func cacheHints(secret, path string, fields map[string]json.RawMessage) (string, error) {
	token, err := hintTokens(secret)
	if err != nil {
		return "", err
	}
	// Numbers stay as the body writes them, so a token does not depend on
	// how a language prints a float.
	value := func(name string) (v any) {
		if len(fields[name]) == 0 {
			return nil
		}
		decoder := json.NewDecoder(bytes.NewReader(fields[name]))
		decoder.UseNumber()
		decoder.Decode(&v)
		return v
	}
	promptCacheKey, _ := value(promptCacheKeyField).(string)
	tools := value("tools")
	size := valueLen(tools)
	// history is what holds the turns of the request, and later is set for
	// a request that continues a conversation whatever its turns are.
	var system, user, history any
	later := false
	switch {
	case strings.HasSuffix(path, chatCompletionsPath):
		history = value("messages")
		if list, ok := history.([]any); ok {
			// Clients use either role for the system prompt.
			system = firstMessageContent(list, "system", "developer")
			user = firstMessageContent(list, "user")
		}
		size += messageContentLen(history)
	case strings.HasSuffix(path, completionsPath):
		// A bare prompt opens no conversation: it stands in the system
		// prompt's place, where its prefix says which requests go together.
		system = value("prompt")
		size += valueLen(system)
		// The model router reads the messages of every request but a
		// response request as its turns.
		history = value("messages")
	case strings.HasSuffix(path, responsesPath):
		system = value("instructions")
		size += valueLen(system)
		history = value("input")
		switch input := history.(type) {
		case string:
			user = input
		case []any:
			user = firstMessageContent(input, "user")
			if system == nil {
				system = firstMessageContent(input, "system", "developer")
			}
		}
		size += messageContentLen(history)
		if value(previousResponseField) != nil {
			// The input continues a stored response, so it holds the latest
			// turn and not the first.
			user, later = nil, true
		}
	}
	turns, _ := history.([]any)
	size += textDelta(turns)
	later = later || laterTurn(turns)
	toolsWindow, systemWindow := flattenValue(tools, hintsFieldBytes), flattenValue(system, hintsFieldBytes)
	conversation := flattenValue(user, hintsConversationBytes)
	if len(conversation) > 0 {
		// The length of the whole message tells apart two messages that
		// differ past the window.
		conversation = appendLengthPrefixed(conversation, strconv.Itoa(valueLen(user)))
	}
	hints := hintsVersion + token("p", nil)
	for _, field := range []struct {
		name  string
		input []byte
	}{
		{"k", []byte(promptCacheKey)},
		{"t", toolsWindow},
		{"s", systemWindow},
		{"u", flattenValue(user, hintsFieldBytes)},
		{"c", conversation},
	} {
		if len(field.input) > 0 {
			hints += token(field.name, field.input)
		}
	}
	shared := len(toolsWindow)+len(systemWindow) >= hintsFieldBytes-hintsFrameBytes
	hints += hintsSetMember + hintsFlag(shared) + hintsTurnMember + hintsFlag(later)
	// What the turns of a completion request add to its prompt can be less
	// than nothing, which a size is not.
	return hints + hintsSizeMember + strconv.Itoa(max(size, 0)), nil
}

// hintsFlag returns the value of a member that says yes or no.
func hintsFlag(yes bool) string {
	if yes {
		return hintsYes
	}
	return hintsNo
}

// partitionHints returns the cache hints of a request that has no prompt,
// under secret, the root secret: the token of the cache partition, and the
// size of the request's body unless it is negative, which stands for one
// that is not known.
func partitionHints(secret string, size int) (string, error) {
	token, err := hintTokens(secret)
	if err != nil {
		return "", err
	}
	hints := hintsVersion + token("p", nil)
	if size < 0 {
		return hints, nil
	}
	return hints + hintsSizeMember + strconv.Itoa(size), nil
}

// hintTokens returns what gives a member of the cache hints under secret,
// the root secret: the member's name with the keyed hash of input as its
// value.
func hintTokens(secret string) (func(name string, input []byte) string, error) {
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, hintsDomainTag, sha256.Size)
	if err != nil {
		return nil, errs.Configuration(fmt.Errorf("deriving the cache hints key: %w", err))
	}
	return func(name string, input []byte) string {
		mac := hmac.New(sha256.New, key)
		mac.Write(append([]byte(name), 0))
		mac.Write(input)
		return hintsSeparator + name + "=" + hex.EncodeToString(mac.Sum(nil)[:hintsTokenBytes])
	}, nil
}

// firstMessageContent returns the content of the first message whose role is
// one of roles, or nil.
func firstMessageContent(messages []any, roles ...string) any {
	for _, m := range messages {
		message, ok := m.(map[string]any)
		if !ok {
			continue
		}
		if role, _ := message["role"].(string); slices.Contains(roles, role) {
			return message["content"]
		}
	}
	return nil
}

// messageContentLen sums the bytes of the strings in the content of each
// message in v. A value that is no list is measured as it is.
func messageContentLen(v any) int {
	list, ok := v.([]any)
	if !ok {
		return valueLen(v)
	}
	n := 0
	for _, m := range list {
		if message, ok := m.(map[string]any); ok {
			n += valueLen(message["content"])
		}
	}
	return n
}

// textDelta returns what the text of turns adds to what messageContentLen
// counts of them: the calls of tools and their output, which are no content,
// less the content parts that carry no text, such as an image, whose bytes
// are not the tokens that an engine computes.
func textDelta(turns []any) int {
	n := 0
	for _, turn := range turns {
		message, _ := turn.(map[string]any)
		n += valueLen(message["tool_calls"]) + valueLen(message["arguments"]) + textLen(message["output"])
		n += textLen(message["content"]) - valueLen(message["content"])
	}
	return n
}

// textLen returns the size of the text of a message content or of a tool
// output: of the string itself, or of the text members of its parts.
func textLen(v any) int {
	parts, ok := v.([]any)
	if !ok {
		text, _ := v.(string)
		return len(text)
	}
	n := 0
	for _, part := range parts {
		p, _ := part.(map[string]any)
		n += valueLen(p["text"])
	}
	return n
}

// laterTurn reports whether turns hold one of the model: a message of the
// assistant, a call of a tool or reasoning. A request with one continues a
// conversation.
func laterTurn(turns []any) bool {
	return slices.ContainsFunc(turns, func(turn any) bool {
		message, _ := turn.(map[string]any)
		return message["role"] == "assistant" || message["type"] == "function_call" || message["type"] == "reasoning"
	})
}

// valueLen sums the bytes of the strings that are reachable in a decoded
// JSON value. The names of an object's members do not count, and neither
// does a number.
func valueLen(v any) int {
	n := 0
	switch x := v.(type) {
	case string:
		n = len(x)
	case []any:
		for _, e := range x {
			n += valueLen(e)
		}
	case map[string]any:
		for _, e := range x {
			n += valueLen(e)
		}
	}
	return n
}

// flattenValue renders a decoded JSON value into at most budget bytes that
// depend on nothing but the value: object members in the order of their
// names, and every name and scalar behind its length, so that no boundary
// can shift. A number is its token in the body. A missing value renders as
// nothing.
func flattenValue(v any, budget int) []byte {
	if budget <= 0 {
		return nil
	}
	return appendFlattened(make([]byte, 0, min(budget, 256)), v, budget)
}

func appendFlattened(buf []byte, v any, budget int) []byte {
	if len(buf) >= budget {
		return buf
	}
	switch x := v.(type) {
	case string:
		buf = appendFramed(buf, x, budget)
	case bool:
		buf = appendFramed(buf, strconv.FormatBool(x), budget)
	case json.Number:
		buf = appendFramed(buf, x.String(), budget)
	case []any:
		for _, e := range x {
			buf = appendFlattened(buf, e, budget)
		}
	case map[string]any:
		names := make([]string, 0, len(x))
		for name := range x {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			buf = appendFlattened(appendFramed(buf, name, budget), x[name], budget)
		}
	}
	return buf
}

// appendFramed appends s behind its length, cut so that the frame ends within
// budget. The length is that of the bytes kept: what lies past the budget
// changes nothing, so a prompt that grows keeps its token.
func appendFramed(buf []byte, s string, budget int) []byte {
	room := budget - len(buf) - hintsFrameBytes
	if room <= 0 {
		return buf
	}
	return appendLengthPrefixed(buf, s[:min(len(s), room)])
}

// appendLengthPrefixed appends s behind its length as a big-endian uint32.
func appendLengthPrefixed(buf []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint32(buf, uint32(len(s))), s...)
}
