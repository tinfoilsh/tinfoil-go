package gateway

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

const (
	// A cache prefix covers what the model router keys a request on, under
	// the router's bounds, so that a gateway keeps together the requests
	// that a router keeps together: the prompt_cache_key, and the tools, the
	// system message and the first user message within prefixWindowBytes
	// between the three. As with the router, only a prompt of at least
	// minPrefixPromptBytes, or a request with a prompt_cache_key, has one.
	prefixWindowBytes    = 1024
	minPrefixPromptBytes = 4096
	promptCacheKeyField  = "prompt_cache_key"
	chatCompletionsPath  = "/chat/completions"
	completionsPath      = "/completions"
	responsesPath        = "/responses"
)

// prefixInput returns the bytes that the cache prefix of a request to path is
// the HMAC of, and nil for a request that carries no prefix.
func prefixInput(path string, fields map[string]json.RawMessage) []byte {
	// Numbers stay as the body writes them, so a prefix does not depend on
	// how a language prints a float.
	value := func(name string) (v any) {
		decoder := json.NewDecoder(bytes.NewReader(fields[name]))
		decoder.UseNumber()
		decoder.Decode(&v)
		return v
	}
	promptCacheKey, _ := value(promptCacheKeyField).(string)
	tools := value("tools")
	var system, user any
	promptBytes := valueLen(tools)
	switch {
	case strings.HasSuffix(path, chatCompletionsPath):
		messages := value("messages")
		if list, ok := messages.([]any); ok {
			// Clients use either role for the system prompt.
			system = firstMessageContent(list, "system", "developer")
			user = firstMessageContent(list, "user")
		}
		promptBytes += messageContentLen(messages)
	case strings.HasSuffix(path, completionsPath):
		user = value("prompt")
		promptBytes += valueLen(user)
	case strings.HasSuffix(path, responsesPath):
		system = value("instructions")
		input := value("input")
		switch input := input.(type) {
		case string:
			user = input
		case []any:
			user = firstMessageContent(input, "user")
		}
		promptBytes += valueLen(system) + messageContentLen(input)
	}
	if promptCacheKey == "" && (promptBytes < minPrefixPromptBytes || tools == nil && system == nil && user == nil) {
		return nil
	}
	input := appendLengthPrefixed(nil, promptCacheKey)
	budget := prefixWindowBytes
	for _, field := range []any{tools, system, user} {
		flat := flattenValue(field, budget)
		budget -= len(flat)
		input = appendLengthPrefixed(input, string(flat))
	}
	return input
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

// messageContentLen sums valueLen over the content of each message of a
// list, and measures any other value directly.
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

// valueLen sums the string bytes reachable from v.
func valueLen(v any) (n int) {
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
// changes nothing, so a prompt that grows keeps its prefix.
func appendFramed(buf []byte, s string, budget int) []byte {
	room := budget - len(buf) - 4
	if room <= 0 {
		return buf
	}
	return appendLengthPrefixed(buf, s[:min(len(s), room)])
}

// appendLengthPrefixed appends s behind its length as a big-endian uint32.
func appendLengthPrefixed(buf []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint32(buf, uint32(len(s))), s...)
}
