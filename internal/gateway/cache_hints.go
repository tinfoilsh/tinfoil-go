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
	"math"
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
	// secret, and the size of the body.
	hintsHeader    = "X-Tinfoil-Cache-Hints"
	hintsDomainTag = "tinfoil/client-cache-hints/v1"
	hintsVersion   = "v=1"
	// unknownSize stands for the size of a body that is not known.
	unknownSize = -1
	// hintsSeparator stands between the header's members.
	hintsSeparator = "; "
	// hintsSizeMember leads the size of the body, the header's last member.
	hintsSizeMember = hintsSeparator + "n="
	hintsTokenBytes = 16
	// hintsFieldBytes is how much of the tools, of the system message and of
	// the first user message a token covers, each for itself. One more token
	// covers the whole first user message.
	hintsFieldBytes     = 1024
	promptCacheKeyField = "prompt_cache_key"
	chatCompletionsPath = "/chat/completions"
	completionsPath     = "/completions"
	responsesPath       = "/responses"
)

// cacheHints returns the cache hints of a request to path whose body has
// fields and size bytes, under secret, the root secret. A token is left out
// when the body has nothing for it, and the size when it is negative, which
// stands for one that is not known.
func cacheHints(secret, path string, fields map[string]json.RawMessage, size int) (string, error) {
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, hintsDomainTag, sha256.Size)
	if err != nil {
		return "", errs.Configuration(fmt.Errorf("deriving the cache hints key: %w", err))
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
	var system, user any
	switch {
	case strings.HasSuffix(path, chatCompletionsPath):
		if list, ok := value("messages").([]any); ok {
			// Clients use either role for the system prompt.
			system = firstMessageContent(list, "system", "developer")
			user = firstMessageContent(list, "user")
		}
	case strings.HasSuffix(path, completionsPath):
		user = value("prompt")
	case strings.HasSuffix(path, responsesPath):
		system = value("instructions")
		switch input := value("input").(type) {
		case string:
			user = input
		case []any:
			user = firstMessageContent(input, "user")
			if system == nil {
				system = firstMessageContent(input, "system", "developer")
			}
		}
	}
	token := func(name string, input []byte) string {
		mac := hmac.New(sha256.New, key)
		mac.Write(append([]byte(name), 0))
		mac.Write(input)
		return hintsSeparator + name + "=" + hex.EncodeToString(mac.Sum(nil)[:hintsTokenBytes])
	}
	hints := hintsVersion + token("p", nil)
	for _, field := range []struct {
		name  string
		input []byte
	}{
		{"k", []byte(promptCacheKey)},
		{"t", flattenValue(value("tools"), hintsFieldBytes)},
		{"s", flattenValue(system, hintsFieldBytes)},
		{"u", flattenValue(user, hintsFieldBytes)},
		{"c", flattenValue(user, math.MaxInt)},
	} {
		if len(field.input) > 0 {
			hints += token(field.name, field.input)
		}
	}
	if size < 0 {
		return hints, nil
	}
	return hints + hintsSizeMember + strconv.Itoa(size), nil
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
