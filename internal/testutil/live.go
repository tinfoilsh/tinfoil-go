package testutil

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

const (
	modelsPath         = "v1/models"
	chatKind           = "chat"
	chatPath           = "/v1/chat/completions"
	transcriptionKind  = "audio"
	transcriptionsPath = "/v1/audio/transcriptions"
	// liveGate turns on the live tests, and live CI sets it. gatewayGate
	// turns on the ones that send requests through Tinfoil's gateway, and
	// live CI does not set it.
	liveGate    = "RUN_TINFOIL_INTEGRATION"
	gatewayGate = "RUN_TINFOIL_GATEWAY_INTEGRATION"
)

// RequireLive must be the first call in tests named TestLive* that contact
// external services; the gate keeps default runs local and the prefix selects live CI.
func RequireLive(t *testing.T, requiredEnv ...string) {
	t.Helper()
	requireGate(t, liveGate, requiredEnv)
}

// RequireLiveGateway is RequireLive for a test that sends requests through
// Tinfoil's gateway. The prefix selects such a test in live CI too, where its
// gate is not set, so that it runs only when a person turns it on.
func RequireLiveGateway(t *testing.T, requiredEnv ...string) {
	t.Helper()
	requireGate(t, gatewayGate, requiredEnv)
}

// requireGate skips the test unless gate is set to true in a run without
// -short, and then fails it when a variable in requiredEnv is not set.
func requireGate(t *testing.T, gate string, requiredEnv []string) {
	t.Helper()
	if testing.Short() || os.Getenv(gate) != "true" {
		t.Skipf("live test; set %s=true without -short to run", gate)
	}
	for _, name := range requiredEnv {
		if os.Getenv(name) == "" {
			t.Fatalf("%s must be set for this live test", name)
		}
	}
}

// ChatModel returns a chat model that the router at baseURL lists, so that a
// live test names no model that could be retired.
func ChatModel(t *testing.T, baseURL string) string {
	t.Helper()
	return servedModel(t, baseURL, chatKind, chatPath)
}

// TranscriptionModel is ChatModel for audio transcription.
func TranscriptionModel(t *testing.T, baseURL string) string {
	t.Helper()
	return servedModel(t, baseURL, transcriptionKind, transcriptionsPath)
}

// servedModel returns the model of kind that the router at baseURL lists for
// endpoint and for the fewest others, which is the plainest one for a test.
// It skips the test when the router lists none.
func servedModel(t *testing.T, baseURL, kind, endpoint string) string {
	t.Helper()
	body, err := Get(baseURL + modelsPath)
	if err != nil {
		t.Fatalf("listing the router's models: %v", err)
	}
	var list struct {
		Data []struct {
			ID         string   `json:"id"`
			Type       string   `json:"type"`
			Endpoints  []string `json:"endpoints"`
			Deprecated bool     `json:"deprecated"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decoding the router's models: %v", err)
	}
	var model string
	var endpoints int
	for _, listed := range list.Data {
		if listed.Deprecated || listed.Type != kind || !slices.Contains(listed.Endpoints, endpoint) {
			continue
		}
		if model == "" || len(listed.Endpoints) < endpoints {
			model, endpoints = listed.ID, len(listed.Endpoints)
		}
	}
	if model == "" {
		t.Skipf("the router lists no %s model for %s", kind, endpoint)
	}
	return model
}
