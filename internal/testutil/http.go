package testutil

import (
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-go/internal/tlspolicy"
)

// fetchTimeout bounds each live-test fetch so a stalled collateral service
// fails that test rather than holding the suite until its global timeout.
const fetchTimeout = 30 * time.Second

var fetchClient = &http.Client{Timeout: fetchTimeout}

// Get fetches url and returns the body, failing on a non-2xx status. Live
// tests use it to pull real collateral; nothing in the SDK's own request path
// goes through it.
func Get(url string) ([]byte, error) {
	resp, err := fetchClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP GET %s: %d %s", url, resp.StatusCode, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

// UseSDKTransport makes the SDK's own requests, which go over
// tlspolicy.NewTransport, go to rt until the test ends, so that rt can stand
// in for the network. Tests that use it can't run in parallel.
func UseSDKTransport(t testing.TB, rt http.RoundTripper) {
	t.Helper()
	t.Cleanup(tlspolicy.ReplaceTransportForTesting(rt))
}

// SendSDKRequestsToDefaultTransport makes the SDK's own requests go to
// http.DefaultTransport as it is when each is sent, until the test ends, so
// that a test can stand in for the network by replacing http.DefaultTransport.
// The SDK's TLS policy doesn't apply to them then.
func SendSDKRequestsToDefaultTransport(t testing.TB) {
	t.Helper()
	UseSDKTransport(t, defaultTransport{})
}

type defaultTransport struct{}

func (defaultTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return http.DefaultTransport.RoundTrip(req)
}
