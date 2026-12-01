package fetch

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// An application's cookie jar on http.DefaultClient must not add cookies to
// an attestation or router fetch, even to a server on the jar's origin.
func TestFetchSendsNoCookies(t *testing.T) {
	var cookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie = r.Header.Get("Cookie")
		_, _ = w.Write([]byte("document"))
	}))
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: "secret"}})
	original := http.DefaultClient
	t.Cleanup(func() { http.DefaultClient = original })
	http.DefaultClient = &http.Client{Jar: jar}

	body, _, err := GetWithHeader(t.Context(), srv.URL+"/.well-known/tinfoil-attestation", MaxDocumentBytes, "attestation document")
	require.NoError(t, err)
	require.Equal(t, "document", string(body))
	require.Empty(t, cookie, "the application's cookies must not be sent")
}
