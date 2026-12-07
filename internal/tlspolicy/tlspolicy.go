// Package tlspolicy holds the TLS settings of every connection that the SDK
// opens, and the HTTP transport that the SDK sends its own requests over.
package tlspolicy

import (
	"crypto/tls"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// curves are the key exchange groups that the SDK offers, in its order of
// preference: hybrid post-quantum groups only, so that a server without one
// fails the handshake instead of falling back to a classical group.
var curves = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}

// Config returns a new TLS config that offers only TLS 1.3 and only the hybrid
// post-quantum key exchange groups, and leaves everything else at Go's
// defaults. Each call returns a config that the caller may change.
func Config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: append([]tls.CurveID(nil), curves...),
	}
}

// FromTransport returns a new transport that takes from base only the settings
// that choose a route or tune the connection pool, and the root certificates
// of its TLS config, and makes its TLS handshakes with Config. It starts from
// an empty transport, so a setting that it doesn't copy, including any that a
// later Go release adds, can't weaken the TLS policy. A TLS dialer is not
// copied, since Go would use it in place of the handshake that applies the
// policy, and neither is any other TLS setting, such as a minimum version, a
// key log or InsecureSkipVerify.
func FromTransport(base *http.Transport) *http.Transport {
	// Clone waits for Go's HTTP/2 setup of base and leaves out the
	// TLSNextProto entry that setup adds, so b holds only what the caller
	// configured.
	b := base.Clone()
	tlsConfig := Config()
	if b.TLSClientConfig != nil {
		tlsConfig.RootCAs = b.TLSClientConfig.RootCAs
	}
	t := &http.Transport{
		// The route. Each returns a plain connection, which Go then makes its
		// own TLS handshake over, also to an HTTPS proxy.
		Proxy:                  b.Proxy,
		OnProxyConnectResponse: b.OnProxyConnectResponse,
		ProxyConnectHeader:     b.ProxyConnectHeader,
		GetProxyConnectHeader:  b.GetProxyConnectHeader,
		DialContext:            b.DialContext,
		Dial:                   b.Dial,

		TLSClientConfig: tlsConfig,

		// Connection and pool tuning, which can't change the TLS settings.
		TLSHandshakeTimeout:    b.TLSHandshakeTimeout,
		DisableKeepAlives:      b.DisableKeepAlives,
		DisableCompression:     b.DisableCompression,
		MaxIdleConns:           b.MaxIdleConns,
		MaxIdleConnsPerHost:    b.MaxIdleConnsPerHost,
		MaxConnsPerHost:        b.MaxConnsPerHost,
		IdleConnTimeout:        b.IdleConnTimeout,
		ResponseHeaderTimeout:  b.ResponseHeaderTimeout,
		ExpectContinueTimeout:  b.ExpectContinueTimeout,
		MaxResponseHeaderBytes: b.MaxResponseHeaderBytes,
		WriteBufferSize:        b.WriteBufferSize,
		ReadBufferSize:         b.ReadBufferSize,
		ForceAttemptHTTP2:      b.ForceAttemptHTTP2,
		HTTP2:                  b.HTTP2,
		Protocols:              b.Protocols,
	}
	// An empty TLSNextProto is the documented way to turn off HTTP/2. Any
	// entry is a protocol the caller installed, which Go's own HTTP/2 replaces.
	if b.TLSNextProto != nil && len(b.TLSNextProto) == 0 {
		t.TLSNextProto = b.TLSNextProto
	}
	return t
}

// NewTransport returns a new transport for the SDK's own requests: the
// attestation fetch, router discovery, relays, the gateway catalog and EHBP
// requests. It is FromTransport of http.DefaultTransport, so that the
// application's proxy, dialer, pool and root settings still apply, but never
// its TLS version or key exchange groups. When http.DefaultTransport is not a
// non-nil *http.Transport, such as a wrapper that instruments requests, the
// SDK can't take settings from it or apply its policy through it, so the
// transport starts from net/http's defaults instead.
func NewTransport() http.RoundTripper {
	if rt := override.Load(); rt != nil {
		return *rt
	}
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		return FromTransport(dt)
	}
	return FromTransport(netHTTPDefaults())
}

// netHTTPDefaults returns a transport with the settings of net/http's own
// http.DefaultTransport.
func netHTTPDefaults() *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

var override atomic.Pointer[http.RoundTripper]

// ReplaceTransportForTesting makes NewTransport return rt until restore is
// called, so that a test can stand in for the network. It is for tests only.
func ReplaceTransportForTesting(rt http.RoundTripper) (restore func()) {
	previous := override.Swap(&rt)
	return func() { override.Store(previous) }
}
