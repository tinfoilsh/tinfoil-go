// Package tlspolicy holds the TLS settings of the connections that the SDK pins
// to an attested TLS key. Every other connection that the SDK opens keeps
// Go's default TLS settings.
package tlspolicy

import (
	"crypto/tls"
	"net/http"
)

// curves are the key exchange groups that pinned connections offer, in order of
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
