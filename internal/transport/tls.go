package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"

	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/tlspolicy"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

var (
	errNoTLS              = errors.New("TLS transport mode requires an HTTPS request")
	errCertMismatch       = errors.New("enclave certificate does not match the attested key; re-verify the enclave")
	errNoValidCertificate = errors.New("TLS transport mode requires a verified certificate fingerprint")
	// errNoTLSKey reports a verification with no TLS key to pin to.
	errNoTLSKey = fmt.Errorf("document endorses no %q key", document.CryptoMaterialIDTLS)
	// errCustomTLSDialer reports a TLS dialer, which Go would use in place of
	// the handshake that checks the pin.
	errCustomTLSDialer = errors.New("TLS transport mode can't pin connections that http.DefaultTransport's DialTLSContext or DialTLS makes; remove the TLS dialer or use the EHBP transport mode")
	// errKeyLog reports a TLS key log, which would expose pinned connections.
	errKeyLog = errors.New("TLS transport mode refuses http.DefaultTransport's TLSClientConfig.KeyLogWriter, which would expose the session keys of pinned connections")
)

// TLS returns a Transport that pins each connection's leaf certificate to the
// TLS key e's current verification attests. It owns the connections, so it
// is the bottom of a stack. It refuses plaintext requests, which no pinned
// connection carries.
func TLS(e *enclave.Enclave) *Transport {
	return &Transport{enclave: e, mode: tlsMode{}}
}

// tlsMode pins connections to the attested TLS key.
type tlsMode struct{}

func (tlsMode) validateRequest(req *http.Request) error {
	if req.URL == nil || req.URL.Scheme != "https" {
		return errs.Configuration(errNoTLS)
	}
	return nil
}

func (tlsMode) newRoundTripper(v *verify.VerifiedFacts) (http.RoundTripper, error) {
	key, ok := v.TLSPublicKeyFP()
	if !ok {
		return nil, errs.Attestation(errNoTLSKey)
	}
	rt, err := newTLSBoundRoundTripper(key)
	if err != nil {
		// A nil *TLSBoundRoundTripper would be a non-nil RoundTripper.
		return nil, err
	}
	return rt, nil
}

// TLSBoundRoundTripper sends requests over connections whose leaf
// certificate carries one attested TLS key.
type TLSBoundRoundTripper struct {
	key       string
	transport *http.Transport
}

var _ http.RoundTripper = &TLSBoundRoundTripper{}

// newTLSBoundRoundTripper pins connections to key, an attested TLS key
// fingerprint, on a transport built from http.DefaultTransport's settings.
func newTLSBoundRoundTripper(key string) (*TLSBoundRoundTripper, error) {
	if key == "" {
		return nil, errs.Configuration(errNoValidCertificate)
	}
	dt, ok := http.DefaultTransport.(*http.Transport)
	if !ok || dt == nil {
		return nil, errs.Configuration(fmt.Errorf("TLS transport mode requires http.DefaultTransport to be a non-nil *http.Transport"))
	}
	transport, err := pinnedTransport(dt, key)
	if err != nil {
		return nil, err
	}
	return &TLSBoundRoundTripper{key: key, transport: transport}, nil
}

// pinnedTransport returns a transport whose connections must each present
// key. It is tlspolicy.FromTransport of dt, which copies only the settings of
// dt that choose a route or tune the connection pool and offers only TLS 1.3
// and hybrid key exchange groups, so a setting it doesn't copy, including any
// a later Go release adds, can't skip or weaken the pin or the TLS policy, and
// it adds the caller's certificate checks and the pin. Go then makes
// every TLS handshake itself and checks the pin in VerifyConnection, on a
// direct connection or through a proxy's CONNECT tunnel. A TLS dialer or key
// log is refused rather than dropped, since the caller set it expecting it to
// apply.
func pinnedTransport(dt *http.Transport, key string) (*http.Transport, error) {
	if dt.DialTLSContext != nil || dt.DialTLS != nil {
		return nil, errs.Configuration(errCustomTLSDialer)
	}
	pinned := tlspolicy.FromTransport(dt)
	tlsConfig := pinned.TLSClientConfig

	var callerVerifyConnection func(tls.ConnectionState) error
	if c := dt.TLSClientConfig; c != nil {
		if c.KeyLogWriter != nil {
			return nil, errs.Configuration(errKeyLog)
		}
		// Roots, which FromTransport copied, decide only the normal
		// certificate check, which runs before the pin, and the callbacks can
		// only reject, so none of them can admit a peer the pin refuses.
		if callerVerifyPeer := c.VerifyPeerCertificate; callerVerifyPeer != nil {
			tlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, chains [][]*x509.Certificate) error {
				return callerRejection(callerVerifyPeer(rawCerts, chains))
			}
		}
		callerVerifyConnection = c.VerifyConnection
	}
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if callerVerifyConnection != nil {
			if err := callerVerifyConnection(state); err != nil {
				return callerRejection(err)
			}
		}

		certFP, err := ConnectionCertFP(state)
		if err != nil {
			return errs.Attestation(err)
		}
		if certFP != key {
			return errs.Attestation(errCertMismatch)
		}
		return nil
	}
	return pinned, nil
}

// callerRejection returns the error of a caller's certificate check, or nil.
// The check rejects the peer, a trust decision, and so its error is an
// attestation error, without a category that it carries.
func callerRejection(err error) error {
	if err == nil {
		return nil
	}
	return errs.Attestation(errs.Uncategorized(err))
}

func (t *TLSBoundRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	// Transport validates this too, but the round tripper can be used alone.
	if r.URL == nil || r.URL.Scheme != "https" {
		return nil, errs.Configuration(errNoTLS)
	}

	resp, err := t.transport.RoundTrip(r)
	// A failed certificate check, the pin included, fails the handshake, so
	// no request reached the application.
	if isCertificateError(err) {
		err = &peerLacksKeyError{errs.WrapAttestation(err)}
	}
	return resp, err
}

func (t *TLSBoundRoundTripper) CloseIdleConnections() {
	t.transport.CloseIdleConnections()
}

func isCertificateError(err error) bool {
	var certInvalidErr x509.CertificateInvalidError
	var unknownAuthErr x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var certVerifyErr *tls.CertificateVerificationError
	return errors.Is(err, errCertMismatch) ||
		errors.As(err, &certInvalidErr) || errors.As(err, &unknownAuthErr) ||
		errors.As(err, &hostnameErr) || errors.As(err, &certVerifyErr)
}

// ConnectionCertFP returns the verify.CertPubkeyFP of the leaf certificate
// that a TLS connection presented, or a *verify.UsageError if the connection
// presented none. It is the one implementation behind the pin that
// TLSBoundRoundTripper enforces and the conformance adapter's live-verify check.
func ConnectionCertFP(state tls.ConnectionState) (string, error) {
	if len(state.PeerCertificates) == 0 {
		return "", &verify.UsageError{Err: errors.New("no peer certificates")}
	}
	return verify.CertPubkeyFP(state.PeerCertificates[0])
}
