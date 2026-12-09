package transport

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	ehbpidentity "github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	ehbpprotocol "github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/verifytest"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

// kemEnclave is a loopback EHBP enclave that opens request bodies with its
// identity, and records the path and the encapsulated key of each request
// that reaches it.
type kemEnclave struct {
	*httptest.Server
	mu       sync.Mutex
	paths    []string
	encs     [][]byte
	opened   []string
	identity *ehbpidentity.Identity
	// discovery, when set, is the identity whose key configs the enclave
	// advertises instead of its own.
	discovery *ehbpidentity.Identity
	// fail, when set, answers a request instead of the enclave when it
	// returns true. Set both before the first request.
	fail func(w http.ResponseWriter, enc []byte) bool
}

func newKEMEnclave(t *testing.T, id *ehbpidentity.Identity) *kemEnclave {
	t.Helper()
	k := &kemEnclave{identity: id}
	opened := id.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		k.mu.Lock()
		k.opened = append(k.opened, string(raw))
		k.mu.Unlock()
		w.Write([]byte(`{"ok":true}`))
	}))
	k.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc, _ := hex.DecodeString(r.Header.Get(ehbpprotocol.EncapsulatedKeyHeader))
		k.mu.Lock()
		k.paths = append(k.paths, r.URL.Path)
		k.encs = append(k.encs, enc)
		k.mu.Unlock()
		if r.URL.Path == ehbpprotocol.KeysPath {
			// The enclave advertises its key configs, X25519 first, as an
			// enclave in transition does.
			advertised := id
			if k.discovery != nil {
				advertised = k.discovery
			}
			advertised.ConfigHandler(w, r)
			return
		}
		if k.fail != nil && k.fail(w, enc) {
			return
		}
		opened.ServeHTTP(w, r)
	}))
	t.Cleanup(k.Close)
	return k
}

// ehbpTransportFor returns an EHBP Transport whose verification attests the
// hpke item with key and format.
func ehbpTransportFor(key, format string) *Transport {
	return ehbpTransportForItems(ehbpMode{}, document.CryptoMaterialItem{ID: document.CryptoMaterialIDHPKE, Format: format, Data: key})
}

// ehbpTransportForItems returns a Transport in mode whose verification
// attests items.
func ehbpTransportForItems(mode ehbpMode, items ...document.CryptoMaterialItem) *Transport {
	report := verifytest.NewReport(verifytest.Fields{
		FreshnessExpiresAt: time.Now().Add(time.Hour),
		CryptoMaterial:     items,
	})
	e := enclave.NewForTest("enclave.example", func() (*verify.VerificationReport, error) { return report, nil }, nil)
	return &Transport{enclave: e, mode: mode}
}

// classicalKeyHex returns the X25519 public key that id, from NewIdentity,
// holds next to its MLKEM768-X25519 key, and opens requests sealed to.
func classicalKeyHex(t *testing.T, id *ehbpidentity.Identity) string {
	t.Helper()
	exported, err := id.Export()
	require.NoError(t, err)
	var store ehbpidentity.IdentityStore
	require.NoError(t, json.Unmarshal(exported, &store))
	require.NotNil(t, store.Legacy)
	require.Equal(t, ehbpidentity.KEMX25519, store.Legacy.KEM)
	return hex.EncodeToString(store.Legacy.PublicKey)
}

// requireOpened requires that resp decrypts and that the enclave opened one
// request, sealed with an nenc-byte encapsulated key, without consulting key
// discovery.
func requireOpened(t *testing.T, k *kemEnclave, resp *http.Response, nenc int) {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
	require.JSONEq(t, `{"ok":true}`, string(body), "the response decrypts")
	require.Equal(t, []string{"/v1/chat/completions"}, k.paths, "key discovery is not consulted")
	require.Len(t, k.encs[0], nenc, "the encapsulated key is the KEM's Nenc")
	require.Equal(t, []string{`{"model":"m"}`}, k.opened)
}

// An enclave with an X25519 hpke item and an hpke-pq item is sealed to with
// the hpke-pq key on a platform that implements MLKEM768-X25519, and with the
// hpke key on one that doesn't. The enclave holds both keys and opens either;
// its discovery advertises X25519 first and is never consulted.
func TestEHBPPrefersTheHPKEPQKey(t *testing.T) {
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	items := []document.CryptoMaterialItem{
		{ID: document.CryptoMaterialIDHPKE, Format: document.KeyX25519HPKEV1Format, Data: classicalKeyHex(t, id)},
		{ID: document.CryptoMaterialIDHPKEPQ, Format: document.KeyMLKEM768X25519HPKEV1Format, Data: id.MarshalPublicKeyHex()},
	}
	for _, tc := range []struct {
		name string
		mode ehbpMode
		nenc int
	}{
		{"with MLKEM768-X25519", ehbpMode{}, 1120},
		{"without MLKEM768-X25519", ehbpMode{withoutMLKEM768X25519: true}, 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKEMEnclave(t, id)
			resp, err := postSealed(t, ehbpTransportForItems(tc.mode, items...), k.URL)
			require.NoError(t, err)
			requireOpened(t, k, resp, tc.nenc)
		})
	}
}

// An hpke-pq key that fails the ML-KEM encapsulation key check is an
// attestation error, nothing is sent, and the client doesn't fall back to
// the valid hpke key.
func TestEHBPRejectsAnInvalidHPKEPQKeyWithoutFallback(t *testing.T) {
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	raw := id.MarshalPublicKey()
	raw[0], raw[1] = 0x01, raw[1]&0xf0|0x0d
	k := newKEMEnclave(t, id)
	tr := ehbpTransportForItems(ehbpMode{},
		document.CryptoMaterialItem{ID: document.CryptoMaterialIDHPKE, Format: document.KeyX25519HPKEV1Format, Data: classicalKeyHex(t, id)},
		document.CryptoMaterialItem{ID: document.CryptoMaterialIDHPKEPQ, Format: document.KeyMLKEM768X25519HPKEV1Format, Data: hex.EncodeToString(raw)},
	)
	_, err = postSealed(t, tr, k.URL)
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.ErrorContains(t, err, "HPKE public key")
	require.Empty(t, k.paths, "nothing is sent")
}

func postSealed(t *testing.T, tr *Transport, url string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url+"/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
	require.NoError(t, err)
	return tr.RoundTrip(req)
}

// The attested item's format decides the KEM that seals each request, and
// EHBP's key discovery is never consulted: a hybrid item is sealed to with
// MLKEM768-X25519 even when the enclave also advertises an X25519 config.
func TestEHBPSealsWithTheKEMThatTheFormatNames(t *testing.T) {
	x25519, err := ehbpidentity.NewIdentityForKEM(hpke.DHKEM(ecdh.X25519()))
	require.NoError(t, err)
	// NewIdentity holds a MLKEM768-X25519 key and advertises an X25519 one
	// first in discovery.
	both, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	for _, tc := range []struct {
		name     string
		identity *ehbpidentity.Identity
		format   string
		npk      int
		nenc     int
	}{
		{"X25519", x25519, document.KeyX25519HPKEV1Format, 32, 32},
		{"MLKEM768-X25519", both, document.KeyMLKEM768X25519HPKEV1Format, 1216, 1120},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKEMEnclave(t, tc.identity)
			key := tc.identity.MarshalPublicKeyHex()
			require.Len(t, key, 2*tc.npk)
			tr := ehbpTransportFor(key, tc.format)

			resp, err := postSealed(t, tr, k.URL)
			require.NoError(t, err)
			requireOpened(t, k, resp, tc.nenc)
		})
	}
}

// A hybrid key whose ML-KEM-768 part fails the encapsulation key check of
// FIPS 203 Section 7.2 is an attestation error, and nothing is sent.
func TestEHBPRejectsAnInvalidMLKEMKey(t *testing.T) {
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	raw := id.MarshalPublicKey()
	// The first 12-bit coefficient becomes q = 3329, which is out of range.
	raw[0], raw[1] = 0x01, raw[1]&0xf0|0x0d
	k := newKEMEnclave(t, id)
	tr := ehbpTransportFor(hex.EncodeToString(raw), document.KeyMLKEM768X25519HPKEV1Format)

	_, err = postSealed(t, tr, k.URL)
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.ErrorContains(t, err, "HPKE public key")
	require.Empty(t, k.paths, "nothing is sent")
}

// A key whose size doesn't match the KEM of its format can't reach EHBP from
// the verifier, which checks each format's size; if it did, the format would
// still decide, and the key would be rejected rather than sealed to with
// another KEM.
func TestEHBPRejectsAKeyForAnotherKEM(t *testing.T) {
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	_, err = attestedIdentity(id.MarshalPublicKeyHex(), document.KeyX25519HPKEV1Format)
	require.ErrorContains(t, err, "want 0x0020")

	_, err = attestedIdentity(strings.Repeat("11", 32), "https://example.com/key/v9")
	require.ErrorContains(t, err, "unknown format")
}

// A document without an hpke item is an attestation error under EHBP, even
// when it endorses an hpke-pq key, and nothing is sent. The TLS transport
// still binds to its TLS key.
func TestEHBPRequiresTheHPKEItem(t *testing.T) {
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	tls := document.CryptoMaterialItem{ID: document.CryptoMaterialIDTLS, Format: document.KeySPKIFPSHA256V1Format, Data: strings.Repeat("ab", 32)}
	for _, tc := range []struct {
		name  string
		items []document.CryptoMaterialItem
	}{
		{"TLS key only", []document.CryptoMaterialItem{tls}},
		{"hpke-pq without hpke", []document.CryptoMaterialItem{tls, {ID: document.CryptoMaterialIDHPKEPQ, Format: document.KeyMLKEM768X25519HPKEV1Format, Data: id.MarshalPublicKeyHex()}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKEMEnclave(t, id)
			_, err := postSealed(t, ehbpTransportForItems(ehbpMode{}, tc.items...), k.URL)
			require.ErrorIs(t, err, errs.ErrAttestation)
			require.ErrorContains(t, err, "endorses no HPKE key")
			require.Empty(t, k.paths, "nothing is sent")

			rt, err := tlsMode{}.newRoundTripper(verifytest.New(verifytest.Fields{CryptoMaterial: tc.items}))
			require.NoError(t, err, "the TLS transport accepts the document")
			require.NotNil(t, rt)
		})
	}
}

// No failure of a request sealed to the hpke-pq key leads to sealing to the
// hpke key: not an error response, including a key config mismatch, which
// verifies the enclave again and retries, nor a network error or a response
// that doesn't decrypt. Every attempt, the retry after re-verification
// included, carries a 1120-byte encapsulated key, and none an X25519 one.
func TestEHBPNeverFallsBackFromTheHPKEPQKey(t *testing.T) {
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	items := []document.CryptoMaterialItem{
		{ID: document.CryptoMaterialIDHPKE, Format: document.KeyX25519HPKEV1Format, Data: classicalKeyHex(t, id)},
		{ID: document.CryptoMaterialIDHPKEPQ, Format: document.KeyMLKEM768X25519HPKEV1Format, Data: id.MarshalPublicKeyHex()},
	}
	hybridOnly := func(respond func(w http.ResponseWriter)) func(http.ResponseWriter, []byte) bool {
		return func(w http.ResponseWriter, enc []byte) bool {
			if len(enc) != 1120 {
				return false
			}
			respond(w)
			return true
		}
	}
	for _, tc := range []struct {
		name        string
		respond     func(w http.ResponseWriter)
		reverifying bool
	}{
		{"key config mismatch", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", ehbpprotocol.ProblemJSONMediaType)
			w.WriteHeader(http.StatusUnprocessableEntity)
			w.Write([]byte(`{"type":"` + ehbpprotocol.KeyConfigProblemType + `","title":"key configuration mismatch"}`))
		}, true},
		{"bad request", func(w http.ResponseWriter) { http.Error(w, "bad request", http.StatusBadRequest) }, false},
		{"server error", func(w http.ResponseWriter) { http.Error(w, "unavailable", http.StatusServiceUnavailable) }, false},
		{"network error", func(w http.ResponseWriter) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
		}, false},
		{"response that doesn't decrypt", func(w http.ResponseWriter) {
			w.Header().Set(ehbpprotocol.ResponseNonceHeader, strings.Repeat("ab", 32))
			w.WriteHeader(http.StatusOK)
			w.Write([]byte{0, 0, 0, 32})
			w.Write(make([]byte, 32))
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKEMEnclave(t, id)
			k.fail = hybridOnly(tc.respond)
			var verifications atomic.Int32
			report := verifytest.NewReport(verifytest.Fields{FreshnessExpiresAt: time.Now().Add(time.Hour), CryptoMaterial: items})
			e := enclave.NewForTest("enclave.example", func() (*verify.VerificationReport, error) {
				verifications.Add(1)
				return report, nil
			}, nil)
			// The replay layer that the clients put above the transport
			// verifies the enclave again after a key rejection and retries.
			tr := WithReplay(&Transport{enclave: e, mode: ehbpMode{}}, IsKeyRejection)

			req, err := http.NewRequest(http.MethodPost, k.URL+"/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
			require.NoError(t, err)
			resp, err := tr.RoundTrip(req)
			if err == nil {
				body, readErr := io.ReadAll(resp.Body)
				resp.Body.Close()
				require.True(t, readErr != nil || resp.StatusCode >= 400, "the request fails: %d %s", resp.StatusCode, body)
			}

			k.mu.Lock()
			defer k.mu.Unlock()
			require.NotEmpty(t, k.encs)
			for i, enc := range k.encs {
				require.Len(t, enc, 1120, "attempt %d is sealed to the hpke-pq key", i)
			}
			require.Empty(t, k.opened, "no request is sealed to the hpke key")
			if tc.reverifying {
				require.Len(t, k.encs, 2, "the retry after re-verification is sealed to the hpke-pq key too")
				require.Equal(t, int32(2), verifications.Load())
			}
		})
	}
}

// An enclave whose discovery lists an X25519 config first and then a hybrid
// config other than its attested hpke-pq key is sealed to with the attested
// key: discovery is never consulted.
func TestEHBPSealsToTheAttestedHPKEPQKeyAgainstDiscovery(t *testing.T) {
	id, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	other, err := ehbpidentity.NewIdentity()
	require.NoError(t, err)
	require.NotEqual(t, id.MarshalPublicKeyHex(), other.MarshalPublicKeyHex())
	config, err := other.MarshalConfig()
	require.NoError(t, err)
	require.Equal(t, ehbpidentity.KEMX25519, uint16(config[1])<<8|uint16(config[2]), "discovery lists X25519 first")

	k := newKEMEnclave(t, id)
	k.discovery = other
	tr := ehbpTransportForItems(ehbpMode{},
		document.CryptoMaterialItem{ID: document.CryptoMaterialIDHPKE, Format: document.KeyX25519HPKEV1Format, Data: classicalKeyHex(t, id)},
		document.CryptoMaterialItem{ID: document.CryptoMaterialIDHPKEPQ, Format: document.KeyMLKEM768X25519HPKEV1Format, Data: id.MarshalPublicKeyHex()},
	)
	resp, err := postSealed(t, tr, k.URL)
	require.NoError(t, err)
	requireOpened(t, k, resp, 1120)
}
