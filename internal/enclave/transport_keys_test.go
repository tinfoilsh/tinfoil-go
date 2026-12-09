package enclave

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/verifytest"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

// Every document endorses a tls key, and may endorse an hpke key and an
// hpke-pq key. A key in another format is an attestation error.
// validateTransportKeys runs as part of verification, before either transport
// uses the keys, so the error is the same under both. A missing hpke key
// passes here, so that TLS still works; EHBP rejects it when it seals.
func TestVerifiedTransportKeys(t *testing.T) {
	tls := document.CryptoMaterialItem{ID: "tls", Format: document.KeySPKIFPSHA256V1Format, Data: "tls-fingerprint"}
	hpke := document.CryptoMaterialItem{ID: "hpke", Format: document.KeyX25519HPKEV1Format, Data: "hpke-key"}
	hybrid := document.CryptoMaterialItem{ID: "hpke", Format: document.KeyMLKEM768X25519HPKEV1Format, Data: "hybrid-key"}
	extra := document.CryptoMaterialItem{ID: "other", Format: "https://example.com/key/v9", Data: "00"}
	pq := document.CryptoMaterialItem{ID: "hpke-pq", Format: document.KeyMLKEM768X25519HPKEV1Format, Data: "pq-key"}
	for _, tt := range []struct {
		name     string
		items    []document.CryptoMaterialItem
		wantHPKE string
		wantErr  string
	}{
		{"no hpke item", []document.CryptoMaterialItem{tls}, "", ""},
		{"hpke-pq item without an hpke item", []document.CryptoMaterialItem{tls, pq}, "", ""},
		{"X25519 hpke and hpke-pq", []document.CryptoMaterialItem{tls, hpke, pq}, "hpke-key", ""},
		{"hpke-pq in the X25519 format", []document.CryptoMaterialItem{tls, hpke, {ID: "hpke-pq", Format: document.KeyX25519HPKEV1Format}}, "", `"hpke-pq" has format "` + document.KeyX25519HPKEV1Format + `"`},
		{"hpke-pq in an unknown format", []document.CryptoMaterialItem{tls, hpke, {ID: "hpke-pq", Format: "unexpected"}}, "", `"hpke-pq" has format "unexpected"`},
		{"TLS and HPKE", []document.CryptoMaterialItem{tls, hpke}, "hpke-key", ""},
		{"TLS and MLKEM768-X25519 HPKE", []document.CryptoMaterialItem{tls, hybrid}, "hybrid-key", ""},
		{"extra item in an unknown format", []document.CryptoMaterialItem{tls, hybrid, extra}, "hybrid-key", ""},
		{"missing TLS", []document.CryptoMaterialItem{hpke}, "", `endorses no "tls" key`},
		{"wrong TLS format", []document.CryptoMaterialItem{{ID: "tls", Format: "unexpected"}}, "", `"tls" has format "unexpected"`},
		{"wrong HPKE format", []document.CryptoMaterialItem{tls, {ID: "hpke", Format: "unexpected"}}, "", `"hpke" has format "unexpected"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := verifytest.New(verifytest.Fields{CryptoMaterial: tt.items})
			err := validateTransportKeys(v)
			if tt.wantErr != "" {
				require.ErrorIs(t, err, errs.ErrAttestation)
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			tlsKey, ok := v.TLSPublicKeyFP()
			require.True(t, ok)
			require.Equal(t, tls.Data, tlsKey)
			hpkeKey, ok := v.HPKEPublicKey()
			require.Equal(t, tt.wantHPKE, hpkeKey)
			require.Equal(t, tt.wantHPKE != "", ok, "explicit HPKE requests still require a key")
		})
	}
}
