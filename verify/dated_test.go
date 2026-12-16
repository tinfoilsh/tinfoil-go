package verify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json/v2"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

func unauthenticatedQuote([64]byte) (string, []byte, error) {
	return document.SEVSNPReportV1Format, []byte("unauthenticated quote"), nil
}

// The embedded verifier takes a well-formed document as far as its quote,
// which is not a real one: a document that reaches that step passed the
// checks on its nonce and its kind.
func TestVerifyV3DatedAcceptsOnlyAnDatedDocumentForItsNonce(t *testing.T) {
	v, err := newEmbeddedVerifier(embeddedInputs(t))
	require.NoError(t, err)
	pin := Pin{Project: "org/project@v1"}
	issuedAt := time.Date(2026, 12, 14, 1, 2, 3, 0, time.UTC)
	nonce, err := document.RandomNonce()
	require.NoError(t, err)
	raw, err := document.Build(document.BuildInput{Dated: true, Nonce: nonce, IssuedAt: issuedAt, CollateralFormat: collateral.FormatV3}, unauthenticatedQuote)
	require.NoError(t, err)

	_, at, err := v.VerifyV3Dated(raw, nonce, pin)
	requireRejectedAt(t, err, LayerQuote)
	require.True(t, at.IsZero(), "a rejected document returns no time")

	other := append([]byte(nil), nonce...)
	other[0] ^= 1
	_, _, err = v.VerifyV3Dated(raw, other, pin)
	requireRejectedAt(t, err, LayerEnvelope, "a dated document answers only its own nonce")
	_, _, err = v.VerifyV3Dated(raw, nonce[1:], pin)
	var usage *UsageError
	require.ErrorAs(t, err, &usage, "a nonce of the wrong size is the caller's mistake")

	_, err = v.VerifyV3At(raw, nonce, pin, issuedAt)
	requireRejectedAt(t, err, LayerEnvelope, "a dated document is not a nonce document")
	_, err = v.verifyV3TimestampedAt(raw, pin, issuedAt)
	requireRejectedAt(t, err, LayerEnvelope, "a dated document is not a timestamped document")

	datedNonce := document.DatedNonce(issuedAt, nonce)
	answer, err := document.Build(document.BuildInput{Nonce: datedNonce, CollateralFormat: collateral.FormatV3}, unauthenticatedQuote)
	require.NoError(t, err)
	_, _, err = v.VerifyV3Dated(answer, nonce, pin)
	requireRejectedAt(t, err, LayerEnvelope, "a document that answers the bytes standing for a time and nonce binds no time")
	timestamped, err := document.Build(document.BuildInput{IssuedAt: issuedAt, CollateralFormat: collateral.FormatV3}, unauthenticatedQuote)
	require.NoError(t, err)
	_, _, err = v.VerifyV3Dated(timestamped, nonce, pin)
	requireRejectedAt(t, err, LayerEnvelope, "a timestamped document binds no nonce")
}

// The AMD CRL window is checked before any signature, so a CRL valid only
// around one instant shows that the quote layer reads the time the document
// binds.
func TestVerifyV3DatedAppraisesAtTheTimeTheDocumentBinds(t *testing.T) {
	valid := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuer := &x509.Certificate{Subject: pkix.Name{CommonName: "test CRL issuer"}, KeyUsage: x509.KeyUsageCRLSign, SubjectKeyId: []byte{1}}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: valid.Add(-time.Hour), NextUpdate: valid.Add(time.Hour),
	}, issuer, key)
	require.NoError(t, err)
	chain, err := os.ReadFile(filepath.Join("internal", "quote", "sev", "turin_cert_chain.pem"))
	require.NoError(t, err)
	vcek, err := json.Marshal(map[string]string{"vcek_der_base64": base64.StdEncoding.EncodeToString([]byte("vcek")), "cert_chain_pem": string(chain)})
	require.NoError(t, err)
	crlData, err := json.Marshal(map[string]string{"crl_der_base64": base64.StdEncoding.EncodeToString(crl)})
	require.NoError(t, err)
	entries := []collateral.Entry{
		{ID: "vcek", Role: collateral.RoleEndorsement, Format: collateral.AMDVCEKV1Format, Subjects: []string{collateral.SubjectCPU}, Data: vcek},
		{ID: "crl", Role: collateral.RoleEndorsement, Format: collateral.AMDCRLV1Format, Subjects: []string{collateral.SubjectCPU}, Data: crlData},
	}

	v, err := newEmbeddedVerifier(embeddedInputs(t))
	require.NoError(t, err)
	nonce, err := document.RandomNonce()
	require.NoError(t, err)
	verifyIssuedAt := func(issuedAt time.Time) *VerificationError {
		raw, err := document.Build(document.BuildInput{Dated: true, Nonce: nonce, IssuedAt: issuedAt, CollateralFormat: collateral.FormatV3, Collateral: entries}, unauthenticatedQuote)
		require.NoError(t, err)
		_, _, err = v.VerifyV3Dated(raw, nonce, Pin{})
		requireRejectedAt(t, err, LayerQuote)
		var rejected *VerificationError
		require.ErrorAs(t, err, &rejected)
		require.Equal(t, issuedAt, rejected.Report.Metadata.VerifiedAt)
		return rejected
	}

	require.ErrorContains(t, verifyIssuedAt(valid), "must be exactly", "the CRL window passed at the document's time")
	require.ErrorContains(t, verifyIssuedAt(valid.Add(24*time.Hour)), "outside its validity window")
}
