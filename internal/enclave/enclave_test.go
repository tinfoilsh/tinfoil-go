package enclave

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

func TestNewChecksConfig(t *testing.T) {
	_, err := New(Config{Host: "enclave.example", Pin: verify.Pin{Repo: "not a reference"}})
	require.ErrorIs(t, err, errs.ErrConfiguration)
	_, err = New(Config{Host: "enclave.example"})
	require.ErrorIs(t, err, errs.ErrConfiguration, "default trust needs a pin")
	authorizer, err := verify.NewVerifier(verify.ConfigAuthorizer{Authorize: func(collateral.ConfigEndorsement) error { return nil }}, verify.Policy{})
	require.NoError(t, err)
	_, err = New(Config{Host: "enclave.example", Pin: verify.Pin{Repo: "org/repo"}, Verifier: authorizer})
	require.ErrorIs(t, err, errs.ErrConfiguration, "a config authorizer can't verify a repository pin")

	v, err := verify.NewVerifier(nil, verify.Policy{FreshnessMaxAge: time.Hour})
	require.NoError(t, err)
	s, err := New(Config{Host: "enclave.example", Pin: verify.Pin{Repo: "org/repo"}, Verifier: v})
	require.NoError(t, err)
	require.Same(t, v, s.verifier, "enclaves share the caller's verifier")
}

func TestConfigRegistryIDRequiresRegistryEvidence(t *testing.T) {
	const registryID = "https://registry.tinfoil.sh/scopes/9c4a7f21e0b836d56a13c8fe42d907ab"
	verifier, err := verify.NewVerifier(verify.Registries{IDs: []string{registryID}}, verify.Policy{})
	require.NoError(t, err)
	nonce := make([]byte, document.NonceSize)
	raw, err := document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: collateral.FormatV2}, func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("quote"), nil
	})
	require.NoError(t, err)
	for _, config := range []Config{
		{Host: "enclave.example", Verifier: verifier},
		{Host: "other.example", FetchAttestation: func(context.Context, string, []byte) ([]byte, error) { return raw, nil }, Verifier: verifier},
	} {
		enclave, err := New(config)
		require.NoError(t, err)
		_, err = enclave.Verifier().VerifyV3(raw, nonce, verify.Pin{})
		require.ErrorContains(t, err, "configured trust requires "+collateral.FormatV3)
	}
}

// VerifyDocument verifies the document that it is given, against the nonce
// that it is given, once, and fetches nothing.
func TestVerifyDocument(t *testing.T) {
	e, err := New(Config{Host: "enclave.example", Pin: verify.Pin{Repo: "org/repo"}, FetchAttestation: func(context.Context, string, []byte) ([]byte, error) {
		t.Error("VerifyDocument fetches nothing")
		return nil, errors.New("unexpected fetch")
	}})
	require.NoError(t, err)
	nonce := make([]byte, document.NonceSize)
	nonce[0] = 1
	other := make([]byte, document.NonceSize)
	raw, err := document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: collateral.FormatV3}, func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("quote"), nil
	})
	require.NoError(t, err)

	start := time.Now()
	_, err = e.VerifyDocument(raw, other)
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.ErrorContains(t, err, "challenge nonce does not match")
	require.Less(t, time.Since(start), verificationRetryDelay, "no retry")

	_, err = e.VerifyDocument(raw, nonce)
	require.ErrorIs(t, err, errs.ErrAttestation, "the document is verified")
	require.NotContains(t, err.Error(), "challenge nonce")
	var rejected *verify.VerificationError
	require.ErrorAs(t, err, &rejected)
	require.Equal(t, "enclave.example", rejected.Report.Metadata.Host, "the report names the enclave")

	_, err = e.VerifyDocument(raw, nonce[:4])
	require.ErrorIs(t, err, errs.ErrConfiguration, "a short nonce")
}

// VerifyTimestampedDocument verifies the document that it is given by the
// time that it binds, and takes none that answers a nonce.
func TestVerifyTimestampedDocument(t *testing.T) {
	e, err := New(Config{Host: "enclave.example", Pin: verify.Pin{Repo: "org/repo"}, FetchAttestation: func(context.Context, string, []byte) ([]byte, error) {
		t.Error("VerifyTimestampedDocument fetches nothing")
		return nil, errors.New("unexpected fetch")
	}})
	require.NoError(t, err)
	quote := func([64]byte) (string, []byte, error) { return document.SEVSNPReportV1Format, []byte("quote"), nil }
	build := func(in document.BuildInput) []byte {
		in.CollateralFormat = collateral.FormatV3
		raw, err := document.Build(in, quote)
		require.NoError(t, err)
		return raw
	}

	_, err = e.VerifyTimestampedDocument(build(document.BuildInput{IssuedAt: time.Now()}))
	require.ErrorIs(t, err, errs.ErrAttestation, "the document is verified")
	require.NotContains(t, err.Error(), "issued at")
	var rejected *verify.VerificationError
	require.ErrorAs(t, err, &rejected)
	require.Equal(t, "enclave.example", rejected.Report.Metadata.Host, "the report names the enclave")

	_, err = e.VerifyTimestampedDocument(build(document.BuildInput{IssuedAt: time.Now().Add(-verify.TimestampedMaxAge - time.Minute)}))
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.ErrorContains(t, err, "document was issued at")

	_, err = e.VerifyTimestampedDocument(build(document.BuildInput{Nonce: make([]byte, document.NonceSize)}))
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.ErrorContains(t, err, "issued_at")
}

func TestLiveVerify(t *testing.T) {
	testutil.RequireLive(t, enclaveEnvVar, repoEnvVar)
	client, err := New(Config{Host: os.Getenv(enclaveEnvVar), Pin: verify.Pin{Repo: os.Getenv(repoEnvVar)}})
	require.NoError(t, err)
	_, err = client.Verify(nil)
	assert.NoError(t, err)
}
