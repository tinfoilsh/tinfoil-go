package verify

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

// The embedded verifier takes a well-formed document as far as its quote,
// which is not a real one: a document that reaches that step passed the
// checks on its nonce and its time.
func TestVerifyV3InternalBoundsTheDocumentsTime(t *testing.T) {
	v, err := newEmbeddedVerifier(embeddedInputs(t))
	require.NoError(t, err)
	pin := Pin{Project: "org/project@v1"}
	issuedAt := time.Date(2026, 12, 14, 1, 2, 3, 0, time.UTC)
	nonce, err := document.RandomNonce()
	require.NoError(t, err)
	quote := func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("unauthenticated quote"), nil
	}
	raw, err := document.Build(document.BuildInput{Internal: true, Nonce: nonce, IssuedAt: issuedAt, CollateralFormat: collateral.FormatV3}, quote)
	require.NoError(t, err)

	for name, test := range map[string]struct {
		now  time.Time
		want Layer
	}{
		"just issued":       {issuedAt, LayerQuote},
		"at the oldest":     {issuedAt.Add(TimestampedMaxAge), LayerQuote},
		"too old":           {issuedAt.Add(TimestampedMaxAge + time.Second), LayerEnvelope},
		"at the most ahead": {issuedAt.Add(-TimestampedMaxAhead), LayerQuote},
		"too far ahead":     {issuedAt.Add(-TimestampedMaxAhead - time.Second), LayerEnvelope},
		"a day old":         {issuedAt.Add(24 * time.Hour), LayerEnvelope},
		"a day in the past": {issuedAt.Add(-24 * time.Hour), LayerEnvelope},
	} {
		_, err := v.VerifyV3InternalAt(raw, nonce, pin, test.now)
		requireRejectedAt(t, err, test.want, name)
		if test.want == LayerEnvelope {
			require.ErrorContains(t, err, "document was issued at 2026-12-14T01:02:03Z", name)
		}
	}

	other := append([]byte(nil), nonce...)
	other[0] ^= 1
	_, err = v.VerifyV3InternalAt(raw, other, pin, issuedAt)
	requireRejectedAt(t, err, LayerEnvelope, "an internal document answers only its own nonce")
	_, err = v.VerifyV3InternalAt(raw, nonce[1:], pin, issuedAt)
	var usage *UsageError
	require.ErrorAs(t, err, &usage, "a nonce of the wrong size is the caller's mistake")
	_, err = v.VerifyV3InternalAt(raw, nonce, pin, time.Time{})
	require.ErrorAs(t, err, &usage, "a zero verification time is the caller's mistake")

	fresh, err := document.Build(document.BuildInput{Internal: true, Nonce: nonce, IssuedAt: time.Now(), CollateralFormat: collateral.FormatV3}, quote)
	require.NoError(t, err)
	_, err = v.VerifyV3Internal(fresh, nonce, pin)
	requireRejectedAt(t, err, LayerQuote, "a document issued now is read against the current time")

	_, err = v.VerifyV3At(raw, nonce, pin, issuedAt)
	requireRejectedAt(t, err, LayerEnvelope, "an internal document is not a nonce document")
	_, err = v.verifyV3TimestampedAt(raw, pin, issuedAt)
	requireRejectedAt(t, err, LayerEnvelope, "an internal document is not a timestamped document")

	internalNonce := document.InternalNonce(issuedAt, nonce)
	answer, err := document.Build(document.BuildInput{Nonce: internalNonce, CollateralFormat: collateral.FormatV3}, quote)
	require.NoError(t, err)
	_, err = v.VerifyV3InternalAt(answer, nonce, pin, issuedAt)
	requireRejectedAt(t, err, LayerEnvelope, "a document that answers the bytes standing for a time and nonce binds no time")
	timestamped, err := document.Build(document.BuildInput{IssuedAt: issuedAt, CollateralFormat: collateral.FormatV3}, quote)
	require.NoError(t, err)
	_, err = v.VerifyV3InternalAt(timestamped, nonce, pin, issuedAt)
	requireRejectedAt(t, err, LayerEnvelope, "a timestamped document binds no nonce")
}
