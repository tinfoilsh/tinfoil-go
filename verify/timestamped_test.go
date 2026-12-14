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
// checks on its time.
func TestVerifyV3TimestampedBoundsTheDocumentsTime(t *testing.T) {
	v, err := newEmbeddedVerifier(embeddedInputs(t))
	require.NoError(t, err)
	pin := Pin{Project: "org/project@v1"}
	issuedAt := time.Date(2026, 12, 14, 1, 2, 3, 0, time.UTC)
	quote := func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("unauthenticated quote"), nil
	}
	raw, err := document.Build(document.BuildInput{IssuedAt: issuedAt, CollateralFormat: collateral.FormatV3}, quote)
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
		_, err := v.verifyV3TimestampedAt(raw, pin, test.now)
		requireRejectedAt(t, err, test.want, name)
		if test.want == LayerEnvelope {
			require.ErrorContains(t, err, "document was issued at 2026-12-14T01:02:03Z", name)
		}
	}

	fresh, err := document.Build(document.BuildInput{IssuedAt: time.Now(), CollateralFormat: collateral.FormatV3}, quote)
	require.NoError(t, err)
	_, err = v.VerifyV3Timestamped(fresh, pin)
	requireRejectedAt(t, err, LayerQuote, "a document issued now is read against the current time")

	nonce := document.TimestampNonce(issuedAt)
	_, err = v.VerifyV3At(raw, nonce, pin, issuedAt)
	requireRejectedAt(t, err, LayerEnvelope, "a timestamped document answers no nonce, not even the bytes that stand for its time")
	answer, err := document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: collateral.FormatV3}, quote)
	require.NoError(t, err)
	_, err = v.verifyV3TimestampedAt(answer, pin, issuedAt)
	requireRejectedAt(t, err, LayerEnvelope, "a document that answers a nonce binds no time")
}
