package document

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testIssuedAt = time.Date(2026, 12, 12, 1, 2, 3, 999, time.UTC)

// buildTimestamped builds a timestamped document issued at testIssuedAt and
// returns it with the REPORT_DATA its quote signed.
func buildTimestamped(t *testing.T) ([]byte, [64]byte) {
	t.Helper()
	var signed [64]byte
	docBytes, err := Build(BuildInput{IssuedAt: testIssuedAt, CryptoMaterial: testCryptoMaterial()},
		fakeQuote(SEVSNPReportV1Format, bytes.Repeat([]byte{0x01}, 1184), &signed))
	require.NoError(t, err)
	return docBytes, signed
}

// withChallenge returns docBytes with its challenge changed by edit.
func withChallenge(t *testing.T, docBytes []byte, edit func(*challenge)) []byte {
	t.Helper()
	var raw rawDocument
	require.NoError(t, json.Unmarshal(docBytes, &raw))
	edit(&raw.Challenge)
	changed, err := json.Marshal(raw)
	require.NoError(t, err)
	return changed
}

func TestTimestampedDocumentRoundTrip(t *testing.T) {
	docBytes, signed := buildTimestamped(t)

	doc, err := ParseTimestamped(docBytes)
	require.NoError(t, err)
	issuedAt, ok := doc.IssuedAt()
	require.True(t, ok)
	assert.Equal(t, testIssuedAt.Truncate(time.Second), issuedAt, "the time is bound to the second")
	reportData, ok := doc.ExpectedReportData()
	require.True(t, ok)
	assert.Equal(t, signed, reportData, "the quote signs the REPORT_DATA a verifier recomputes")
	assert.Equal(t, testCryptoMaterial(), doc.CryptoMaterialItems())

	var raw rawDocument
	require.NoError(t, json.Unmarshal(docBytes, &raw))
	assert.Equal(t, ReportDataV2Algorithm, raw.Challenge.ReportDataAlgorithm)
	assert.Equal(t, hex.EncodeToString(TimestampNonce(testIssuedAt)), raw.Challenge.Nonce, "device evidence is collected under the nonce derived from the time")
	cryptoHash, err := hex.DecodeString(raw.CPUEvidence.Endorsed.CryptoMaterialHash)
	require.NoError(t, err)
	deviceHash, err := hex.DecodeString(raw.CPUEvidence.Endorsed.DeviceEvidenceHash)
	require.NoError(t, err)
	recomputed, err := ComputeTimestampedReportData(testIssuedAt, cryptoHash, deviceHash)
	require.NoError(t, err)
	assert.Equal(t, signed, recomputed)
	later, err := ComputeTimestampedReportData(testIssuedAt.Add(time.Second), cryptoHash, deviceHash)
	require.NoError(t, err)
	assert.NotEqual(t, signed, later)
}

func TestNonceAndTimestampedDocumentsDoNotPassForEachOther(t *testing.T) {
	timestamped, signedTimestamped := buildTimestamped(t)
	// What an attester returns to a caller that sends, as its nonce, the
	// nonce of the timestamped document.
	nonce := TimestampNonce(testIssuedAt)
	var signedChallenged [64]byte
	challenged, err := Build(BuildInput{Nonce: nonce, CryptoMaterial: testCryptoMaterial()},
		fakeQuote(SEVSNPReportV1Format, bytes.Repeat([]byte{0x01}, 1184), &signedChallenged))
	require.NoError(t, err)
	assert.NotEqual(t, signedTimestamped, signedChallenged, "the same nonce and sections bind other REPORT_DATA in each kind")

	_, err = Parse(timestamped, nonce)
	assert.ErrorContains(t, err, "answers no nonce")
	_, err = ParseTimestamped(challenged)
	assert.ErrorContains(t, err, "issued_at")
	doc, err := Parse(challenged, nonce)
	require.NoError(t, err)
	_, ok := doc.IssuedAt()
	assert.False(t, ok)

	// Relabelled as the other kind, each still carries the REPORT_DATA of
	// its own.
	seconds := testIssuedAt.Unix()
	relabelled := withChallenge(t, challenged, func(c *challenge) {
		c.IssuedAt, c.ReportDataAlgorithm = &seconds, ReportDataV2Algorithm
	})
	_, err = ParseTimestamped(relabelled)
	assert.ErrorContains(t, err, "report_data does not match")
	stripped := withChallenge(t, timestamped, func(c *challenge) {
		c.IssuedAt, c.ReportDataAlgorithm = nil, ReportDataV1Algorithm
	})
	_, err = Parse(stripped, nonce)
	assert.ErrorContains(t, err, "report_data does not match")
}

func TestParseTimestampedRejectsAChangedChallenge(t *testing.T) {
	docBytes, _ := buildTimestamped(t)
	later := testIssuedAt.Add(time.Second)
	seconds, negative := later.Unix(), int64(-1)
	for name, tc := range map[string]struct {
		edit func(*challenge)
		want string
	}{
		"another time":                     {func(c *challenge) { c.IssuedAt = &seconds }, "nonce does not match"},
		"another time and its nonce":       {func(c *challenge) { c.IssuedAt, c.Nonce = &seconds, hex.EncodeToString(TimestampNonce(later)) }, "report_data does not match"},
		"no time":                          {func(c *challenge) { c.IssuedAt = nil }, "requires a challenge.issued_at"},
		"a time before 1970":               {func(c *challenge) { c.IssuedAt = &negative }, "requires a challenge.issued_at"},
		"a time under the nonce algorithm": {func(c *challenge) { c.ReportDataAlgorithm = ReportDataV1Algorithm }, "issued_at requires"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseTimestamped(withChallenge(t, docBytes, tc.edit))
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

func TestBuildRejectsATimestampWithANonce(t *testing.T) {
	quote := fakeQuote(SEVSNPReportV1Format, []byte("report"), nil)
	_, err := Build(BuildInput{IssuedAt: testIssuedAt, Nonce: testNonce()}, quote)
	assert.ErrorIs(t, err, ErrInvalidInput)
	_, err = Build(BuildInput{IssuedAt: time.Unix(-1, 0)}, quote)
	assert.ErrorIs(t, err, ErrInvalidInput)
}
