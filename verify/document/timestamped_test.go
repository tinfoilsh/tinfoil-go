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

// buildTimestamped returns a document issued at testIssuedAt and the
// REPORT_DATA its quote signed.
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
	assert.NotContains(t, string(docBytes), `"nonce"`)

	doc, err := ParseTimestamped(docBytes)
	require.NoError(t, err)
	issuedAt, ok := doc.IssuedAt()
	require.True(t, ok)
	assert.Equal(t, testIssuedAt.Truncate(time.Second), issuedAt, "the time is bound to the second")
	reportData, ok := doc.ExpectedReportData()
	require.True(t, ok)
	assert.Equal(t, signed, reportData, "the quote signs the REPORT_DATA a verifier recomputes")
}

func TestNonceAndTimestampedDocumentsDoNotPassForEachOther(t *testing.T) {
	timestamped, signedTimestamped := buildTimestamped(t)
	// A nonce document for the very bytes that stand for the time.
	nonce := TimestampNonce(testIssuedAt)
	var signedChallenged [64]byte
	challenged, err := Build(BuildInput{Nonce: nonce, CryptoMaterial: testCryptoMaterial()},
		fakeQuote(SEVSNPReportV1Format, bytes.Repeat([]byte{0x01}, 1184), &signedChallenged))
	require.NoError(t, err)
	assert.NotEqual(t, signedTimestamped, signedChallenged, "the same bytes and sections bind other REPORT_DATA in each kind")

	_, err = Parse(timestamped, nonce)
	assert.ErrorContains(t, err, "answers no nonce")
	_, err = ParseTimestamped(challenged)
	assert.ErrorContains(t, err, "issued_at")

	// Relabelled as the other kind, each still carries its own REPORT_DATA.
	_, err = ParseTimestamped(withChallenge(t, challenged, func(c *challenge) {
		c.Nonce, c.IssuedAt, c.ReportDataAlgorithm = "", hex.EncodeToString(nonce[24:]), ReportDataV2Algorithm
	}))
	assert.ErrorContains(t, err, "report_data does not match")
	_, err = Parse(withChallenge(t, timestamped, func(c *challenge) {
		c.Nonce, c.IssuedAt, c.ReportDataAlgorithm = hex.EncodeToString(nonce), "", ReportDataV1Algorithm
	}), nonce)
	assert.ErrorContains(t, err, "report_data does not match")
}

func TestParseTimestampedRejectsAChangedChallenge(t *testing.T) {
	docBytes, _ := buildTimestamped(t)
	later := hex.EncodeToString(TimestampNonce(testIssuedAt.Add(time.Second))[24:])
	for name, tc := range map[string]struct {
		edit func(*challenge)
		want string
	}{
		"another time":        {func(c *challenge) { c.IssuedAt = later }, "report_data does not match"},
		"no time":             {func(c *challenge) { c.IssuedAt = "" }, "challenge.issued_at"},
		"a short time":        {func(c *challenge) { c.IssuedAt = later[2:] }, "challenge.issued_at"},
		"uppercase hex":       {func(c *challenge) { c.IssuedAt = "000000006B1C9F80" }, "challenge.issued_at"},
		"a time out of range": {func(c *challenge) { c.IssuedAt = "0000003afff44180" }, "out of range"},
		"a nonce as well":     {func(c *challenge) { c.Nonce = hex.EncodeToString(testNonce()) }, "no challenge.nonce"},
		"the nonce algorithm": {func(c *challenge) { c.ReportDataAlgorithm = ReportDataV1Algorithm }, "issued_at needs"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseTimestamped(withChallenge(t, docBytes, tc.edit))
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

func TestANullOrEmptyChallengeMemberIsCarried(t *testing.T) {
	timestamped, _ := buildTimestamped(t)
	nonce := testNonce()
	challenged, err := Build(BuildInput{Nonce: nonce, CryptoMaterial: testCryptoMaterial()},
		fakeQuote(SEVSNPReportV1Format, bytes.Repeat([]byte{0x01}, 1184), nil))
	require.NoError(t, err)
	for _, value := range []string{`null`, `""`} {
		with := func(docBytes []byte, member string) []byte {
			return bytes.Replace(docBytes, []byte(`"challenge":{`), []byte(`"challenge":{"`+member+`":`+value+`,`), 1)
		}
		_, err := ParseTimestamped(with(timestamped, "nonce"))
		assert.ErrorContains(t, err, "takes no challenge.nonce", value)
		_, err = Parse(with(challenged, "issued_at"), nonce)
		assert.ErrorContains(t, err, "issued_at needs", value)
	}
}

func TestBuildRejectsATimestampWithANonce(t *testing.T) {
	quote := fakeQuote(SEVSNPReportV1Format, []byte("report"), nil)
	_, err := Build(BuildInput{IssuedAt: testIssuedAt, Nonce: testNonce()}, quote)
	assert.ErrorIs(t, err, ErrInvalidInput)
	_, err = Build(BuildInput{IssuedAt: time.Unix(-1, 0)}, quote)
	assert.ErrorIs(t, err, ErrInvalidInput)
	_, err = Build(BuildInput{IssuedAt: time.Unix(maxIssuedAt+1, 0)}, quote)
	assert.ErrorIs(t, err, ErrInvalidInput)
}
