package document

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildDated returns a dated document for testNonce issued at testIssuedAt
// and the REPORT_DATA its quote signed.
func buildDated(t *testing.T) ([]byte, [64]byte) {
	t.Helper()
	var signed [64]byte
	docBytes, err := Build(BuildInput{Dated: true, Nonce: testNonce(), IssuedAt: testIssuedAt, CryptoMaterial: testCryptoMaterial()},
		fakeQuote(SEVSNPReportV1Format, bytes.Repeat([]byte{0x01}, 1184), &signed))
	require.NoError(t, err)
	return docBytes, signed
}

func TestDatedDocumentRoundTrip(t *testing.T) {
	docBytes, signed := buildDated(t)
	assert.Contains(t, string(docBytes), `"nonce":"`+hex.EncodeToString(testNonce())+`"`)
	assert.Contains(t, string(docBytes), `"issued_at":"`+hex.EncodeToString(TimestampNonce(testIssuedAt)[24:])+`"`)

	doc, err := ParseDated(docBytes, testNonce())
	require.NoError(t, err)
	issuedAt, ok := doc.IssuedAt()
	require.True(t, ok)
	assert.Equal(t, testIssuedAt.Truncate(time.Second), issuedAt, "the time is bound to the second")
	reportData, ok := doc.ExpectedReportData()
	require.True(t, ok)
	assert.Equal(t, signed, reportData, "the quote signs the REPORT_DATA a verifier recomputes")
}

func TestDatedNonceBindsTheTimeAndTheNonce(t *testing.T) {
	var seconds [8]byte
	binary.BigEndian.PutUint64(seconds[:], uint64(testIssuedAt.Unix()))
	want := sha256.Sum256(append(append([]byte("https://tinfoil.sh/report-data/v3"), seconds[:]...), testNonce()...))
	assert.Equal(t, want[:], DatedNonce(testIssuedAt, testNonce()))

	other := testNonce()
	other[0] ^= 1
	assert.NotEqual(t, DatedNonce(testIssuedAt, testNonce()), DatedNonce(testIssuedAt, other))
	assert.NotEqual(t, DatedNonce(testIssuedAt, testNonce()), DatedNonce(testIssuedAt.Add(time.Second), testNonce()))
}

func TestDatedDocumentsDoNotPassForOtherKinds(t *testing.T) {
	dated, signedDated := buildDated(t)
	timestamped, _ := buildTimestamped(t)
	nonce := testNonce()
	challenged, err := Build(BuildInput{Nonce: nonce, CryptoMaterial: testCryptoMaterial()},
		fakeQuote(SEVSNPReportV1Format, bytes.Repeat([]byte{0x01}, 1184), nil))
	require.NoError(t, err)

	_, err = Parse(dated, nonce)
	assert.ErrorContains(t, err, "not a nonce document")
	_, err = ParseTimestamped(dated)
	assert.ErrorContains(t, err, "not a timestamped document")
	_, err = ParseDated(challenged, nonce)
	assert.ErrorContains(t, err, "not dated")
	_, err = ParseDated(timestamped, nonce)
	assert.ErrorContains(t, err, "not dated")

	// A nonce document for the very bytes that stand for the time and nonce.
	datedNonce := DatedNonce(testIssuedAt, nonce)
	var signedAnswer [64]byte
	answer, err := Build(BuildInput{Nonce: datedNonce, CryptoMaterial: testCryptoMaterial()},
		fakeQuote(SEVSNPReportV1Format, bytes.Repeat([]byte{0x01}, 1184), &signedAnswer))
	require.NoError(t, err)
	assert.NotEqual(t, signedDated, signedAnswer, "the same bytes and sections bind other REPORT_DATA in each kind")
	_, err = ParseDated(answer, nonce)
	assert.ErrorContains(t, err, "not dated")

	// Relabeled as another kind, each still carries its own REPORT_DATA.
	_, err = ParseDated(withChallenge(t, answer, func(c *challenge) {
		c.Nonce, c.IssuedAt, c.ReportDataAlgorithm = hex.EncodeToString(nonce), hex.EncodeToString(TimestampNonce(testIssuedAt)[24:]), ReportDataV3Algorithm
	}), nonce)
	assert.ErrorContains(t, err, "report_data does not match")
	_, err = ParseDated(withChallenge(t, timestamped, func(c *challenge) {
		c.Nonce, c.ReportDataAlgorithm = hex.EncodeToString(nonce), ReportDataV3Algorithm
	}), nonce)
	assert.ErrorContains(t, err, "report_data does not match")
	_, err = Parse(withChallenge(t, dated, func(c *challenge) {
		c.Nonce, c.IssuedAt, c.ReportDataAlgorithm = hex.EncodeToString(datedNonce), "", ReportDataV1Algorithm
	}), datedNonce)
	assert.ErrorContains(t, err, "report_data does not match")
	_, err = ParseTimestamped(withChallenge(t, dated, func(c *challenge) {
		c.Nonce, c.ReportDataAlgorithm = "", ReportDataV2Algorithm
	}))
	assert.ErrorContains(t, err, "report_data does not match")
}

func TestParseDatedRejectsAChangedChallenge(t *testing.T) {
	docBytes, _ := buildDated(t)
	later := hex.EncodeToString(TimestampNonce(testIssuedAt.Add(time.Second))[24:])
	other := testNonce()
	other[0] ^= 1
	for name, tc := range map[string]struct {
		edit func(*challenge)
		want string
	}{
		"another time":            {func(c *challenge) { c.IssuedAt = later }, "report_data does not match"},
		"another nonce":           {func(c *challenge) { c.Nonce = hex.EncodeToString(other) }, "nonce does not match"},
		"no time":                 {func(c *challenge) { c.IssuedAt = "" }, "challenge.issued_at"},
		"no nonce":                {func(c *challenge) { c.Nonce = "" }, "challenge.nonce"},
		"a short time":            {func(c *challenge) { c.IssuedAt = later[2:] }, "challenge.issued_at"},
		"a short nonce":           {func(c *challenge) { c.Nonce = c.Nonce[2:] }, "challenge.nonce"},
		"uppercase hex":           {func(c *challenge) { c.IssuedAt = "000000006B1C9F80" }, "challenge.issued_at"},
		"a time out of range":     {func(c *challenge) { c.IssuedAt = "0000003afff44180" }, "out of range"},
		"the nonce algorithm":     {func(c *challenge) { c.ReportDataAlgorithm = ReportDataV1Algorithm }, "issued_at needs"},
		"the timestamp algorithm": {func(c *challenge) { c.ReportDataAlgorithm = ReportDataV2Algorithm }, "no challenge.nonce"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseDated(withChallenge(t, docBytes, tc.edit), testNonce())
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

func TestParseDatedChecksTheExpectedNonce(t *testing.T) {
	docBytes, _ := buildDated(t)
	other := testNonce()
	other[0] ^= 1
	_, err := ParseDated(docBytes, other)
	assert.ErrorContains(t, err, "nonce does not match")
	_, err = ParseDated(docBytes, testNonce()[1:])
	assert.ErrorIs(t, err, ErrInvalidInput)
}

func TestBuildRejectsAnDatedDocumentWithoutBothBindings(t *testing.T) {
	quote := fakeQuote(SEVSNPReportV1Format, []byte("report"), nil)
	for name, in := range map[string]BuildInput{
		"no time":             {Dated: true, Nonce: testNonce()},
		"no nonce":            {Dated: true, IssuedAt: testIssuedAt},
		"a short nonce":       {Dated: true, Nonce: testNonce()[1:], IssuedAt: testIssuedAt},
		"a time before 1970":  {Dated: true, Nonce: testNonce(), IssuedAt: time.Unix(-1, 0)},
		"a time out of range": {Dated: true, Nonce: testNonce(), IssuedAt: time.Unix(maxIssuedAt+1, 0)},
	} {
		_, err := Build(in, quote)
		assert.ErrorIs(t, err, ErrInvalidInput, name)
	}
}
