package tdx

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

func TestEmbeddedTinfoilRootParses(t *testing.T) {
	root, err := embeddedTinfoilRoot()
	require.NoError(t, err)
	require.NotNil(t, root)
}

// The fixture is a quote body with the collateral entries that a host
// service returned for it on TDX hardware, so it also proves that the
// enclave's and the root's signatures verify with this implementation.
func TestTinfoilQuoteFromHardware(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "tinfoil_quote.json"))
	require.NoError(t, err)
	var fixture struct {
		Root       []byte             `json:"root_base64"`
		Identity   string             `json:"identity"`
		Body       []byte             `json:"body_base64"`
		Collateral []collateral.Entry `json:"collateral"`
	}
	require.NoError(t, json.Unmarshal(data, &fixture))
	root, err := mldsa.NewPublicKey(mldsa.MLDSA87(), fixture.Root)
	require.NoError(t, err)
	set, err := collateral.Decode(fixture.Collateral)
	require.NoError(t, err)
	quote, revocations := set.CPU.TinfoilTDXQuote, set.CPU.TinfoilTDXRevocations
	require.NotNil(t, quote)
	require.NotNil(t, revocations)

	listIssuedAt, listNextUpdate := time.Unix(1796521510, 0), time.Unix(1799113510, 0)
	expiresAt, err := verifyTinfoilQuote(root, fixture.Body, fixture.Identity, quote, revocations, listIssuedAt)
	require.NoError(t, err)
	assert.Equal(t, listNextUpdate, expiresAt, "the list ends before the endorsement")

	otherBody := append([]byte{fixture.Body[0] ^ 1}, fixture.Body[1:]...)
	_, err = verifyTinfoilQuote(root, otherBody, fixture.Identity, quote, revocations, listIssuedAt)
	assert.ErrorContains(t, err, "quote signature")
	_, err = verifyTinfoilQuote(root, fixture.Body, "00000000000000000000000000000000", quote, revocations, listIssuedAt)
	assert.ErrorContains(t, err, "another machine")
	_, err = verifyTinfoilQuote(root, fixture.Body, fixture.Identity, quote, revocations, listNextUpdate)
	assert.ErrorContains(t, err, "revocation list is outside its validity window")
}

const testIdentity = "0102030405060708090a0b0c0d0e0f10"

var (
	testIssuedAt  = time.Unix(1_800_000_000, 0)
	testExpiresAt = testIssuedAt.Add(24 * time.Hour)
)

// tinfoilChain is a root and a quoting enclave key made for one test.
type tinfoilChain struct {
	root, enclave *mldsa.PrivateKey
	body          []byte
}

func newTinfoilChain(t *testing.T) *tinfoilChain {
	t.Helper()
	root, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	enclave, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	return &tinfoilChain{root: root, enclave: enclave, body: []byte("a TD quote body")}
}

func sign(t *testing.T, key *mldsa.PrivateKey, message []byte, context string) []byte {
	t.Helper()
	signature, err := key.SignDeterministic(message, &mldsa.Options{Context: context})
	require.NoError(t, err)
	return signature
}

func (c *tinfoilChain) endorsement() map[string]any {
	return map[string]any{
		"version":     tinfoilEndorsementVersion,
		"algorithm":   tinfoilAlgorithm,
		"public_key":  base64.StdEncoding.EncodeToString(c.enclave.PublicKey().Bytes()),
		"mrenclave":   "00",
		"platform_id": testIdentity,
		"tcb":         map[string]any{"status": tinfoilTCBStatus, "advisory_ids": []string{}, "cpu_svn": "00", "isv_svn": 1},
		"method":      tinfoilMethod,
		"issued_at":   testIssuedAt.Unix(),
		"expires_at":  testExpiresAt.Unix(),
	}
}

func (c *tinfoilChain) revocationList(revoked ...string) map[string]any {
	return map[string]any{
		"version":      tinfoilRevocationVersion,
		"issued_at":    testIssuedAt.Unix(),
		"next_update":  testExpiresAt.Unix(),
		"revoked_keys": append([]string{}, revoked...),
	}
}

func (c *tinfoilChain) keyID() string {
	id := sha256.Sum256(c.enclave.PublicKey().Bytes())
	return hex.EncodeToString(id[:])
}

// verify signs endorsement and list with the root, the body with the enclave
// key, and checks the result at now.
func (c *tinfoilChain) verify(t *testing.T, endorsement, list map[string]any, now time.Time) error {
	t.Helper()
	statement, err := json.Marshal(endorsement)
	require.NoError(t, err)
	listBytes, err := json.Marshal(list)
	require.NoError(t, err)
	message := append([]byte(tinfoilQuoteMagic), tinfoilQuoteVersion, 0, tinfoilBodyTypeTD10, 0)
	quote := &collateral.TinfoilTDXQuote{
		Signature:            sign(t, c.enclave, append(message, c.body...), tinfoilQuoteContext),
		EndorsementStatement: statement,
		EndorsementSignature: sign(t, c.root, statement, tinfoilEndorsementContext),
	}
	revocations := &collateral.TinfoilTDXRevocations{List: listBytes, Signature: sign(t, c.root, listBytes, tinfoilRevocationContext)}
	_, err = verifyTinfoilQuote(c.root.PublicKey(), c.body, testIdentity, quote, revocations, now)
	return err
}

func TestTinfoilQuoteRejections(t *testing.T) {
	c := newTinfoilChain(t)
	require.NoError(t, c.verify(t, c.endorsement(), c.revocationList(), testIssuedAt))
	require.NoError(t, c.verify(t, c.endorsement(), c.revocationList(), testIssuedAt.Add(-tinfoilFutureSkew)), "a clock slightly behind the issuer's")

	with := func(base map[string]any, name string, value any) map[string]any {
		changed := map[string]any{name: value}
		for k, v := range base {
			if k != name {
				changed[k] = v
			}
		}
		return changed
	}
	other := newTinfoilChain(t)
	for _, tt := range []struct {
		name        string
		endorsement map[string]any
		list        map[string]any
		now         time.Time
		wantError   string
	}{
		{"endorsement not yet valid", c.endorsement(), c.revocationList(), testIssuedAt.Add(-tinfoilFutureSkew - time.Second), "endorsement is outside its validity window"},
		{"endorsement expired", c.endorsement(), with(c.revocationList(), "next_update", testExpiresAt.Unix()+1), testExpiresAt, "endorsement is outside its validity window"},
		{"list not yet valid", c.endorsement(), with(c.revocationList(), "issued_at", testIssuedAt.Add(tinfoilFutureSkew).Unix()+1), testIssuedAt, "revocation list is outside its validity window"},
		{"key revoked", c.endorsement(), c.revocationList(other.keyID(), c.keyID()), testIssuedAt, "revoked"},
		{"revoked key in another spelling", c.endorsement(), c.revocationList("AB"), testIssuedAt, "revoked key"},
		{"endorsed for another machine", with(c.endorsement(), "platform_id", "ffffffffffffffffffffffffffffffff"), c.revocationList(), testIssuedAt, "another machine"},
		{"endorsed at a lower TCB status", with(c.endorsement(), "tcb", map[string]any{"status": "OutOfDate", "advisory_ids": []string{}, "cpu_svn": "00", "isv_svn": 1}), c.revocationList(), testIssuedAt, "TCB status"},
		{"another method", with(c.endorsement(), "method", "none"), c.revocationList(), testIssuedAt, "method"},
		{"another version", with(c.endorsement(), "version", 2), c.revocationList(), testIssuedAt, "endorsement version"},
		{"another algorithm", with(c.endorsement(), "algorithm", "ML-DSA-65"), c.revocationList(), testIssuedAt, "endorsement algorithm"},
		{"another key endorsed", with(c.endorsement(), "public_key", base64.StdEncoding.EncodeToString(other.enclave.PublicKey().Bytes())), c.revocationList(), testIssuedAt, "quote signature"},
		{"unknown endorsement member", with(c.endorsement(), "note", "x"), c.revocationList(), testIssuedAt, "parsing endorsement"},
		{"unknown list member", c.endorsement(), with(c.revocationList(), "note", "x"), testIssuedAt, "parsing revocation list"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.ErrorContains(t, c.verify(t, tt.endorsement, tt.list, tt.now), tt.wantError)
		})
	}

	// Material signed by another root, and a quote without a list.
	statement, err := json.Marshal(c.endorsement())
	require.NoError(t, err)
	listBytes, err := json.Marshal(c.revocationList())
	require.NoError(t, err)
	message := append([]byte(tinfoilQuoteMagic), tinfoilQuoteVersion, 0, tinfoilBodyTypeTD10, 0)
	quote := &collateral.TinfoilTDXQuote{
		Signature:            sign(t, c.enclave, append(message, c.body...), tinfoilQuoteContext),
		EndorsementStatement: statement,
		EndorsementSignature: sign(t, other.root, statement, tinfoilEndorsementContext),
	}
	revocations := &collateral.TinfoilTDXRevocations{List: listBytes, Signature: sign(t, c.root, listBytes, tinfoilRevocationContext)}
	_, err = verifyTinfoilQuote(c.root.PublicKey(), c.body, testIdentity, quote, revocations, testIssuedAt)
	assert.ErrorContains(t, err, "endorsement signature")

	// A root signature made for another kind of statement.
	quote.EndorsementSignature = sign(t, c.root, statement, tinfoilRevocationContext)
	_, err = verifyTinfoilQuote(c.root.PublicKey(), c.body, testIdentity, quote, revocations, testIssuedAt)
	assert.ErrorContains(t, err, "endorsement signature")

	quote.EndorsementSignature = sign(t, c.root, statement, tinfoilEndorsementContext)
	revocations.Signature = sign(t, other.root, listBytes, tinfoilRevocationContext)
	_, err = verifyTinfoilQuote(c.root.PublicKey(), c.body, testIdentity, quote, revocations, testIssuedAt)
	assert.ErrorContains(t, err, "revocation list signature")

	_, err = verifyTinfoilQuote(c.root.PublicKey(), c.body, testIdentity, quote, nil, testIssuedAt)
	assert.ErrorContains(t, err, "no tinfoil-tdx-revocations")
}
