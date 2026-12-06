package tdx

import (
	"crypto/mldsa"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tinfoilsh/tinfoil-go/internal/canonical"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/validity"
)

// A Tinfoil quote is an ML-DSA-87 signature over the TD quote body that
// Intel's quote signs. A quoting enclave on the same machine makes it after
// checking the TD report, with a key that the Tinfoil root endorsed for that
// machine.
const (
	tinfoilQuoteContext       = "tinfoil-tdx-quote-v1"
	tinfoilEndorsementContext = "tinfoil-pq-endorsement-v1"
	tinfoilRevocationContext  = "tinfoil-pq-revocation-v1"

	tinfoilQuoteMagic   = "TFPQ"
	tinfoilQuoteVersion = 1
	// tinfoilBodyTypeTD10 names the body of a version 4 quote, as Intel's
	// version 5 quote numbers it.
	tinfoilBodyTypeTD10 = 2

	tinfoilEndorsementVersion = 1
	tinfoilRevocationVersion  = 1
	tinfoilAlgorithm          = "ML-DSA-87"
	// tinfoilMethod says that the quoting enclave checked the TD report with
	// the processor on the machine that made it.
	tinfoilMethod    = "sgx-everifyreport2"
	tinfoilTCBStatus = "UpToDate"
	tinfoilKeyIDSize = sha256.Size
	// tinfoilFutureSkew accepts a statement issued this far ahead of the
	// verifier's clock.
	tinfoilFutureSkew = 5 * time.Minute
)

//go:embed tinfoil_root.b64
var tinfoilRootBase64 string

// embeddedTinfoilRoot decodes the embedded Tinfoil root on first use.
var embeddedTinfoilRoot = sync.OnceValues(func() (*mldsa.PublicKey, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(tinfoilRootBase64))
	if err != nil {
		return nil, fmt.Errorf("decoding the Tinfoil root: %w", err)
	}
	return mldsa.NewPublicKey(mldsa.MLDSA87(), key)
})

// tinfoilEndorsement is what the root states about one quoting enclave key.
type tinfoilEndorsement struct {
	Version    int    `json:"version"`
	Algorithm  string `json:"algorithm"`
	PublicKey  string `json:"public_key"`
	MREnclave  string `json:"mrenclave"`
	PlatformID string `json:"platform_id"`
	TCB        struct {
		Status      string   `json:"status"`
		AdvisoryIDs []string `json:"advisory_ids"`
		CPUSVN      string   `json:"cpu_svn"`
		ISVSVN      int      `json:"isv_svn"`
	} `json:"tcb"`
	Method    string `json:"method"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
}

type tinfoilRevocationList struct {
	Version     int      `json:"version"`
	IssuedAt    int64    `json:"issued_at"`
	NextUpdate  int64    `json:"next_update"`
	RevokedKeys []string `json:"revoked_keys"`
}

// verifyTinfoilQuote checks the Tinfoil quote of body, the TD quote body
// that Intel's quote signs, for the machine that identity names. It returns
// the earliest time at which the endorsement or the revocation list ends.
func verifyTinfoilQuote(root *mldsa.PublicKey, body []byte, identity string, quote *collateral.TinfoilTDXQuote, revocations *collateral.TinfoilTDXRevocations, now time.Time) (time.Time, error) {
	if revocations == nil {
		return time.Time{}, fmt.Errorf("no tinfoil-tdx-revocations endorsement collateral for the cpu")
	}
	if err := mldsa.Verify(root, quote.EndorsementStatement, quote.EndorsementSignature, &mldsa.Options{Context: tinfoilEndorsementContext}); err != nil {
		return time.Time{}, fmt.Errorf("endorsement signature: %w", err)
	}
	var endorsement tinfoilEndorsement
	if err := json.Unmarshal(quote.EndorsementStatement, &endorsement, json.RejectUnknownMembers(true)); err != nil {
		return time.Time{}, fmt.Errorf("parsing endorsement: %w", err)
	}
	switch {
	case endorsement.Version != tinfoilEndorsementVersion:
		return time.Time{}, fmt.Errorf("unsupported endorsement version %d", endorsement.Version)
	case endorsement.Algorithm != tinfoilAlgorithm:
		return time.Time{}, fmt.Errorf("unsupported endorsement algorithm %q", endorsement.Algorithm)
	case endorsement.Method != tinfoilMethod:
		return time.Time{}, fmt.Errorf("unsupported report verification method %q", endorsement.Method)
	case endorsement.TCB.Status != tinfoilTCBStatus:
		return time.Time{}, fmt.Errorf("quoting enclave was endorsed at TCB status %q", endorsement.TCB.Status)
	case endorsement.PlatformID != identity:
		return time.Time{}, fmt.Errorf("endorsement is for another machine")
	}
	expiresAt := time.Unix(endorsement.ExpiresAt, 0)
	if now.Add(tinfoilFutureSkew).Before(time.Unix(endorsement.IssuedAt, 0)) || !now.Before(expiresAt) {
		return time.Time{}, fmt.Errorf("endorsement is outside its validity window")
	}

	encodedKey, err := canonical.DecodeBase64("endorsement public_key", endorsement.PublicKey)
	if err != nil {
		return time.Time{}, err
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), encodedKey)
	if err != nil {
		return time.Time{}, fmt.Errorf("endorsed key: %w", err)
	}
	message := []byte(tinfoilQuoteMagic)
	message = binary.LittleEndian.AppendUint16(message, tinfoilQuoteVersion)
	message = binary.LittleEndian.AppendUint16(message, tinfoilBodyTypeTD10)
	message = append(message, body...)
	if err := mldsa.Verify(key, message, quote.Signature, &mldsa.Options{Context: tinfoilQuoteContext}); err != nil {
		return time.Time{}, fmt.Errorf("quote signature: %w", err)
	}

	if err := mldsa.Verify(root, revocations.List, revocations.Signature, &mldsa.Options{Context: tinfoilRevocationContext}); err != nil {
		return time.Time{}, fmt.Errorf("revocation list signature: %w", err)
	}
	var list tinfoilRevocationList
	if err := json.Unmarshal(revocations.List, &list, json.RejectUnknownMembers(true)); err != nil {
		return time.Time{}, fmt.Errorf("parsing revocation list: %w", err)
	}
	if list.Version != tinfoilRevocationVersion {
		return time.Time{}, fmt.Errorf("unsupported revocation list version %d", list.Version)
	}
	nextUpdate := time.Unix(list.NextUpdate, 0)
	if now.Add(tinfoilFutureSkew).Before(time.Unix(list.IssuedAt, 0)) || !now.Before(nextUpdate) {
		return time.Time{}, fmt.Errorf("revocation list is outside its validity window")
	}
	// A key ID in another spelling would never match, so the list must name
	// every key in the one spelling compared here.
	for _, revoked := range list.RevokedKeys {
		if _, err := canonical.DecodeLowerHex("revoked key", revoked, tinfoilKeyIDSize); err != nil {
			return time.Time{}, err
		}
	}
	keyID := sha256.Sum256(encodedKey)
	if slices.Contains(list.RevokedKeys, hex.EncodeToString(keyID[:])) {
		return time.Time{}, fmt.Errorf("quoting enclave key is revoked")
	}
	return validity.Earliest(expiresAt, nextUpdate), nil
}
