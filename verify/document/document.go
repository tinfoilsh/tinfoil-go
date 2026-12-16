// Package document defines the v3 attestation document wire format and its
// strict parsing, which checks the challenge against the caller's nonce.
// Parsing authenticates nothing by itself: the CPU quote must prove the
// hardware bound the recomputed REPORT_DATA before any part of the document
// is trusted.
package document

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/tinfoilsh/tinfoil-go/internal/canonical"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

// Attestation document v3 (predicate https://tinfoil.sh/predicate/attestation/v3).
//
// The document is flat: a challenge, CPU evidence, two endorsed sections
// (crypto_material, device_evidence), and an array of collateral entries.
// The endorsed sections are hash-bound into the CPU quote's REPORT_DATA:
//
//	crypto_material_hash = SHA-256(base64-decoded crypto_material JSON bytes)
//	device_evidence_hash = SHA-256(base64-decoded device_evidence JSON bytes)
//	REPORT_DATA[0:32]    = SHA-256(ReportDataV1Algorithm || nonce || crypto_material_hash || device_evidence_hash)
//	REPORT_DATA[32:64]   = zeros
//
// Endorsed-section hashes are computed over the exact base64-decoded section
// bytes; verifiers must never re-serialize them.
//
// A timestamped document carries challenge.issued_at, 8 bytes of hex, in
// place of a nonce: REPORT_DATA uses ReportDataV2Algorithm and
// TimestampNonce(issued_at).
//
// An internal document carries both challenge.nonce and challenge.issued_at:
// REPORT_DATA uses ReportDataV3Algorithm and InternalNonce(issued_at, nonce).

// Format registry (v3).
const (
	// AttestationV3Format identifies the v3 attestation document.
	AttestationV3Format = "https://tinfoil.sh/predicate/attestation/v3"

	// ReportDataV1Algorithm identifies the REPORT_DATA derivation above.
	ReportDataV1Algorithm = "https://tinfoil.sh/report-data/v1"
	// ReportDataV2Algorithm is the derivation of a timestamped document.
	ReportDataV2Algorithm = "https://tinfoil.sh/report-data/v2"
	// ReportDataV3Algorithm is the derivation of an internal document.
	ReportDataV3Algorithm = "https://tinfoil.sh/report-data/v3"

	// CryptoMaterialV1Format is the crypto_material section envelope.
	CryptoMaterialV1Format = "https://tinfoil.sh/crypto-material/v1"
	// DeviceEvidenceV1Format is the device_evidence section envelope.
	DeviceEvidenceV1Format = "https://tinfoil.sh/device-evidence/v1"

	// SEVSNPReportV1Format is a raw 1184-byte SEV-SNP report, base64.
	SEVSNPReportV1Format = "https://tinfoil.sh/format/sev-snp-report/v1"
	// TDXQuoteV1Format is a raw TDX Quote v4, base64.
	TDXQuoteV1Format = "https://tinfoil.sh/format/tdx-quote/v1"
	// NvidiaGPUEvidenceV1Format is an NVIDIA GPU evidence payload.
	NvidiaGPUEvidenceV1Format = "https://tinfoil.sh/format/nvidia-gpu-evidence/v1"

	// KeySPKIFPSHA256V1Format is a 32-byte SHA-256 of the DER-encoded
	// SubjectPublicKeyInfo (RFC 5280), the standard pinning computation.
	KeySPKIFPSHA256V1Format = "https://tinfoil.sh/key/spki-fp-sha256/v1"
	// KeySPKIV1Format carries a complete DER-encoded SubjectPublicKeyInfo as
	// lowercase hex. Consumers validate the key algorithm for their protocol.
	KeySPKIV1Format = "https://tinfoil.sh/key/spki/v1"
	// KeyX25519HPKEV1Format is a raw 32-byte X25519 public key (RFC 7748)
	// used for HPKE (RFC 9180) with the KEM DHKEM(X25519, HKDF-SHA256),
	// 0x0020.
	KeyX25519HPKEV1Format = "https://tinfoil.sh/key/x25519-hpke/v1"
	// KeyMLKEM768X25519HPKEV1Format is a raw 1216-byte MLKEM768-X25519
	// (X-Wing) public key used for HPKE with the KEM 0x647a: the 1184-byte
	// ML-KEM-768 encapsulation key followed by the 32-byte X25519 key. The
	// verifier checks only its size; the FIPS 203 encapsulation key check
	// belongs to the consumer that seals to it.
	KeyMLKEM768X25519HPKEV1Format = "https://tinfoil.sh/key/mlkem768-x25519-hpke/v1"
)

// keyFormatSizes maps each known key format to the exact size of its data in
// bytes.
var keyFormatSizes = map[string]int{
	KeySPKIFPSHA256V1Format:       32,
	KeyX25519HPKEV1Format:         32,
	KeyMLKEM768X25519HPKEV1Format: 1216,
}

// Conventional identifiers.
const (
	// CryptoMaterialIDTLS is the conventional id of the TLS key fingerprint.
	CryptoMaterialIDTLS = "tls"
	// CryptoMaterialIDHPKE is the conventional id of the HPKE public key,
	// in either HPKE key format.
	CryptoMaterialIDHPKE = "hpke"
	// CryptoMaterialIDHPKEPQ is the conventional id of the optional
	// post-quantum HPKE public key, in KeyMLKEM768X25519HPKEV1Format only. A
	// consumer that can use MLKEM768-X25519 prefers it to the hpke key; one
	// that can't keeps using the hpke key.
	CryptoMaterialIDHPKEPQ = "hpke-pq"
)

// NonceSize is the required challenge nonce size in bytes.
const NonceSize = 32

// issuedAtSize is the size of challenge.issued_at in bytes, and maxIssuedAt
// the latest time it may hold: the last second of year 9999, which every
// date type and RFC 3339 can express.
const (
	issuedAtSize = 8
	maxIssuedAt  = 253402300799
)

// ErrInvalidInput marks a mistake in the caller's input to Parse or Build: a
// nonce of the wrong length, or a BuildInput that Parse would reject. A
// document that fails to parse, and a quote generator that fails, are not
// marked.
var ErrInvalidInput = errors.New("invalid input")

// rawDocument is the serialized shape of a v3 attestation document. The
// endorsed sections travel base64-encoded: the builder serializes each
// section once and the encoded string carries those exact bytes, so every
// verifier recovers them with a plain base64 decode — no re-serialization, no
// canonicalization, no raw-span extraction (the same envelope discipline as
// DSSE and JWS).
type rawDocument struct {
	Format           string             `json:"format"`
	Challenge        challenge          `json:"challenge"`
	CPUEvidence      rawCPUEvidence     `json:"cpu_evidence"`
	CryptoMaterial   string             `json:"crypto_material"`
	DeviceEvidence   string             `json:"device_evidence"`
	CollateralFormat string             `json:"collateral_format,omitempty"`
	Collateral       []collateral.Entry `json:"collateral"`
}

// Document is a parsed v3 attestation document. Obtain one from Parse, which
// decodes every field and checks the challenge against the caller's nonce;
// its accessors return decoded copies. Methods require a document returned by
// Parse: only ExpectedReportData accepts a nil or zero-value Document.
type Document struct {
	challenge        challenge
	endorsed         endorsedHashes
	evidence         CPUEvidence
	collateral       collateral.Set
	collateralFormat string

	cryptoMaterialBytes []byte
	deviceEvidenceBytes []byte
	cryptoMaterial      *cryptoMaterialSection
	deviceEvidence      *deviceEvidenceSection

	// bound records that bind checked the challenge against the caller's
	// nonce; reportData is the REPORT_DATA it recomputed. A zero-value
	// Document can always be declared outside this package, so bound is what
	// tells a parsed document from one that was never checked.
	bound      bool
	reportData [64]byte
	issuedAt   time.Time
}

// CPUEvidence is a document's decoded hardware evidence.
type CPUEvidence struct {
	// Format selects the platform, e.g. SEVSNPReportV1Format.
	Format string
	// Report is the raw report (SEV-SNP) or quote (TDX).
	Report []byte
}

// Clone returns a deep copy of e.
func (e CPUEvidence) Clone() CPUEvidence {
	return CPUEvidence{Format: e.Format, Report: slices.Clone(e.Report)}
}

// challenge binds the document to a verifier-chosen nonce or to the
// attester's time.
type challenge struct {
	Nonce               string `json:"nonce,omitempty"`
	IssuedAt            string `json:"issued_at,omitempty"`
	ReportData          string `json:"report_data"`
	ReportDataAlgorithm string `json:"report_data_algorithm"`
}

// parse checks the challenge. hasNonce and hasIssuedAt say which of the two
// members the document carries: one that is null or empty is carried.
func (c *challenge) parse(hasNonce, hasIssuedAt bool) error {
	switch c.ReportDataAlgorithm {
	case ReportDataV1Algorithm:
		if hasIssuedAt {
			return fmt.Errorf("challenge.issued_at needs challenge.report_data_algorithm %q", ReportDataV2Algorithm)
		}
		if _, err := canonical.DecodeLowerHex("challenge.nonce", c.Nonce, NonceSize); err != nil {
			return err
		}
	case ReportDataV2Algorithm:
		if hasNonce {
			return fmt.Errorf("challenge.report_data_algorithm %q takes no challenge.nonce", ReportDataV2Algorithm)
		}
		if err := c.parseIssuedAt(); err != nil {
			return err
		}
	case ReportDataV3Algorithm:
		if _, err := canonical.DecodeLowerHex("challenge.nonce", c.Nonce, NonceSize); err != nil {
			return err
		}
		if err := c.parseIssuedAt(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported challenge.report_data_algorithm %q", c.ReportDataAlgorithm)
	}
	if _, err := canonical.DecodeLowerHex("challenge.report_data", c.ReportData, 64); err != nil {
		return err
	}
	return nil
}

// parseIssuedAt checks challenge.issued_at.
func (c *challenge) parseIssuedAt() error {
	issuedAt, err := canonical.DecodeLowerHex("challenge.issued_at", c.IssuedAt, issuedAtSize)
	if err != nil {
		return err
	}
	if binary.BigEndian.Uint64(issuedAt) > maxIssuedAt {
		return fmt.Errorf("challenge.issued_at is out of range")
	}
	return nil
}

// issuedAt returns the time challenge.issued_at holds, which parse checked.
func (c *challenge) issuedAt() time.Time {
	issuedAt, _ := hex.DecodeString(c.IssuedAt)
	return time.Unix(int64(binary.BigEndian.Uint64(issuedAt)), 0).UTC()
}

// rawCPUEvidence is the hardware quote and the endorsed-section hashes it binds.
type rawCPUEvidence struct {
	Format       string         `json:"format"`
	ReportBase64 string         `json:"report_base64"`
	Endorsed     endorsedHashes `json:"endorsed"`
}

// parse checks the CPU evidence and returns its decoded report.
func (c *rawCPUEvidence) parse() ([]byte, error) {
	if _, err := canonical.DecodeLowerHex("cpu_evidence.endorsed.crypto_material_hash", c.Endorsed.CryptoMaterialHash, 32); err != nil {
		return nil, err
	}
	if _, err := canonical.DecodeLowerHex("cpu_evidence.endorsed.device_evidence_hash", c.Endorsed.DeviceEvidenceHash, 32); err != nil {
		return nil, err
	}
	if c.Format == "" || c.ReportBase64 == "" {
		return nil, fmt.Errorf("cpu_evidence is incomplete")
	}
	return canonical.DecodeBase64("cpu_evidence.report_base64", c.ReportBase64)
}

// endorsedHashes are the SHA-256 hashes of the two endorsed sections,
// bound into the quote's REPORT_DATA.
type endorsedHashes struct {
	CryptoMaterialHash string `json:"crypto_material_hash"`
	DeviceEvidenceHash string `json:"device_evidence_hash"`
}

// cryptoMaterialSection is the endorsed crypto_material section envelope.
type cryptoMaterialSection struct {
	Format string               `json:"format"`
	Items  []CryptoMaterialItem `json:"items"`
}

// CryptoMaterialItem is one endorsed key: the item format URI fully
// determines how Data (lowercase hex) is interpreted.
type CryptoMaterialItem struct {
	ID     string `json:"id"`
	Format string `json:"format"`
	Data   string `json:"data"`
}

func parseCryptoMaterial(encoded string) (*cryptoMaterialSection, []byte, error) {
	if encoded == "" {
		return nil, nil, fmt.Errorf("crypto_material section is missing")
	}
	cryptoBytes, err := canonical.DecodeBase64("crypto_material", encoded)
	if err != nil {
		return nil, nil, err
	}

	var cm cryptoMaterialSection
	if err := json.Unmarshal(cryptoBytes, &cm, json.RejectUnknownMembers(true)); err != nil {
		return nil, nil, fmt.Errorf("parsing crypto_material: %w", err)
	}
	if cm.Format != CryptoMaterialV1Format {
		return nil, nil, fmt.Errorf("unsupported crypto_material section format %q", cm.Format)
	}
	if cm.Items == nil {
		return nil, nil, fmt.Errorf("crypto_material.items is missing")
	}
	seen := make(map[string]bool, len(cm.Items))
	for _, item := range cm.Items {
		if item.ID == "" || item.Format == "" {
			return nil, nil, fmt.Errorf("crypto_material item is incomplete")
		}
		if seen[item.ID] {
			return nil, nil, fmt.Errorf("duplicate crypto_material item id %q", item.ID)
		}
		seen[item.ID] = true
		if size, known := keyFormatSizes[item.Format]; known {
			// A known key format has an exact size; reject short, empty,
			// or odd-length material before callers trust it.
			if _, err := canonical.DecodeLowerHex(fmt.Sprintf("crypto_material item %q data", item.ID), item.Data, size); err != nil {
				return nil, nil, err
			}
		} else {
			// Unknown formats still must carry non-empty, decodable
			// lowercase hex: the character class alone would admit
			// odd-length strings that no hex decoder accepts.
			if item.Data == "" {
				return nil, nil, fmt.Errorf("crypto_material item %q data is empty", item.ID)
			}
			if !canonical.IsLowerHex(item.Data) || len(item.Data)%2 != 0 {
				return nil, nil, fmt.Errorf("crypto_material item %q data is not lowercase hex", item.ID)
			}
		}
	}

	return &cm, cryptoBytes, nil
}

// deviceEvidenceSection is the endorsed device_evidence section envelope.
// Empty device evidence is Items: [] — the section is always present.
type deviceEvidenceSection struct {
	Format string               `json:"format"`
	Items  []DeviceEvidenceItem `json:"items"`
}

// DeviceEvidenceItem is one device's evidence; the item format URI versions
// the Evidence payload.
type DeviceEvidenceItem struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Vendor   string         `json:"vendor"`
	Format   string         `json:"format"`
	Evidence jsontext.Value `json:"evidence"`
}

func parseDeviceEvidence(encoded string) (*deviceEvidenceSection, []byte, error) {
	if encoded == "" {
		return nil, nil, fmt.Errorf("device_evidence section is missing")
	}
	deviceBytes, err := canonical.DecodeBase64("device_evidence", encoded)
	if err != nil {
		return nil, nil, err
	}

	var de deviceEvidenceSection
	if err := json.Unmarshal(deviceBytes, &de, json.RejectUnknownMembers(true)); err != nil {
		return nil, nil, fmt.Errorf("parsing device_evidence: %w", err)
	}
	if de.Format != DeviceEvidenceV1Format {
		return nil, nil, fmt.Errorf("unsupported device_evidence section format %q", de.Format)
	}
	if de.Items == nil {
		return nil, nil, fmt.Errorf("device_evidence.items is missing")
	}
	seen := make(map[string]bool, len(de.Items))
	for _, item := range de.Items {
		if item.ID == "" {
			return nil, nil, fmt.Errorf("device_evidence item has no id")
		}
		if seen[item.ID] {
			return nil, nil, fmt.Errorf("duplicate device_evidence item id %q", item.ID)
		}
		seen[item.ID] = true
	}

	return &de, deviceBytes, nil
}

// ComputeReportData derives the 64-byte REPORT_DATA per the
// https://tinfoil.sh/report-data/v1 algorithm: SHA-256 over the algorithm
// URI (domain-separation label) followed by the three fixed-length 32-byte
// inputs in order.
func ComputeReportData(nonce, cryptoMaterialHash, deviceEvidenceHash []byte) ([64]byte, error) {
	return computeReportData(ReportDataV1Algorithm, nonce, cryptoMaterialHash, deviceEvidenceHash)
}

func computeReportData(algorithm string, nonce, cryptoMaterialHash, deviceEvidenceHash []byte) ([64]byte, error) {
	var out [64]byte
	if len(nonce) != 32 || len(cryptoMaterialHash) != 32 || len(deviceEvidenceHash) != 32 {
		return out, fmt.Errorf("report data inputs must be 32 bytes each (got %d, %d, %d)",
			len(nonce), len(cryptoMaterialHash), len(deviceEvidenceHash))
	}
	h := sha256.New()
	h.Write([]byte(algorithm))
	h.Write(nonce)
	h.Write(cryptoMaterialHash)
	h.Write(deviceEvidenceHash)
	copy(out[:32], h.Sum(nil))
	return out, nil
}

// TimestampNonce returns issuedAt as the 32 bytes that take the nonce's
// place: Unix seconds, big-endian, zero-padded on the left.
func TimestampNonce(issuedAt time.Time) []byte {
	nonce := make([]byte, NonceSize)
	binary.BigEndian.PutUint64(nonce[NonceSize-issuedAtSize:], uint64(issuedAt.Unix()))
	return nonce
}

// InternalNonce returns the 32 bytes that take the nonce's place in an internal
// document, in REPORT_DATA and as the nonce device evidence is collected
// under: SHA-256 over ReportDataV3Algorithm, issuedAt as 8 bytes of
// big-endian Unix seconds, and nonce, the NonceSize bytes the document
// carries.
func InternalNonce(issuedAt time.Time, nonce []byte) []byte {
	seconds := TimestampNonce(issuedAt)[NonceSize-issuedAtSize:]
	h := sha256.New()
	h.Write([]byte(ReportDataV3Algorithm))
	h.Write(seconds)
	h.Write(nonce)
	return h.Sum(nil)
}

// RandomNonce generates a cryptographically random 32-byte challenge nonce.
func RandomNonce() ([]byte, error) {
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generating nonce: %w", err)
	}
	return nonce, nil
}

// Parse strictly parses a v3 document and checks its challenge bindings
// against expectedNonce, the nonce the caller sent: nonce equality,
// endorsed-section hash recomputation, and REPORT_DATA recomputation. The
// returned document carries the REPORT_DATA its CPU quote must bind, from
// ExpectedReportData.
//
// Parsing is strict: unknown members reject (case-sensitively), duplicate
// member names reject everywhere, hex must be lowercase, base64 canonical,
// and item ids unique. A parsed document is not authenticated: nothing in it
// is trusted until the quote proves the hardware bound that REPORT_DATA.
func Parse(docBytes, expectedNonce []byte) (*Document, error) {
	if len(expectedNonce) != NonceSize {
		return nil, fmt.Errorf("%w: expected nonce must be %d bytes, got %d", ErrInvalidInput, NonceSize, len(expectedNonce))
	}
	doc, err := decode(docBytes)
	if err != nil {
		return nil, err
	}
	if doc.challenge.ReportDataAlgorithm == ReportDataV3Algorithm {
		return nil, fmt.Errorf("an internal document is not a nonce document")
	}
	if doc.challenge.IssuedAt != "" {
		return nil, fmt.Errorf("a timestamped document answers no nonce")
	}
	if err := doc.bind(expectedNonce); err != nil {
		return nil, err
	}
	return doc, nil
}

// ParseTimestamped is Parse for a timestamped document. It does not judge
// whether the time, which IssuedAt returns, is recent enough.
func ParseTimestamped(docBytes []byte) (*Document, error) {
	doc, err := decode(docBytes)
	if err != nil {
		return nil, err
	}
	if doc.challenge.IssuedAt == "" {
		return nil, fmt.Errorf("document carries no challenge.issued_at")
	}
	if doc.challenge.ReportDataAlgorithm == ReportDataV3Algorithm {
		return nil, fmt.Errorf("an internal document is not a timestamped document")
	}
	doc.issuedAt = doc.challenge.issuedAt()
	if err := doc.bind(TimestampNonce(doc.issuedAt)); err != nil {
		return nil, err
	}
	return doc, nil
}

// ParseInternal is Parse for an internal document, which binds the time it was
// issued as well as expectedNonce. It does not judge whether the time, which
// IssuedAt returns, is recent enough.
func ParseInternal(docBytes, expectedNonce []byte) (*Document, error) {
	if len(expectedNonce) != NonceSize {
		return nil, fmt.Errorf("%w: expected nonce must be %d bytes, got %d", ErrInvalidInput, NonceSize, len(expectedNonce))
	}
	doc, err := decode(docBytes)
	if err != nil {
		return nil, err
	}
	if doc.challenge.ReportDataAlgorithm != ReportDataV3Algorithm {
		return nil, fmt.Errorf("document is not internal: challenge.report_data_algorithm is %q", doc.challenge.ReportDataAlgorithm)
	}
	if doc.challenge.Nonce != hex.EncodeToString(expectedNonce) {
		return nil, fmt.Errorf("challenge nonce does not match the expected nonce")
	}
	doc.issuedAt = doc.challenge.issuedAt()
	if err := doc.bind(InternalNonce(doc.issuedAt, expectedNonce)); err != nil {
		return nil, err
	}
	return doc, nil
}

// IssuedAt returns the time a document from ParseTimestamped or ParseInternal
// carries.
func (d *Document) IssuedAt() (issuedAt time.Time, ok bool) {
	if d == nil || !d.bound || d.challenge.IssuedAt == "" {
		return time.Time{}, false
	}
	return d.issuedAt, true
}

// decode applies the structural rules alone and decodes every field once:
// the endorsed sections are retained as raw bytes for hashing, and the
// collateral is decoded by collateral.Decode.
func decode(docBytes []byte) (*Document, error) {
	var raw rawDocument
	if err := json.Unmarshal(docBytes, &raw, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("parsing attestation document: %w", err)
	}

	if raw.Format != AttestationV3Format {
		return nil, fmt.Errorf("unsupported document format %q", raw.Format)
	}

	var carried struct {
		Challenge map[string]jsontext.Value `json:"challenge"`
	}
	if err := json.Unmarshal(docBytes, &carried); err != nil {
		return nil, fmt.Errorf("parsing attestation document: %w", err)
	}
	_, hasNonce := carried.Challenge["nonce"]
	_, hasIssuedAt := carried.Challenge["issued_at"]
	if err := raw.Challenge.parse(hasNonce, hasIssuedAt); err != nil {
		return nil, err
	}

	report, err := raw.CPUEvidence.parse()
	if err != nil {
		return nil, err
	}

	cm, cryptoBytes, err := parseCryptoMaterial(raw.CryptoMaterial)
	if err != nil {
		return nil, err
	}

	de, deviceBytes, err := parseDeviceEvidence(raw.DeviceEvidence)
	if err != nil {
		return nil, err
	}

	set, err := decodeCollateral(raw.CollateralFormat, raw.Collateral)
	if err != nil {
		return nil, err
	}

	return &Document{
		challenge:           raw.Challenge,
		endorsed:            raw.CPUEvidence.Endorsed,
		evidence:            CPUEvidence{Format: raw.CPUEvidence.Format, Report: report},
		collateral:          set,
		collateralFormat:    raw.CollateralFormat,
		cryptoMaterialBytes: cryptoBytes,
		deviceEvidenceBytes: deviceBytes,
		cryptoMaterial:      cm,
		deviceEvidence:      de,
	}, nil
}

// CPUEvidence returns a copy of the document's decoded CPU evidence.
func (d *Document) CPUEvidence() CPUEvidence {
	return d.evidence.Clone()
}

// CryptoMaterialItems returns a copy of the parsed crypto_material items.
func (d *Document) CryptoMaterialItems() []CryptoMaterialItem {
	if d.cryptoMaterial == nil {
		return nil
	}
	return slices.Clone(d.cryptoMaterial.Items)
}

// DeviceEvidenceItems returns a deep copy of the parsed device_evidence items.
func (d *Document) DeviceEvidenceItems() []DeviceEvidenceItem {
	if d.deviceEvidence == nil {
		return nil
	}
	items := slices.Clone(d.deviceEvidence.Items)
	for i := range items {
		items[i].Evidence = slices.Clone(items[i].Evidence)
	}
	return items
}

// CryptoMaterialItem returns a copy of the crypto_material item with the given id.
func (d *Document) CryptoMaterialItem(id string) (*CryptoMaterialItem, bool) {
	if d.cryptoMaterial == nil {
		return nil, false
	}
	for _, item := range d.cryptoMaterial.Items {
		if item.ID == id {
			return &item, true
		}
	}
	return nil, false
}

// CPUEndorsements returns a copy of the endorsement collateral the document's
// CPU evidence format uses, for the reserved collateral.SubjectCPU subject, as
// Parse decoded it. Collateral the document does not carry is left nil.
func (d *Document) CPUEndorsements() collateral.CPUEndorsements {
	var en collateral.CPUEndorsements
	switch d.evidence.Format {
	case SEVSNPReportV1Format:
		en = collateral.CPUEndorsements{AMDVCEK: d.collateral.CPU.AMDVCEK, AMDCRL: d.collateral.CPU.AMDCRL}
	case TDXQuoteV1Format:
		en = collateral.CPUEndorsements{IntelPCS: d.collateral.CPU.IntelPCS}
	}
	return en.Clone()
}

// SigstoreCode returns the code-provenance reference-values entry. A document
// without one returns an error wrapping collateral.ErrNotFound.
func (d *Document) SigstoreCode() (collateral.SigstoreRef, error) {
	return sigstoreRef(d.collateral.SigstoreCode, collateral.SigstoreCodeV1Format)
}

// SigstorePlatform returns the platform-endorsements reference-values entry.
// A document without one returns an error wrapping collateral.ErrNotFound.
func (d *Document) SigstorePlatform() (collateral.SigstoreRef, error) {
	return sigstoreRef(d.collateral.SigstorePlatform, collateral.SigstorePlatformV1Format)
}

func sigstoreRef(ref *collateral.SigstoreRef, format string) (collateral.SigstoreRef, error) {
	if ref == nil {
		return collateral.SigstoreRef{}, fmt.Errorf("%w: document carries no %s reference-values entry", collateral.ErrNotFound, format)
	}
	return ref.Clone(), nil
}

// Freshness returns the freshness witness with the given collateral ID, such
// as collateral.FreshnessIDCode. A document without it returns an error
// wrapping collateral.ErrNotFound.
func (d *Document) Freshness(id string) (collateral.Freshness, error) {
	f, ok := d.collateral.Freshness[id]
	if !ok {
		return collateral.Freshness{}, fmt.Errorf("%w: document carries no %s reference-values entry %q", collateral.ErrNotFound, collateral.SigstoreFreshnessV1Format, id)
	}
	return f.Clone(), nil
}

// ExpectedReportData is the REPORT_DATA the document's CPU quote must bind,
// recomputed by Parse from the caller's nonce and the endorsed sections. ok
// is false for a nil document or one that did not come from Parse, whose
// zero REPORT_DATA must never be compared against a quote.
func (d *Document) ExpectedReportData() (reportData [64]byte, ok bool) {
	if d == nil || !d.bound {
		return reportData, false
	}
	return d.reportData, true
}

// bind checks the challenge bindings of a decoded document against the
// caller's nonce and records the recomputed REPORT_DATA.
func (d *Document) bind(expectedNonce []byte) error {
	if d.challenge.IssuedAt == "" && d.challenge.Nonce != hex.EncodeToString(expectedNonce) {
		return fmt.Errorf("challenge nonce does not match the expected nonce")
	}

	cryptoHash := sha256.Sum256(d.cryptoMaterialBytes)
	deviceHash := sha256.Sum256(d.deviceEvidenceBytes)
	if hex.EncodeToString(cryptoHash[:]) != d.endorsed.CryptoMaterialHash {
		return fmt.Errorf("crypto_material hash does not match cpu_evidence.endorsed.crypto_material_hash")
	}
	if hex.EncodeToString(deviceHash[:]) != d.endorsed.DeviceEvidenceHash {
		return fmt.Errorf("device_evidence hash does not match cpu_evidence.endorsed.device_evidence_hash")
	}

	reportData, err := computeReportData(d.challenge.ReportDataAlgorithm, expectedNonce, cryptoHash[:], deviceHash[:])
	if err != nil {
		return err
	}
	if hex.EncodeToString(reportData[:]) != d.challenge.ReportData {
		return fmt.Errorf("challenge report_data does not match the recomputed value")
	}
	d.reportData = reportData
	d.bound = true
	return nil
}
