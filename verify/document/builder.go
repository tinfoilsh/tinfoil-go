package document

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"slices"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

// BuildInput is everything a v3 document carries besides its CPU evidence.
type BuildInput struct {
	// Nonce is the verifier's challenge, NonceSize bytes.
	Nonce []byte
	// IssuedAt, when set without Internal, takes the place of Nonce: the
	// document is timestamped.
	IssuedAt time.Time
	// Internal makes the document internal: it binds both Nonce and IssuedAt,
	// which must then both be set.
	Internal bool
	// CryptoMaterial and DeviceEvidence are the endorsed sections, hash-bound
	// into the quote's REPORT_DATA. A nil slice endorses no items.
	CryptoMaterial []CryptoMaterialItem
	DeviceEvidence []DeviceEvidenceItem
	// Collateral lets verifiers authenticate the evidence offline. It is not
	// endorsed: every entry is checked against its own signature chain.
	Collateral []collateral.Entry
	// CollateralFormat selects the verification policy; empty means legacy.
	CollateralFormat string
}

// QuoteGenerator obtains a hardware quote whose REPORT_DATA is reportData,
// returning the evidence format (such as SEVSNPReportV1Format) and the raw
// report or quote.
type QuoteGenerator func(reportData [64]byte) (format string, report []byte, err error)

// Build produces a serialized v3 document for in: it serializes and hashes the
// endorsed sections, derives the REPORT_DATA they bind, has generateQuote sign
// it, and assembles the result.
//
// The input is held to the rules Parse enforces before any quote is generated,
// and Build derives every other field itself, so it never yields a document
// Parse would reject. Invalid input wraps ErrInvalidInput. A failure of
// generateQuote, including evidence of an unknown format or an empty report,
// is not marked: it is returned unchanged. Build keeps no state and is safe
// for concurrent use.
func Build(in BuildInput, generateQuote QuoteGenerator) ([]byte, error) {
	if generateQuote == nil {
		return nil, fmt.Errorf("%w: a quote generator is required", ErrInvalidInput)
	}
	// Copied so a caller reusing its buffer cannot change the nonce between
	// the REPORT_DATA the quote signs and the challenge the document carries.
	nonce := slices.Clone(in.Nonce)
	bound := challenge{Nonce: hex.EncodeToString(nonce), ReportDataAlgorithm: ReportDataV1Algorithm}
	switch {
	case in.Internal:
		if seconds := in.IssuedAt.Unix(); len(nonce) != NonceSize || in.IssuedAt.IsZero() || seconds < 0 || seconds > maxIssuedAt {
			return nil, fmt.Errorf("%w: an internal document takes a %d-byte nonce and a time from 1970 on", ErrInvalidInput, NonceSize)
		}
		issuedAt := TimestampNonce(in.IssuedAt)[NonceSize-issuedAtSize:]
		bound = challenge{Nonce: hex.EncodeToString(nonce), IssuedAt: hex.EncodeToString(issuedAt), ReportDataAlgorithm: ReportDataV3Algorithm}
		nonce = InternalNonce(in.IssuedAt, nonce)
	case !in.IssuedAt.IsZero():
		if seconds := in.IssuedAt.Unix(); len(nonce) != 0 || seconds < 0 || seconds > maxIssuedAt {
			return nil, fmt.Errorf("%w: a timestamped document takes no nonce and a time from 1970 on", ErrInvalidInput)
		}
		nonce = TimestampNonce(in.IssuedAt)
		bound = challenge{IssuedAt: hex.EncodeToString(nonce[NonceSize-issuedAtSize:]), ReportDataAlgorithm: ReportDataV2Algorithm}
	}
	sections, err := endorse(bound.ReportDataAlgorithm, nonce, in.CryptoMaterial, in.DeviceEvidence)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	// Parse decodes every entry of a known role and format; decoding them
	// here rejects one Parse would refuse before it costs a hardware quote.
	if _, err := decodeCollateral(in.CollateralFormat, in.Collateral); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	// Serializing rejects what Decode does not check, such as invalid UTF-8
	// in an entry's ID.
	if _, err := json.Marshal(in.Collateral); err != nil {
		return nil, fmt.Errorf("%w: serializing collateral: %w", ErrInvalidInput, err)
	}
	format, report, err := generateQuote(sections.reportData)
	if err != nil {
		return nil, err
	}
	if format != SEVSNPReportV1Format && format != TDXQuoteV1Format {
		return nil, fmt.Errorf("quote generator returned unsupported evidence format %q", format)
	}
	if len(report) == 0 {
		return nil, fmt.Errorf("quote generator returned an empty report")
	}
	docBytes, err := sections.assemble(bound, format, report, in.Collateral, in.CollateralFormat)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	return docBytes, nil
}

// endorsed holds the serialized endorsed sections and the REPORT_DATA they
// bind for one nonce.
type endorsed struct {
	cryptoMaterial string
	deviceEvidence string
	cryptoHash     [32]byte
	deviceHash     [32]byte
	reportData     [64]byte
}

// endorse serializes each endorsed section once, holds it to Parse's rules,
// and derives the REPORT_DATA the sections bind under algorithm for nonce,
// a verifier's nonce or the bytes of TimestampNonce or InternalNonce.
func endorse(algorithm string, nonce []byte, cryptoMaterial []CryptoMaterialItem, deviceEvidence []DeviceEvidenceItem) (*endorsed, error) {
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("nonce must be %d bytes, got %d", NonceSize, len(nonce))
	}

	cryptoBytes, err := json.Marshal(cryptoMaterialSection{Format: CryptoMaterialV1Format, Items: cryptoMaterial})
	if err != nil {
		return nil, fmt.Errorf("serializing crypto_material: %w", err)
	}
	deviceBytes, err := json.Marshal(deviceEvidenceSection{Format: DeviceEvidenceV1Format, Items: deviceEvidence})
	if err != nil {
		return nil, fmt.Errorf("serializing device_evidence: %w", err)
	}
	e := &endorsed{
		cryptoMaterial: base64.StdEncoding.EncodeToString(cryptoBytes),
		deviceEvidence: base64.StdEncoding.EncodeToString(deviceBytes),
		cryptoHash:     sha256.Sum256(cryptoBytes),
		deviceHash:     sha256.Sum256(deviceBytes),
	}
	if _, _, err := parseCryptoMaterial(e.cryptoMaterial); err != nil {
		return nil, err
	}
	if _, _, err := parseDeviceEvidence(e.deviceEvidence); err != nil {
		return nil, err
	}
	e.reportData, err = computeReportData(algorithm, nonce, e.cryptoHash[:], e.deviceHash[:])
	if err != nil {
		return nil, err
	}
	return e, nil
}

// assemble serializes the complete document.
func (e *endorsed) assemble(bound challenge, format string, report []byte, entries []collateral.Entry, collateralFormat string) ([]byte, error) {
	// Preserve the wire shape accepted by legacy v3 verifiers.
	if collateralFormat == collateral.FormatV2 {
		collateralFormat = ""
	}
	bound.ReportData = hex.EncodeToString(e.reportData[:])
	docBytes, err := json.Marshal(rawDocument{
		Format:    AttestationV3Format,
		Challenge: bound,
		CPUEvidence: rawCPUEvidence{
			Format:       format,
			ReportBase64: base64.StdEncoding.EncodeToString(report),
			Endorsed: endorsedHashes{
				CryptoMaterialHash: hex.EncodeToString(e.cryptoHash[:]),
				DeviceEvidenceHash: hex.EncodeToString(e.deviceHash[:]),
			},
		},
		CryptoMaterial:   e.cryptoMaterial,
		DeviceEvidence:   e.deviceEvidence,
		Collateral:       entries,
		CollateralFormat: collateralFormat,
	})
	if err != nil {
		return nil, fmt.Errorf("serializing attestation document: %w", err)
	}
	return docBytes, nil
}
