package collateral

import (
	"fmt"
	"slices"

	"github.com/tinfoilsh/tinfoil-go/internal/canonical"
)

// TinfoilTDXQuote is decoded tinfoil-tdx-quote collateral: a second signature
// over the body of the document's TDX quote, with the endorsement of the key
// that made it.
type TinfoilTDXQuote struct {
	Signature []byte
	// EndorsementStatement is signed as these exact bytes.
	EndorsementStatement []byte
	EndorsementSignature []byte
}

// Clone returns a deep copy of q, or nil for a nil q.
func (q *TinfoilTDXQuote) Clone() *TinfoilTDXQuote {
	if q == nil {
		return nil
	}
	return &TinfoilTDXQuote{
		Signature:            slices.Clone(q.Signature),
		EndorsementStatement: slices.Clone(q.EndorsementStatement),
		EndorsementSignature: slices.Clone(q.EndorsementSignature),
	}
}

// TinfoilTDXRevocations is decoded tinfoil-tdx-revocations collateral: the
// signed list of quoting keys whose endorsement was withdrawn.
type TinfoilTDXRevocations struct {
	// List is signed as these exact bytes.
	List      []byte
	Signature []byte
}

// Clone returns a deep copy of r, or nil for a nil r.
func (r *TinfoilTDXRevocations) Clone() *TinfoilTDXRevocations {
	if r == nil {
		return nil
	}
	return &TinfoilTDXRevocations{List: slices.Clone(r.List), Signature: slices.Clone(r.Signature)}
}

// tinfoilTDXQuoteData is the data of a TinfoilTDXQuoteV1Format entry.
type tinfoilTDXQuoteData struct {
	SignatureBase64 string `json:"signature_base64"`
	Endorsement     struct {
		StatementBase64 string `json:"statement_base64"`
		SignatureBase64 string `json:"signature_base64"`
	} `json:"endorsement"`
}

// tinfoilTDXRevocationsData is the data of a TinfoilTDXRevocationsV1Format entry.
type tinfoilTDXRevocationsData struct {
	ListBase64      string `json:"list_base64"`
	SignatureBase64 string `json:"signature_base64"`
}

func decodeTinfoilTDXQuote(entry *Entry) (*TinfoilTDXQuote, error) {
	var data tinfoilTDXQuoteData
	if err := unmarshalData(entry, "tinfoil-tdx-quote", &data); err != nil {
		return nil, err
	}
	var quote TinfoilTDXQuote
	for _, field := range []struct {
		name, value string
		decoded     *[]byte
	}{
		{"signature_base64", data.SignatureBase64, &quote.Signature},
		{"endorsement.statement_base64", data.Endorsement.StatementBase64, &quote.EndorsementStatement},
		{"endorsement.signature_base64", data.Endorsement.SignatureBase64, &quote.EndorsementSignature},
	} {
		decoded, err := canonical.DecodeBase64(field.name, field.value)
		if err != nil {
			return nil, fmt.Errorf("tinfoil-tdx-quote collateral entry %q: %w", entry.ID, err)
		}
		*field.decoded = decoded
	}
	return &quote, nil
}

func decodeTinfoilTDXRevocations(entry *Entry) (*TinfoilTDXRevocations, error) {
	var data tinfoilTDXRevocationsData
	if err := unmarshalData(entry, "tinfoil-tdx-revocations", &data); err != nil {
		return nil, err
	}
	list, err := canonical.DecodeBase64("list_base64", data.ListBase64)
	if err != nil {
		return nil, fmt.Errorf("tinfoil-tdx-revocations collateral entry %q: %w", entry.ID, err)
	}
	signature, err := canonical.DecodeBase64("signature_base64", data.SignatureBase64)
	if err != nil {
		return nil, fmt.Errorf("tinfoil-tdx-revocations collateral entry %q: %w", entry.ID, err)
	}
	return &TinfoilTDXRevocations{List: list, Signature: signature}, nil
}
