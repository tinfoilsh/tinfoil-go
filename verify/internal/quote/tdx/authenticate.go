// Package tdx authenticates Intel TDX quotes against the pinned Intel SGX
// root, replaying the document's own captured PCS collateral, and assembles
// complete go-tdx-guest validation options from an endorsed policy.
package tdx

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	tdxverify "github.com/google/go-tdx-guest/verify"
	tdxtrust "github.com/google/go-tdx-guest/verify/trust"

	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
	crlext "github.com/tinfoilsh/tinfoil-go/verify/internal/crl"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/validity"
	"github.com/tinfoilsh/tinfoil-go/verify/measurement"
)

// Quote is a signature-verified TDX quote, not yet compared against any
// expected value.
type Quote struct {
	identity string
	// Measurement is the authenticated MRTD and four RTMRs.
	Measurement measurement.TDX
	ExpiresAt   time.Time
	// tcbEvaluationDataNumber is the minimum tcbEvaluationDataNumber
	// observed in the verified Intel collateral.
	tcbEvaluationDataNumber int
	tinfoilQuoted           bool

	quote *tdxpb.QuoteV4
}

// TinfoilQuoted reports whether a Tinfoil quote of the same body was verified.
func (q *Quote) TinfoilQuoted() bool { return q.tinfoilQuoted }

// Identity is the authenticated machines-map lookup key (PPID, lowercase hex).
func (q *Quote) Identity() string { return q.identity }

// PlatformMeasurements reads the authenticated evidence, independently of the
// caller-visible Measurement summary.
func (q *Quote) PlatformMeasurements() (mrtd, rtmr0 string) {
	body := q.quote.GetTdQuoteBody()
	return hex.EncodeToString(body.GetMrTd()), hex.EncodeToString(body.GetRtmrs()[0])
}

// Evidence is a TDX quote with the Intel PCS responses captured to
// authenticate it.
type Evidence struct {
	// Quote is the raw TDX quote.
	Quote []byte
	// PCS holds the captured Intel PCS responses, replayed instead of fetched.
	PCS []collateral.PCSResponse
	// TinfoilQuote is verified when present, and then needs TinfoilRevocations.
	TinfoilQuote       *collateral.TinfoilTDXQuote
	TinfoilRevocations *collateral.TinfoilTDXRevocations
}

// Authenticate verifies the quote's signature chain up to the pinned Intel
// SGX root, replaying the captured PCS collateral — no network fetches. The
// replayed CRL windows and the library's certificate and collateral validity
// checks are all appraised at now, which the caller samples once for the
// whole verification. Callers must assemble a policy and validate before
// trusting the platform.
func Authenticate(ev Evidence, now time.Time, opts *Options) (result *Quote, err error) {
	// The library substitutes its own clock for a zero instant.
	if now.IsZero() {
		return nil, fmt.Errorf("verification time is required")
	}
	roots, err := opts.roots()
	if err != nil {
		return nil, err
	}
	var parsed any
	if err := recoverPanic(func() (err error) {
		parsed, err = tdxabi.QuoteToProto(ev.Quote)
		return err
	}); err != nil {
		return nil, fmt.Errorf("parsing TDX quote: %w", err)
	}
	quote, ok := parsed.(*tdxpb.QuoteV4)
	if !ok {
		return nil, fmt.Errorf("unsupported TDX quote version (want v4)")
	}
	// The library parses but never constrains these: header bytes 8-11 are
	// reserved in quote v4 (exposed as QeSvn/PceSvn), and bytes past the
	// signed data are kept as ExtraBytes. Reserved bytes must be zero;
	// trailing bytes may only be the zero padding of the fixed-size buffer
	// the quote was read from — anything non-zero is unsigned content.
	header := quote.GetHeader()
	if !bytes.Equal(header.GetQeSvn(), []byte{0, 0}) || !bytes.Equal(header.GetPceSvn(), []byte{0, 0}) {
		return nil, fmt.Errorf("TDX quote header carries non-zero reserved bytes")
	}
	for _, b := range quote.GetExtraBytes() {
		if b != 0 {
			return nil, fmt.Errorf("TDX quote carries non-zero bytes after the signed data")
		}
	}

	// The recorder observes the tcbEvaluationDataNumber of the collateral
	// actually used, so the policy floor is enforced on verified bytes.
	inner, err := newPCSReplayGetter(ev.PCS, now)
	if err != nil {
		return nil, err
	}
	recorder := &tcbEvaluationRecorder{inner: inner}

	// All options explicit: collateral replayed from the document, chain
	// pinned to the configured Intel root, revocation checking on, validity
	// evaluated at the caller's instant.
	verifyOpts := &tdxverify.Options{
		Getter:           recorder,
		TrustedRoots:     roots,
		GetCollateral:    true,
		CheckRevocations: true,
		Now:              now,
	}
	if err := recoverPanic(func() error { return tdxverify.TdxQuote(parsed, verifyOpts) }); err != nil {
		return nil, fmt.Errorf("verifying TDX quote: %w", err)
	}
	if err := recorder.checkIssueDates(now); err != nil {
		return nil, err
	}
	rootPEM := sgxRootCACertPEM
	if opts != nil && opts.overrides.root() != nil {
		rootPEM = opts.overrides.root()
	}
	chain := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetPckCertificateChainData()
	certExpiresAt, err := certificateChainExpiry(rootPEM, chain.GetPckCertChain())
	if err != nil {
		return nil, err
	}

	identity, err := Identity(quote)
	if err != nil {
		return nil, err
	}
	tcbEvaluationDataNumber, err := recorder.minimum()
	if err != nil {
		return nil, err
	}

	body := quote.GetTdQuoteBody()
	mrtd, rtmrs := body.GetMrTd(), body.GetRtmrs()
	if len(rtmrs) != 4 {
		return nil, fmt.Errorf("TDX quote carries %d RTMRs, want 4", len(rtmrs))
	}
	// Converting a short slice to a Register panics, so check every length.
	const size = measurement.RegisterSize
	if len(mrtd) != size || len(rtmrs[0]) != size || len(rtmrs[1]) != size || len(rtmrs[2]) != size || len(rtmrs[3]) != size {
		return nil, fmt.Errorf("TDX quote measurement registers must each be %d bytes", size)
	}
	expiresAt := validity.Earliest(certExpiresAt, inner.expiresAt, recorder.expiresAt)
	tinfoilQuoted := false
	if ev.TinfoilQuote != nil {
		root, err := embeddedTinfoilRoot()
		if err != nil {
			return nil, err
		}
		signedBody, err := tdxabi.TdQuoteBodyToAbiBytes(body)
		if err != nil {
			return nil, fmt.Errorf("encoding TDX quote body: %w", err)
		}
		tinfoilExpiresAt, err := verifyTinfoilQuote(root, signedBody, identity, ev.TinfoilQuote, ev.TinfoilRevocations, now)
		if err != nil {
			return nil, fmt.Errorf("verifying Tinfoil quote: %w", err)
		}
		expiresAt = validity.Earliest(expiresAt, tinfoilExpiresAt)
		tinfoilQuoted = true
	}
	return &Quote{
		identity: identity,
		Measurement: measurement.TDX{
			MRTD:  measurement.Register(mrtd),
			RTMR0: measurement.Register(rtmrs[0]),
			RTMR1: measurement.Register(rtmrs[1]),
			RTMR2: measurement.Register(rtmrs[2]),
			RTMR3: measurement.Register(rtmrs[3]),
		},
		tcbEvaluationDataNumber: tcbEvaluationDataNumber,
		tinfoilQuoted:           tinfoilQuoted,
		ExpiresAt:               expiresAt,
		quote:                   quote,
	}, nil
}

// recoverPanic runs a go-tdx-guest call on unauthenticated bytes and reports
// a panic as an error. The library decodes the quote at fixed offsets without
// checking all of its length fields, and panics on some short or
// inconsistent quotes.
func recoverPanic(f func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("go-tdx-guest panicked: %v", r)
		}
	}()
	return f()
}

// pcsCollateralKey canonicalizes an Intel PCS URL for replay lookup: the
// tcbEvaluationDataNumber query parameter selects which collateral edition
// Intel serves, so a capture made at a specific number must still answer the
// library's parameterless request for the same resource.
func pcsCollateralKey(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parsing PCS URL %q: %w", rawURL, err)
	}
	q := u.Query()
	q.Del("tcbEvaluationDataNumber")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type pcsReplayGetter struct {
	responses map[string]*collateral.PCSResponse
	now       time.Time
	expiresAt time.Time
}

func newPCSReplayGetter(responses []collateral.PCSResponse, now time.Time) (*pcsReplayGetter, error) {
	m := make(map[string]*collateral.PCSResponse, len(responses))
	for i := range responses {
		key, err := pcsCollateralKey(responses[i].URL)
		if err != nil {
			return nil, err
		}
		m[strings.ToLower(key)] = &responses[i]
	}
	return &pcsReplayGetter{responses: m, now: now}, nil
}

func (g *pcsReplayGetter) Get(requestURL string) (map[string][]string, []byte, error) {
	key, err := pcsCollateralKey(requestURL)
	if err != nil {
		return nil, nil, err
	}
	key = strings.ToLower(key)
	resp, ok := g.responses[key]
	if !ok {
		return nil, nil, fmt.Errorf("intel-pcs collateral has no captured response for %s", requestURL)
	}
	// Copied so each request gets a private buffer: the library and the CRL
	// parser keep references into it, and the caller owns the original.
	body := slices.Clone(resp.Body)
	// The library checks CRL NextUpdate but not ThisUpdate, so a
	// future-dated capture would otherwise pass. Intel also serves a root-CA
	// CRL from a .der URL that does not identify the body as a CRL.
	crl, crlErr := x509.ParseRevocationList(body)
	if crlErr == nil {
		if err := crlext.CheckExtensions(crl); err != nil {
			return nil, nil, fmt.Errorf("captured CRL for %s: %w", requestURL, err)
		}
		if g.now.Before(crl.ThisUpdate) || g.now.After(crl.NextUpdate) {
			return nil, nil, fmt.Errorf("captured CRL for %s is outside its validity window", requestURL)
		}
		g.expiresAt = validity.Earliest(g.expiresAt, crl.NextUpdate)
	} else if strings.Contains(key, "crl") {
		return nil, nil, fmt.Errorf("parsing captured CRL for %s: %w", requestURL, crlErr)
	}
	if err := checkSignedCollateralBody(requestURL, body); err != nil {
		return nil, nil, err
	}
	// Header keys are matched verbatim by go-tdx-guest (canonical MIME form),
	// so normalize whatever casing the capture used.
	headers := make(map[string][]string, len(resp.Headers))
	for k, v := range resp.Headers {
		headers[textproto.CanonicalMIMEHeaderKey(k)] = v
	}
	return headers, body, nil
}

// checkSignedCollateralBody requires a TCB Info or QE Identity response to
// have exactly the shape that Intel's PCS serves:
// {"<signed member>": ..., "signature": ...}. Captured bodies come from the
// document, so nothing outside the signed member reaches the library.
func checkSignedCollateralBody(requestURL string, body []byte) error {
	u, err := url.Parse(requestURL)
	if err != nil {
		return fmt.Errorf("parsing PCS URL %q: %w", requestURL, err)
	}
	var signed string
	switch {
	case strings.HasSuffix(u.Path, "/tcb"):
		signed = "tcbInfo"
	case strings.HasSuffix(u.Path, "/qe/identity"):
		signed = "enclaveIdentity"
	default:
		return nil
	}
	// json/v2 rejects duplicate names and matches map keys exactly.
	var members map[string]jsontext.Value
	if err := json.Unmarshal(body, &members); err != nil {
		return fmt.Errorf("parsing captured %s response for %s: %w", signed, requestURL, err)
	}
	_, hasSigned := members[signed]
	_, hasSignature := members["signature"]
	if len(members) != 2 || !hasSigned || !hasSignature {
		return fmt.Errorf("captured %s response for %s must contain exactly the %q and \"signature\" members", signed, requestURL, signed)
	}
	return nil
}

const (
	pckCRLIssuerChainHeader     = "Sgx-Pck-Crl-Issuer-Chain"
	tcbInfoIssuerChainHeader    = "Tcb-Info-Issuer-Chain"
	qeIdentityIssuerChainHeader = "Sgx-Enclave-Identity-Issuer-Chain"
)

// tcbEvaluationRecorder observes the evaluation numbers and validity windows
// of the collateral that quote verification consumes.
type tcbEvaluationRecorder struct {
	inner              tdxtrust.HTTPSGetter
	tcbInfo            *int
	qeIdentity         *int
	tcbInfoIssuedAt    *time.Time
	qeIdentityIssuedAt *time.Time
	expiresAt          time.Time
}

func (r *tcbEvaluationRecorder) Get(requestURL string) (map[string][]string, []byte, error) {
	headers, body, err := r.inner.Get(requestURL)
	if err != nil {
		return nil, nil, err
	}

	// Parse failures below are ignored on purpose: these bytes are
	// authenticated and interpreted by the verification library, and this
	// wrapper only observes their evaluation numbers and issue dates. A response
	// that never parses leaves nil pointers, which fail appraisal after verification.
	u, parseErr := url.Parse(requestURL)
	if parseErr != nil {
		return headers, body, nil
	}
	var issuerChainHeader string
	switch {
	case strings.HasSuffix(u.Path, "/tcb"):
		issuerChainHeader = tcbInfoIssuerChainHeader
		var resp struct {
			TcbInfo struct {
				TcbEvaluationDataNumber *int       `json:"tcbEvaluationDataNumber"`
				IssueDate               *time.Time `json:"issueDate"`
				NextUpdate              time.Time  `json:"nextUpdate"`
			} `json:"tcbInfo"`
		}
		if json.Unmarshal(body, &resp) == nil && resp.TcbInfo.TcbEvaluationDataNumber != nil {
			r.tcbInfo = resp.TcbInfo.TcbEvaluationDataNumber
			r.tcbInfoIssuedAt = resp.TcbInfo.IssueDate
			r.expiresAt = validity.Earliest(r.expiresAt, resp.TcbInfo.NextUpdate)
		}
	case strings.HasSuffix(u.Path, "/qe/identity"):
		issuerChainHeader = qeIdentityIssuerChainHeader
		var resp struct {
			EnclaveIdentity struct {
				TcbEvaluationDataNumber *int       `json:"tcbEvaluationDataNumber"`
				IssueDate               *time.Time `json:"issueDate"`
				NextUpdate              time.Time  `json:"nextUpdate"`
			} `json:"enclaveIdentity"`
		}
		if json.Unmarshal(body, &resp) == nil && resp.EnclaveIdentity.TcbEvaluationDataNumber != nil {
			r.qeIdentity = resp.EnclaveIdentity.TcbEvaluationDataNumber
			r.qeIdentityIssuedAt = resp.EnclaveIdentity.IssueDate
			r.expiresAt = validity.Earliest(r.expiresAt, resp.EnclaveIdentity.NextUpdate)
		}
	case strings.HasSuffix(u.Path, "/pckcrl"):
		issuerChainHeader = pckCRLIssuerChainHeader
	}
	if chain := headers[issuerChainHeader]; issuerChainHeader != "" && len(chain) == 1 {
		decoded, err := url.QueryUnescape(chain[0])
		if err != nil {
			return nil, nil, err
		}
		expiresAt, err := certificateChainExpiry([]byte(decoded))
		if err != nil {
			return nil, nil, err
		}
		r.expiresAt = validity.Earliest(r.expiresAt, expiresAt)
	}
	return headers, body, nil
}

func certificateChainExpiry(chains ...[]byte) (time.Time, error) {
	var expiresAt time.Time
	for _, chain := range chains {
		chain = bytes.TrimSuffix(chain, []byte{0})
		for len(bytes.TrimSpace(chain)) != 0 {
			block, rest := pem.Decode(chain)
			if block == nil || block.Type != "CERTIFICATE" {
				return time.Time{}, fmt.Errorf("certificate chain is not PEM")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return time.Time{}, err
			}
			expiresAt = validity.Earliest(expiresAt, cert.NotAfter)
			chain = rest
		}
	}
	return expiresAt, nil
}

func (r *tcbEvaluationRecorder) checkIssueDates(now time.Time) error {
	if r.tcbInfoIssuedAt == nil || r.qeIdentityIssuedAt == nil {
		return fmt.Errorf("collateral issueDate was not observed during quote verification")
	}
	// go-tdx-guest checks nextUpdate, but not the start of these validity windows.
	if now.Before(*r.tcbInfoIssuedAt) {
		return fmt.Errorf("TCB Info is not yet valid")
	}
	if now.Before(*r.qeIdentityIssuedAt) {
		return fmt.Errorf("QE Identity is not yet valid")
	}
	return nil
}

// minimum returns the lower of the two observed numbers; both responses must
// have been seen (quote verification always fetches both when it succeeds).
func (r *tcbEvaluationRecorder) minimum() (int, error) {
	if r.tcbInfo == nil || r.qeIdentity == nil {
		return 0, fmt.Errorf("collateral tcbEvaluationDataNumber was not observed during quote verification")
	}
	if *r.qeIdentity < *r.tcbInfo {
		return *r.qeIdentity, nil
	}
	return *r.tcbInfo, nil
}

//go:generate sh -xc "curl -fo sgx_root_ca.pem https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem"

//go:embed sgx_root_ca.pem
var sgxRootCACertPEM []byte

// embeddedIntelRoots parses the embedded Intel SGX root on first use. A
// malformed embedded root surfaces as a verification error rather than a
// panic during package initialization, so it cannot abort a process that
// merely imports this package.
var embeddedIntelRoots = sync.OnceValues(func() (*x509.CertPool, error) {
	return poolFromPEM(sgxRootCACertPEM)
})

func poolFromPEM(rootPEM []byte) (*x509.CertPool, error) {
	block, _ := pem.Decode(rootPEM)
	if block == nil {
		return nil, fmt.Errorf("intel SGX root PEM carried no certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing Intel SGX root certificate: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, nil
}

// Options carries per-authentication overrides. A nil *Options, and the zero
// value, select the production default: the embedded Intel SGX root.
// Overrides are held per verification rather than in process state, so
// concurrent verifications cannot observe each other.
//
// The overrides themselves exist only in the conformance build. A production
// binary has no way to set them, so it cannot be made to trust a supplied
// root.
type Options struct {
	overrides overrides
}

func (o *Options) roots() (*x509.CertPool, error) {
	if o == nil {
		return embeddedIntelRoots()
	}
	rootPEM := o.overrides.root()
	if rootPEM == nil {
		return embeddedIntelRoots()
	}
	return poolFromPEM(rootPEM)
}
