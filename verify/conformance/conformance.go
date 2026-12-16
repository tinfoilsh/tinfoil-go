//go:build tinfoil_conformance

// Package conformance is the tinfoil-go v3 conformance adapter: it runs shared
// cross-SDK fixtures against the verifier and reports the result in the
// language-neutral wire contract below. Every SDK implements the same
// Input/Output shapes and exit codes so the suite drives them identically.
//
// The full-verify stage is one Verifier.VerifyV3 call, so the shared fixtures
// appraise exactly the code production runs; the layer on its
// VerificationError names the rejection. The block stages isolate a single layer by calling into
// the document, endorsement and quote packages the verifier uses.
//
// Synthetic roots and the appraisal clock travel as ordinary per-call options,
// so the adapter mutates no production state.
package conformance

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/endorsement"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/policy"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/quote"
	"github.com/tinfoilsh/tinfoil-go/verify/measurement"
)

// Exit codes are the cross-SDK adapter contract: the suite reads them to decide
// pass/skip and never depends on stdout for the verdict.
const (
	ExitAccepted    = 0  // verification accepted; Output.Outputs populated
	ExitInternal    = 1  // unexpected adapter error
	ExitRejected    = 10 // verification rejected; Output.Rejection populated
	ExitUnsupported = 20 // stage/capability not supported by this SDK
	ExitMalformed   = 30 // input did not parse
)

// Stages this adapter handles. The full stage runs the whole flow including
// freshness; the block stages isolate a single layer.
const (
	StageVerify                 = "verify-attestation-v3"      // full envelope→provenance→freshness→quote→policy
	StageCheckEnvelope          = "v3-check-envelope"          // strict parse + nonce/hash/report-data binding
	StageAuthenticateProvenance = "v3-authenticate-provenance" // sigstore-code identity + measurement
	StageAssemblePolicy         = "v3-assemble-policy"         // sigstore-platform endorsements artifact
	StageAuthenticateQuote      = "v3-authenticate-quote"      // CPU quote signature chain to the vendor root
	StageAuthenticateApproval   = "v3-authenticate-approval"   // key-signed approval bundle under pinned keys
	StageVerifyTimestamp        = "v3-verify-timestamp"        // RFC 3161 response against the trusted TSAs
	StageAuthenticateContainers = "v3-authenticate-containers" // container builds the document's config requires
)

// StageCheckTimestamped is StageCheckEnvelope for a document that binds a
// time in place of a nonce.
const StageCheckTimestamped = "v3-check-timestamped-envelope"

// StageCheckInternal is StageCheckEnvelope for a document that binds a time as
// well as a nonce.
const StageCheckInternal = "v3-check-internal-envelope"

// Input is the stdin JSON: a v3 document, the verifier-supplied nonce, the
// pinned repo and project, and the synthetic roots it was produced under. Empty root fields
// select the embedded production roots (so real-frozen fixtures need none).
// The approval and timestamp stages take their own inputs instead of a
// document.
type Input struct {
	SchemaVersion string `json:"schema_version"`
	DocumentB64   string `json:"document_b64"`
	NonceHex      string `json:"nonce_hex"`
	Repo          string `json:"repo"`
	Project       string `json:"project,omitempty"`

	// v3-authenticate-approval: the key-signed bundle, the keys the adapter
	// pins, and the SHA-256 a statement subject must carry.
	BundleJSONB64     string   `json:"bundle_json_b64,omitempty"`
	SigningKeysPEM    []string `json:"signing_keys_pem,omitempty"`
	ArtifactDigestHex string   `json:"artifact_digest_hex,omitempty"`
	// v3-verify-timestamp: the DER TimeStampResp and the bytes its message
	// imprint covers.
	TimestampResponseB64 string `json:"timestamp_response_b64,omitempty"`
	TimestampInputB64    string `json:"timestamp_input_b64,omitempty"`

	// AMD SEV-SNP anchor, supplied as the ARK plus its ASK (KDS convention).
	AMDRootCAPEM string `json:"amd_root_ca_pem,omitempty"`
	ASKPEM       string `json:"ask_pem,omitempty"`
	// Intel TDX anchor.
	IntelSGXRootPEM string `json:"intel_sgx_root_pem,omitempty"`
	// Sigstore trusted-root document, base64 (JSON bytes).
	SigstoreTrustedRootB64 string `json:"sigstore_trusted_root_json_b64,omitempty"`

	// VerificationTimeUnix pins the validity-window and freshness-appraisal
	// clock so a frozen document replays at its capture time; 0 uses the
	// current time.
	VerificationTimeUnix int64 `json:"verification_time_unix,omitempty"`
}

// Output is the stdout JSON; the exit code is the verdict. A rejection
// (ExitRejected or ExitMalformed) carries Rejection, and an accept that
// carries verified facts carries Outputs (block-stage accepts may carry
// neither). ExitUnsupported and ExitInternal give no verdict, so they set
// neither.
type Output struct {
	Stage     string         `json:"stage"`
	Accepted  bool           `json:"accepted"`
	Outputs   *AcceptOutputs `json:"outputs,omitempty"`
	Rejection *Rejection     `json:"rejection,omitempty"`
	// Report is the verifier's report, for the full-verify stage only, in
	// the JSON form that every Tinfoil SDK writes. A malformed input has
	// none, and neither does the adapter's own rejection of an accepted
	// document that endorses no channel keys. Its step messages and its
	// metadata are each SDK's own, so a comparison across SDKs leaves them
	// out.
	Report *verify.VerificationReport `json:"report,omitzero"`
}

// AcceptOutputs are the verified facts, in a shape every SDK can produce and
// the suite can diff for cross-SDK equivalence.
type AcceptOutputs struct {
	CodeDigest         string      `json:"code_digest,omitempty"`
	CodeMeasurement    Measurement `json:"code_measurement,omitzero"`
	EnclaveMeasurement Measurement `json:"enclave_measurement,omitzero"`
	// Endorsed channel keys the caller binds its connection to: the TLS SPKI
	// fingerprint and HPKE public key, hash-bound into the quote. Recovering
	// these is the point of verification, so every SDK must surface them.
	TLSPublicKeyFP string `json:"tls_public_key_fp,omitempty"`
	HPKEPublicKey  string `json:"hpke_public_key,omitempty"`
	// ChannelBinding is set by the live-verify integration lane after the
	// live transport key was matched against the endorsed one.
	ChannelBinding string `json:"channel_binding,omitempty"`
	// SigningKeyHint is the hint of the pinned key that verified an approval
	// (v3-authenticate-approval).
	SigningKeyHint string `json:"signing_key_hint,omitempty"`
	// Timestamp is the authenticated genTime (v3-verify-timestamp) or the
	// time a document binds, which those stages do not authenticate
	// (v3-check-timestamped-envelope, v3-check-internal-envelope), RFC 3339 in
	// UTC at second precision.
	Timestamp string `json:"timestamp,omitempty"`
}

// Measurement mirrors verify/measurement.Measurement as plain JSON.
type Measurement struct {
	Type      string   `json:"type"`
	Registers []string `json:"registers"`
}

// Rejection carries a coarse, layer-tagged code, stable across SDKs.
type Rejection struct {
	Code string `json:"code"`
}

// Run executes one stage and returns the wire Output plus the adapter exit code.
//
// The verification clock and the injected vendor roots travel as per-call
// options, so Run holds no process state and concurrent calls cannot observe
// each other.
func Run(stage string, in Input) (Output, int) {
	// Pin the validity-window and freshness clock for a frozen document.
	appraisal := time.Now()
	if in.VerificationTimeUnix != 0 {
		appraisal = time.Unix(in.VerificationTimeUnix, 0)
	}

	if in.SchemaVersion != SchemaVersion {
		return malformed(stage)
	}
	rts, err := in.roots()
	if err != nil {
		return malformed(stage)
	}

	// The approval and timestamp stages verify their own inputs against the
	// Sigstore root alone; no document, nonce, or vendor root is involved.
	switch stage {
	case StageAuthenticateApproval:
		return authenticateApproval(in, rts.sigstore)
	case StageVerifyTimestamp:
		if in.VerificationTimeUnix == 0 {
			return malformed(stage)
		}
		return verifyTimestamp(in, rts.sigstore, appraisal)
	}

	doc, err := base64.StdEncoding.DecodeString(in.DocumentB64)
	if err != nil {
		return malformed(stage)
	}
	nonce, err := hex.DecodeString(in.NonceHex)
	if err != nil {
		return malformed(stage)
	}
	prov, err := newProvClient(rts.sigstore)
	if err != nil {
		return malformed(stage)
	}
	quoteOpts := &quote.Options{}
	quoteOpts.DangerousTestOnlySetRoots(rts.amd, rts.intel)
	verifier, err := verify.DangerousTestOnlyNewVerifier(nil, verify.Policy{}, verify.DangerousTestOnlyRoots{
		SigstoreRootJSON: rts.sigstore, AMDRootPEM: rts.amd, IntelRootPEM: rts.intel,
	})
	if err != nil {
		return malformed(stage)
	}

	switch stage {
	case StageVerify:
		return verifyFull(doc, nonce, verify.Pin{Repo: in.Repo, Project: in.Project}, verifier, appraisal)
	case StageCheckEnvelope:
		if _, err := document.Parse(doc, nonce); err != nil {
			return reject(stage, "ENVELOPE_REJECTED")
		}
		return Output{Stage: stage, Accepted: true}, ExitAccepted
	case StageCheckTimestamped:
		parsed, err := document.ParseTimestamped(doc)
		if err != nil {
			return reject(stage, "ENVELOPE_REJECTED")
		}
		issuedAt, _ := parsed.IssuedAt()
		return Output{Stage: stage, Accepted: true, Outputs: &AcceptOutputs{Timestamp: issuedAt.Format(time.RFC3339)}}, ExitAccepted
	case StageCheckInternal:
		parsed, err := document.ParseInternal(doc, nonce)
		if err != nil {
			return reject(stage, "ENVELOPE_REJECTED")
		}
		issuedAt, _ := parsed.IssuedAt()
		return Output{Stage: stage, Accepted: true, Outputs: &AcceptOutputs{Timestamp: issuedAt.Format(time.RFC3339)}}, ExitAccepted
	case StageAuthenticateProvenance:
		parsed, err := document.DangerousTestOnlyDecode(doc)
		if err != nil {
			return malformed(stage)
		}
		codeRef, err := parsed.SigstoreCode()
		if err != nil {
			return reject(stage, "PROVENANCE_REJECTED")
		}
		pin, err := endorsement.ParseReference(in.Repo)
		if err != nil {
			return reject(stage, "PROVENANCE_REJECTED")
		}
		code, err := prov.AuthenticateCode(codeRef.Bundle, pin, codeRef.Tag, codeRef.Digest)
		if err != nil {
			return reject(stage, "PROVENANCE_REJECTED")
		}
		return Output{Stage: stage, Accepted: true, Outputs: &AcceptOutputs{
			CodeDigest: code.Digest,
			// The release's own predicate: SNP launch, then TDX RTMR1 and RTMR2.
			CodeMeasurement: Measurement{Type: endorsement.MultiPlatformPredicateType, Registers: []string{
				code.SEVSNP.Launch.String(), code.TDX.RTMR1.String(), code.TDX.RTMR2.String(),
			}},
		}}, ExitAccepted
	case StageAssemblePolicy:
		parsed, err := document.DangerousTestOnlyDecode(doc)
		if err != nil {
			return malformed(stage)
		}
		platRef, err := parsed.SigstorePlatform()
		if err != nil {
			return reject(stage, "PROVENANCE_REJECTED")
		}
		if _, err := prov.AuthenticatePlatformEndorsements(platRef.Bundle, platRef.Repo, platRef.Tag, platRef.Digest, policy.ArtifactFormat); err != nil {
			return reject(stage, "PROVENANCE_REJECTED")
		}
		return Output{Stage: stage, Accepted: true}, ExitAccepted
	case StageAuthenticateQuote:
		parsed, err := document.DangerousTestOnlyDecode(doc)
		if err != nil {
			return malformed(stage)
		}
		auth, err := quote.Authenticate(parsed.CPUEvidence(), parsed.CPUEndorsements(), appraisal, quoteOpts)
		if err != nil {
			return reject(stage, "QUOTE_REJECTED")
		}
		return Output{Stage: stage, Accepted: true, Outputs: &AcceptOutputs{
			EnclaveMeasurement: MeasurementOf(auth.Measurement),
		}}, ExitAccepted
	case StageAuthenticateContainers:
		parsed, err := document.DangerousTestOnlyDecode(doc)
		if err != nil {
			return malformed(stage)
		}
		// The stage takes the config as given: it authenticates the builds
		// that the config requires, not the config.
		config, err := parsed.ConfigEndorsement()
		if err != nil {
			return reject(stage, "PROVENANCE_REJECTED")
		}
		if err := prov.AuthenticateContainers(config.Config, parsed.ContainerProvenance); err != nil {
			return reject(stage, "PROVENANCE_REJECTED")
		}
		return Output{Stage: stage, Accepted: true}, ExitAccepted
	default:
		return Output{Stage: stage}, ExitUnsupported
	}
}

// verifyFull runs the whole flow through the verifier; the layer on its
// VerificationError names the rejection, and the output carries the
// verifier's report.
func verifyFull(doc, nonce []byte, pin verify.Pin, verifier *verify.Verifier, appraisal time.Time) (Output, int) {
	report, err := verifier.VerifyV3At(doc, nonce, pin, appraisal)
	if err != nil {
		code, exit := RejectionCode(err)
		if exit == ExitInternal {
			return Output{Stage: StageVerify}, exit
		}
		var rejected *verify.VerificationError
		if !errors.As(err, &rejected) {
			return Output{Stage: StageVerify, Rejection: &Rejection{Code: code}}, exit
		}
		return Output{Stage: StageVerify, Rejection: &Rejection{Code: code}, Report: rejected.Report}, exit
	}
	verified := report.VerifiedFacts
	// A document that verifies but endorses no usable channel keys is useless
	// to every real client (an enclave.Enclave rejects it), so the full
	// stage requires both — mirroring the deployed end-to-end behavior.
	tlsFP, ok := verified.TLSPublicKeyFP()
	if !ok {
		return reject(StageVerify, "ENVELOPE_REJECTED")
	}
	hpke, ok := verified.HPKEPublicKey()
	if !ok {
		return reject(StageVerify, "ENVELOPE_REJECTED")
	}
	return Output{Stage: StageVerify, Accepted: true, Outputs: &AcceptOutputs{
		CodeDigest:         verified.CodeDigest(),
		CodeMeasurement:    ExpectedOf(verified.CodeMeasurement()),
		EnclaveMeasurement: MeasurementOf(verified.EnclaveMeasurement()),
		TLSPublicKeyFP:     tlsFP,
		HPKEPublicKey:      hpke,
	}, Report: report}, ExitAccepted
}

// authenticateApproval runs the key-signed approval verifier (the one behind
// config endorsements and artifact-freshness approvals) over a bundle, under
// the keys the fixture pins. Undecodable fields, an unusable key set
// (unparseable, repeated or unsupported keys) and an unparseable trust root
// are malformed; every verifier rejection is a provenance rejection.
func authenticateApproval(in Input, sigstoreRootJSON []byte) (Output, int) {
	bundleJSON, err := base64.StdEncoding.DecodeString(in.BundleJSONB64)
	if err != nil {
		return malformed(StageAuthenticateApproval)
	}
	digest, err := hex.DecodeString(in.ArtifactDigestHex)
	if err != nil {
		return malformed(StageAuthenticateApproval)
	}
	hint, err := endorsement.DangerousTestOnlyVerifyApproval(sigstoreRootJSON, in.SigningKeysPEM, bundleJSON, digest)
	if errors.Is(err, endorsement.ErrDangerousTestOnlyInput) {
		return malformed(StageAuthenticateApproval)
	}
	if err != nil {
		return reject(StageAuthenticateApproval, "PROVENANCE_REJECTED")
	}
	return Output{Stage: StageAuthenticateApproval, Accepted: true, Outputs: &AcceptOutputs{SigningKeyHint: hint}}, ExitAccepted
}

// verifyTimestamp runs the approval timestamp verifier over an RFC 3161
// response at the appraisal clock. Undecodable fields are malformed; every
// verifier rejection is a provenance rejection.
func verifyTimestamp(in Input, sigstoreRootJSON []byte, appraisal time.Time) (Output, int) {
	response, err := base64.StdEncoding.DecodeString(in.TimestampResponseB64)
	if err != nil {
		return malformed(StageVerifyTimestamp)
	}
	input, err := base64.StdEncoding.DecodeString(in.TimestampInputB64)
	if err != nil {
		return malformed(StageVerifyTimestamp)
	}
	at, err := endorsement.DangerousTestOnlyVerifyTimestamp(sigstoreRootJSON, response, input, appraisal)
	if errors.Is(err, endorsement.ErrDangerousTestOnlyInput) {
		return malformed(StageVerifyTimestamp)
	}
	if err != nil {
		return reject(StageVerifyTimestamp, "PROVENANCE_REJECTED")
	}
	return Output{Stage: StageVerifyTimestamp, Accepted: true, Outputs: &AcceptOutputs{Timestamp: at.UTC().Format(time.RFC3339)}}, ExitAccepted
}

// roots are the injected synthetic anchors; a nil field selects the embedded
// production root.
type roots struct {
	amd      []byte // ASK+ARK KDS chain
	intel    []byte // Intel SGX root PEM
	sigstore []byte // Sigstore trusted-root JSON
}

// TrustAnchors returns the anchors that the input supplies, in the form that
// verify.DangerousTestOnlyRoots takes: the Sigstore trusted-root JSON, the AMD ASK+ARK chain and the Intel
// root, each nil when the input keeps the embedded one. The mobile binding's
// conformance build reads anchors through it, so both parse them alike.
func (in Input) TrustAnchors() (sigstore, amd, intel []byte, err error) {
	r, err := in.roots()
	return r.sigstore, r.amd, r.intel, err
}

func (in Input) roots() (roots, error) {
	var r roots
	switch {
	case in.AMDRootCAPEM != "" && in.ASKPEM != "":
		// KDS cert_chain is ASK then ARK.
		r.amd = []byte(strings.TrimSpace(in.ASKPEM) + "\n" + strings.TrimSpace(in.AMDRootCAPEM) + "\n")
	case in.AMDRootCAPEM != "" || in.ASKPEM != "":
		return r, fmt.Errorf("amd_root_ca_pem and ask_pem must be supplied together")
	}
	if in.IntelSGXRootPEM != "" {
		r.intel = []byte(in.IntelSGXRootPEM)
	}
	if in.SigstoreTrustedRootB64 != "" {
		j, err := base64.StdEncoding.DecodeString(in.SigstoreTrustedRootB64)
		if err != nil {
			return r, fmt.Errorf("sigstore_trusted_root_json_b64: %w", err)
		}
		r.sigstore = j
	}
	return r, nil
}

// newProvClient returns an endorsement.Client that authenticates provenance
// against an injected Sigstore root, or the embedded root when none was
// supplied. The block stages drive provenance one layer at a time, so they
// hold a provenance client rather than a whole verify.
func newProvClient(sigstoreRootJSON []byte) (*endorsement.Client, error) {
	if sigstoreRootJSON == nil {
		return endorsement.NewDefaultClient()
	}
	client, err := endorsement.NewClientFromJSON(sigstoreRootJSON)
	if err != nil {
		return nil, fmt.Errorf("sigstore_trusted_root_json_b64: %w", err)
	}
	return client, nil
}

// The measurement types of the wire contract.
const (
	sevSNPMeasurementType = "https://tinfoil.sh/predicate/sev-snp-guest/v2"
	tdxMeasurementType    = "https://tinfoil.sh/predicate/tdx-guest/v2"
)

// MeasurementOf lays out an authenticated measurement for the wire, in
// platform register order.
func MeasurementOf(m measurement.Measurement) Measurement {
	switch m := m.(type) {
	case measurement.SEVSNP:
		return Measurement{Type: sevSNPMeasurementType, Registers: []string{m.Launch.String()}}
	case measurement.TDX:
		return Measurement{Type: tdxMeasurementType, Registers: []string{m.MRTD.String(), m.RTMR0.String(), m.RTMR1.String(), m.RTMR2.String(), m.RTMR3.String()}}
	default:
		return Measurement{}
	}
}

// ExpectedOf lays out expected registers for the wire like MeasurementOf,
// with "" for a register left unconstrained.
func ExpectedOf(e measurement.Expected) Measurement {
	hexOf := func(r *measurement.Register) string {
		if r == nil {
			return ""
		}
		return r.String()
	}
	switch e := e.(type) {
	case measurement.ExpectedSEVSNP:
		return Measurement{Type: sevSNPMeasurementType, Registers: []string{hexOf(e.Launch)}}
	case measurement.ExpectedTDX:
		return Measurement{Type: tdxMeasurementType, Registers: []string{hexOf(e.MRTD), hexOf(e.RTMR0), hexOf(e.RTMR1), hexOf(e.RTMR2), hexOf(e.RTMR3)}}
	default:
		return Measurement{}
	}
}

func reject(stage, code string) (Output, int) {
	return Output{Stage: stage, Accepted: false, Rejection: &Rejection{Code: code}}, ExitRejected
}

func malformed(stage string) (Output, int) {
	return Output{Stage: stage, Accepted: false, Rejection: &Rejection{Code: "MALFORMED_INPUT"}}, ExitMalformed
}
