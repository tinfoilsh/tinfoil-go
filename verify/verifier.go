// Package verify appraises Tinfoil attestation documents.
//
// It is the functional core of the SDK: given a document, the nonce the caller
// bound it to, and the repository the caller trusts, a Verifier decides what
// the document proves. It opens no connections and keeps no state between
// calls, so fetching documents, caching a verification and enforcing its
// expiry all belong to the caller — see package enclave for an implementation
// that does those things.
//
// It returns two error types: a UsageError when the verifier is built or
// called with invalid inputs, and a VerificationError when the document must
// not be trusted.
package verify

import (
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/tinfoilsh/tinfoil-go/internal/sdkinfo"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/endorsement"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/policy"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/quote"
	"github.com/tinfoilsh/tinfoil-go/verify/internal/validity"
	"github.com/tinfoilsh/tinfoil-go/verify/measurement"
)

// Verifier appraises attestation documents against a fixed policy.
//
// A Verifier is immutable once built and safe for concurrent use. Its built-in
// verification performs no I/O: the document arrives as an argument, and every trust anchor it needs
// is embedded in this module or carried by the document itself. It holds no
// cache, so it never decides that an earlier answer is still good enough —
// that judgement belongs to whatever fetches documents.
//
// It does read the clock. VerifyV3 samples it once and judges everything
// time-bound against that instant: the freshness witnesses and approvals, and
// the vendor certificate and CRL validity windows of the CPU evidence. The
// same instant is reported as the report's Metadata.VerifiedAt. VerifyV3At takes that
// instant from the caller instead. So the same document is accepted today and
// rejected once its witnesses go stale.
type Verifier struct {
	embedded        embeddedReferences
	pinnedRegisters measurement.Expected
	freshnessMaxAge time.Duration

	configAuthorizer func(collateral.ConfigEndorsement) error

	// endorsements authenticates reference values against its own copy of the
	// trusted root. NewVerifier builds one from the embedded root; only the
	// conformance build can replace it.
	endorsements      *endorsement.Client
	configKeys        []crypto.PublicKey
	configVerifier    *endorsement.ConfigVerifier
	configRegistryIDs []string
	freshnessKeys     []crypto.PublicKey
	freshnessVerifier *endorsement.FreshnessVerifier

	// overrides is empty in a production build; the conformance build uses it
	// to carry synthetic vendor roots down to the CPU evidence layer.
	overrides overrides
}

// NewVerifier builds a Verifier that trusts configs as config selects and
// applies policy. A nil config selects the public registry, and the zero
// Policy keeps every default: Tinfoil's public artifact signing keys and a
// seven-day freshness bound. NewVerifier copies both, so later changes by the
// caller have no effect, and reports an invalid field as a UsageError.
func NewVerifier(config ConfigTrust, policy Policy) (*Verifier, error) {
	endorsements, err := endorsement.NewDefaultClient()
	if err != nil {
		return nil, usageError(err)
	}
	return newVerifier(config, policy, endorsements, overrides{})
}

// newVerifier is NewVerifier with the Sigstore trusted root and any other
// trust anchors given, which only the conformance build replaces.
func newVerifier(config ConfigTrust, policy Policy, endorsements *endorsement.Client, o overrides) (*Verifier, error) {
	v := &Verifier{
		freshnessMaxAge: endorsement.MaxFreshnessAge,
		endorsements:    endorsements,
		overrides:       o,
	}
	if err := v.apply(policy); err != nil {
		return nil, usageError(err)
	}
	if err := v.applyConfigTrust(config); err != nil {
		return nil, usageError(err)
	}
	publicKeys, err := endorsement.PublicSigningKeys()
	if err != nil {
		return nil, usageError(err)
	}
	freshnessKeys := v.freshnessKeys
	if freshnessKeys == nil {
		freshnessKeys = publicKeys
	}
	if v.configKeys == nil {
		v.configVerifier, err = v.endorsements.RegistryVerifier(publicKeys)
	} else {
		v.configVerifier, err = v.endorsements.ConfigVerifier(v.configKeys)
	}
	if err != nil {
		return nil, usageError(err)
	}
	v.freshnessVerifier, err = v.endorsements.FreshnessVerifier(freshnessKeys)
	if err != nil {
		return nil, usageError(err)
	}
	return v, nil
}

// ParseReference validates owner/name[@tag][@sha256:digest] and returns its parts.
func ParseReference(ref string) (repo, tag, digest string, err error) {
	parsed, err := endorsement.ParseReference(ref)
	return parsed.Repo, parsed.Tag, parsed.Digest, err
}

// FreshnessMaxAge reports the configured witness age bound.
func (v *Verifier) FreshnessMaxAge() time.Duration { return v.freshnessMaxAge }

// Pin names the workload a caller trusts. Repo and Project are separate
// namespaces with unrelated owners, so neither is satisfied by the other's
// collateral. Setting both accepts either. The zero Pin accepts any config the
// verifier's trust authorizes, and is a UsageError under default config trust.
type Pin struct {
	// Repo is a GitHub repository, owner/name[@tag][@sha256:digest].
	Repo string
	// Project is a config registry project, org/project[@revision][@sha256:digest].
	Project string
}

// CheckPinVerifiability reports, without a document or network I/O, a pin
// that VerifyV3 rejects whatever the document: one that names nothing under
// default config trust, a malformed reference, a Repo
// set alone when v verifies registry collateral only, or a Project that v's
// config authorizer or embedded config cannot match. A pin that passes can
// still be rejected once the document shows the project is not a valid config
// identity.
func (v *Verifier) CheckPinVerifiability(pin Pin) error {
	if err := v.requirePin(pin); err != nil {
		return err
	}
	if pin.Repo != "" {
		if _, err := endorsement.ParseReference(pin.Repo); err != nil {
			return usageError(err)
		}
		if pin.Project == "" && v.requiresConfigCollateral() {
			return usageError(fmt.Errorf("configured trust verifies registry collateral only, which a GitHub repository pin cannot match"))
		}
	}
	_, err := v.referencePins(pin.Project)
	return err
}

// requirePin reports a pin that names nothing while v uses default config
// trust, which would accept any config in the public registry.
func (v *Verifier) requirePin(pin Pin) error {
	if pin != (Pin{}) || v.embedded.config != nil || v.configAuthorizer != nil || v.configKeys != nil || v.configRegistryIDs != nil {
		return nil
	}
	return usageError(fmt.Errorf("pin names nothing: set Repo or Project, or configure the verifier's config trust"))
}

// PinnedRegisters returns a copy of the configured register pins, or nil.
func (v *Verifier) PinnedRegisters() measurement.Expected {
	if v.pinnedRegisters == nil {
		return nil
	}
	return v.pinnedRegisters.Clone()
}

// VerifyV3 appraises a nonce-bound v3 attestation document against pin. The
// document's collateral decides which part of pin applies.
//
// It reports an accepted document as a VerificationReport whose
// VerifiedFacts hold what the document proved, and a rejected one as a
// VerificationError whose Report shows the step that failed and what the
// steps before it established. A UsageError comes with no report, because
// verification never started.
//
// The caller owns both expectations that cannot come from the document: the
// nonce it generated, and any additional workload constraints.
// On success it must bind traffic to the keys in the report's VerifiedFacts
// and enforce any nonzero FreshnessExpiresAt. Hardware collateral bounds the
// result even when all reference values are embedded.
func (v *Verifier) VerifyV3(docBytes, nonce []byte, pin Pin) (*VerificationReport, error) {
	// The only clock read.
	return v.VerifyV3At(docBytes, nonce, pin, time.Now())
}

// VerifyV3At is VerifyV3 for an archived document. verificationTime replaces
// the current time in every time-bound check: the freshness witnesses and
// approvals, and the vendor certificate and CRL validity windows of the CPU
// evidence. The report's Metadata.VerifiedAt reports it, and a zero
// verificationTime is a UsageError.
//
// The caller must authenticate verificationTime independently, for example
// from a trusted timestamp recorded when the document was received. An
// earlier time accepts collateral that has since expired or been revoked, so
// live clients use VerifyV3.
func (v *Verifier) VerifyV3At(docBytes, nonce []byte, pin Pin, verificationTime time.Time) (*VerificationReport, error) {
	return v.appraise(func() (*document.Document, error) { return document.Parse(docBytes, nonce) }, pin, verificationTime)
}

// The bounds on the time that a timestamped document binds, against the
// verifier's clock.
const (
	TimestampedMaxAge   = 5 * time.Minute
	TimestampedMaxAhead = time.Minute
)

// VerifyV3Timestamped is VerifyV3 for a timestamped document, which binds
// the attester's time in place of a caller's nonce and so can serve every
// caller. Its freshness is that time: the document is rejected unless the
// time lies within TimestampedMaxAge before and TimestampedMaxAhead after
// the current time.
func (v *Verifier) VerifyV3Timestamped(docBytes []byte, pin Pin) (*VerificationReport, error) {
	// The only clock read.
	return v.verifyV3TimestampedAt(docBytes, pin, time.Now())
}

func (v *Verifier) verifyV3TimestampedAt(docBytes []byte, pin Pin, verificationTime time.Time) (*VerificationReport, error) {
	return v.appraise(func() (*document.Document, error) {
		doc, err := document.ParseTimestamped(docBytes)
		if err != nil {
			return nil, err
		}
		if err := checkIssuedAt(doc, verificationTime); err != nil {
			return nil, err
		}
		return doc, nil
	}, pin, verificationTime)
}

// VerifyV3Internal is VerifyV3 for an internal document, which binds the
// attester's time as well as the caller's nonce. The document is rejected
// unless that time lies within TimestampedMaxAge before and
// TimestampedMaxAhead after the current time.
func (v *Verifier) VerifyV3Internal(docBytes, nonce []byte, pin Pin) (*VerificationReport, error) {
	// The only clock read.
	return v.VerifyV3InternalAt(docBytes, nonce, pin, time.Now())
}

// VerifyV3InternalAt is VerifyV3Internal for an archived document.
// verificationTime replaces the current time as in VerifyV3At, and the
// document's time must lie within TimestampedMaxAge before and
// TimestampedMaxAhead after it. To check a document at the time it binds,
// pass that time, which document.ParseInternal reads from the document.
func (v *Verifier) VerifyV3InternalAt(docBytes, nonce []byte, pin Pin, verificationTime time.Time) (*VerificationReport, error) {
	return v.appraise(func() (*document.Document, error) {
		doc, err := document.ParseInternal(docBytes, nonce)
		if err != nil {
			return nil, err
		}
		if err := checkIssuedAt(doc, verificationTime); err != nil {
			return nil, err
		}
		return doc, nil
	}, pin, verificationTime)
}

// checkIssuedAt rejects a document whose time lies outside
// TimestampedMaxAge before and TimestampedMaxAhead after verificationTime.
func checkIssuedAt(doc *document.Document, verificationTime time.Time) error {
	issuedAt, _ := doc.IssuedAt()
	if age := verificationTime.Sub(issuedAt); age > TimestampedMaxAge || age < -TimestampedMaxAhead {
		return fmt.Errorf("document was issued at %s, which is not within %s before and %s after %s",
			issuedAt.Format(time.RFC3339), TimestampedMaxAge, TimestampedMaxAhead, verificationTime.UTC().Format(time.RFC3339))
	}
	return nil
}

// appraise is VerifyV3At for the document that parse returns.
func (v *Verifier) appraise(parse func() (*document.Document, error), pin Pin, verificationTime time.Time) (*VerificationReport, error) {
	steps := newReportBuilder()
	verified, rejectedAt, err := v.verifyV3(parse, pin, verificationTime, steps)
	if err == nil {
		return steps.passedAll(verified, metadataAt(verificationTime)), nil
	}
	// An error already carrying a verify type passes through: a UsageError
	// for a caller's mistake as it is, and a VerificationError with the
	// report attached. Anything else becomes a VerificationError for the
	// layer that rejected the document.
	var classified Error
	if errors.As(err, &classified) {
		rejected, ok := classified.(*VerificationError)
		if !ok {
			return nil, err
		}
		return nil, &VerificationError{Layer: rejected.Layer, Err: rejected.Err, Report: steps.failed(rejected.Layer, rejected.Err, metadataAt(verificationTime))}
	}
	return nil, &VerificationError{Layer: rejectedAt, Err: err, Report: steps.failed(rejectedAt, err, metadataAt(verificationTime))}
}

// metadataAt describes a verification made at verificationTime.
func metadataAt(verificationTime time.Time) VerificationMetadata {
	return VerificationMetadata{
		Verifier:   SoftwareIdentity{Name: sdkinfo.Name, Version: sdkinfo.Version()},
		VerifiedAt: verificationTime.UTC(),
	}
}

type endorsementResult struct {
	quote              quote.ReferenceValues
	artifact           ArtifactVerification
	platform           *ArtifactVerification
	config             *ConfigVerification
	freshnessExpiresAt time.Time
}

// verifyV3 is VerifyV3 before classification: it returns the error a stage
// reported, a plain error for a rejected document or a UsageError for a
// caller's mistake, and the layer of that stage. It records each step that
// passes, and the facts that the step establishes, in steps, from the values
// that the step already computes.
func (v *Verifier) verifyV3(parse func() (*document.Document, error), pin Pin, now time.Time, steps *reportBuilder) (*VerifiedFacts, Layer, error) {
	if v == nil || v.endorsements == nil || v.configVerifier == nil || v.freshnessVerifier == nil {
		return nil, "", &UsageError{Err: fmt.Errorf("verifier must be built with NewVerifier")}
	}
	if now.IsZero() {
		return nil, "", &UsageError{Err: fmt.Errorf("verification time must not be zero")}
	}
	// A malformed pin is a usage error for any document.
	if err := v.requirePin(pin); err != nil {
		return nil, LayerProvenance, err
	}
	if pin.Repo != "" {
		if _, err := endorsement.ParseReference(pin.Repo); err != nil {
			return nil, LayerProvenance, usageError(err)
		}
	}
	if _, err := v.referencePins(pin.Project); err != nil {
		return nil, LayerProvenance, err
	}
	doc, err := parse()
	if errors.Is(err, document.ErrInvalidInput) {
		return nil, LayerEnvelope, &UsageError{Err: err}
	}
	if err != nil {
		return nil, LayerEnvelope, err
	}
	steps.passed(LayerEnvelope)
	// Parse checked only that the document is consistent with itself, so
	// these stay unverified until the policy step binds them.
	steps.measured = measuredKeys(doc.CryptoMaterialItems())

	// Reference values and CPU evidence are appraised against the same instant.
	var refs *endorsementResult
	switch doc.CollateralFormat() {
	case collateral.FormatV3:
		if pin.Project == "" && pin.Repo != "" {
			return nil, LayerProvenance, fmt.Errorf("document carries config registry collateral, but only a GitHub repository is pinned")
		}
		refs, err = v.configReferences(doc, pin.Project, now)
	case collateral.FormatV2:
		if pin.Repo == "" && pin.Project != "" && !v.requiresConfigCollateral() {
			return nil, LayerProvenance, fmt.Errorf("document carries GitHub repository collateral, but only a registry project is pinned")
		}
		refs, err = v.codeReferences(doc, pin.Repo, now)
	default:
		return nil, LayerProvenance, fmt.Errorf("unsupported collateral format %q", doc.CollateralFormat())
	}
	if err != nil {
		return nil, LayerProvenance, err
	}
	if refs.embedded() {
		steps.set(LayerProvenance, StepSkipped, "the verifier embeds every reference value, so there is no endorsement to authenticate")
	} else {
		steps.passed(LayerProvenance)
	}
	steps.expected = &ExpectedFacts{
		ConfigRepo:      refs.artifact.Repo,
		Artifact:        refs.artifact,
		Config:          refs.config,
		Platform:        refs.platform,
		CodeMeasurement: quote.CodeMeasurement(refs.quote, doc.CPUEvidence().Format),
	}

	authenticated, err := quote.Authenticate(doc.CPUEvidence(), doc.CPUEndorsements(), now, v.quoteOptions())
	if err != nil {
		return nil, LayerQuote, err
	}
	steps.passed(LayerQuote)
	steps.measured.CPU = &CPUEvidence{Measurement: authenticated.Measurement}

	assembled, err := quote.Assemble(doc, refs.quote, v.pinnedRegisters, authenticated)
	if err != nil {
		var resolved *quote.ResolvedError
		if errors.As(err, &resolved) {
			steps.expected.Measurement = resolved.Expected
			err = resolved.Err
		}
		return nil, LayerPolicy, err
	}
	steps.expected.Measurement = assembled.Expected
	if err := assembled.Validate(); err != nil {
		return nil, LayerPolicy, err
	}
	steps.passed(LayerPolicy)

	result := &VerifiedFacts{
		configRepo:         refs.artifact.Repo,
		codeDigest:         refs.artifact.Digest,
		codeTag:            refs.artifact.Tag,
		codeMeasurement:    assembled.CodeMeasurement,
		config:             refs.config,
		platform:           refs.platform,
		enclaveMeasurement: authenticated.Measurement,
		cryptoMaterial:     doc.CryptoMaterialItems(),
		freshnessExpiresAt: validity.Earliest(refs.freshnessExpiresAt, authenticated.ExpiresAt),
	}
	if refs.config != nil {
		result.runtime = &refs.artifact
	}
	return result, "", nil
}

// embedded reports reference values that the caller embedded in the
// verifier, every one of them, so that provenance authenticated nothing.
func (r *endorsementResult) embedded() bool {
	return r.config != nil && r.config.Source == SourceEmbedded &&
		r.artifact.Source == SourceEmbedded &&
		r.platform != nil && r.platform.Source == SourceEmbedded
}

func (v *Verifier) codeReferences(doc *document.Document, repo string, appraisalTime time.Time) (*endorsementResult, error) {
	if v.requiresConfigCollateral() {
		return nil, fmt.Errorf("configured trust requires %s", collateral.FormatV3)
	}
	codeRef, err := doc.SigstoreCode()
	if err != nil {
		return nil, err
	}
	pin, err := endorsement.ParseReference(repo)
	if err != nil {
		return nil, usageError(err)
	}
	code, err := v.endorsements.AuthenticateCode(codeRef.Bundle, pin, codeRef.Tag, codeRef.Digest)
	if err != nil {
		return nil, err
	}
	platformRef, err := doc.SigstorePlatform()
	if err != nil {
		return nil, err
	}
	endorsements, err := v.endorsements.AuthenticatePlatformEndorsements(platformRef.Bundle, platformRef.Repo, platformRef.Tag, platformRef.Digest, policy.ArtifactFormat)
	if err != nil {
		return nil, fmt.Errorf("verifying platform endorsements: %w", err)
	}
	refs := &endorsementResult{
		quote: quote.LegacyReferenceValues{
			Endorsements: endorsements.Artifact, SEVSNP: code.SEVSNP, TDX: code.TDX, Shape: code.Shape,
		},
		artifact: artifactVerification(code.AuthenticatedArtifact, time.Time{}),
	}
	codeWitnessedAt, err := v.authenticateFreshness(doc, collateral.FreshnessIDCode, &code.AuthenticatedArtifact, appraisalTime)
	if err != nil {
		return nil, fmt.Errorf("verifying code freshness: %w", err)
	}
	platformWitnessedAt, err := v.authenticateFreshness(doc, collateral.FreshnessIDPlatform, &endorsements.AuthenticatedArtifact, appraisalTime)
	if err != nil {
		return nil, fmt.Errorf("verifying platform freshness: %w", err)
	}
	refs.freshnessExpiresAt = freshnessExpiration(v.freshnessMaxAge, codeWitnessedAt, platformWitnessedAt)
	return refs, nil
}

func (v *Verifier) authenticateFreshness(doc *document.Document, id string, artifact *endorsement.AuthenticatedArtifact, now time.Time) (time.Time, error) {
	freshness, err := doc.Freshness(id)
	if err != nil {
		return time.Time{}, err
	}
	if freshness.Format != collateral.SigstoreFreshnessV1Format {
		return time.Time{}, fmt.Errorf("legacy verification requires freshness collateral format %q", collateral.SigstoreFreshnessV1Format)
	}
	return v.endorsements.AuthenticateFreshness(freshness.Bundle, artifact, now, v.freshnessMaxAge)
}

// freshnessExpiration uses authenticated witness times, never local verification time.
func freshnessExpiration(maxAge time.Duration, times ...time.Time) time.Time {
	first := validity.Earliest(times...)
	if first.IsZero() {
		return time.Time{}
	}
	return first.Add(maxAge)
}
