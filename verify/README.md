# Tinfoil Verifier

Portable remote-attestation verifier for enclave-backed services.

[![Build Status](https://github.com/tinfoilsh/tinfoil-go/actions/workflows/sdk-test.yml/badge.svg)](https://github.com/tinfoilsh/tinfoil-go/actions)

## Overview
Tinfoil Verifier is a Go library that verifies the integrity of remote enclaves (AMD SEV-SNP & Intel TDX). The SDK's clients, such as [`tinfoil.EnclaveHTTPClient`](../README.md), fetch documents, cache verifications and bind connections to them.

## Features
- **Hardware-rooted remote attestation** for AMD SEV-SNP & Intel TDX
- **Self-contained** with no external attestation service
- **Sigstore integration** for code provenance verification
- **Attested HPKE public keys** for use with [EHBP](https://docs.tinfoil.sh/resources/ehbp) clients
- **Swift bindings** via gomobile for iOS/macOS integration

## Installation
```bash
go get github.com/tinfoilsh/tinfoil-go@latest
```

## Remote Attestation
Tinfoil Verifier currently supports two platforms:

| Platform       | Technique                                | Docs                                                  |
|----------------|------------------------------------------|-------------------------------------------------------|
| **AMD SEV-SNP**| VCEK certificates & SNP report validation | [AMD Spec](https://www.amd.com/en/developer/sev.html)  |
| **Intel TDX** | TDX quote validation & TD report checks   | [Intel Guide](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/overview.html) |

### V3 verification flow

The client generates a fresh nonce and fetches one document from
`https://<enclave>/.well-known/tinfoil-attestation?nonce=<nonce>`. The document
carries CPU evidence, attested transport keys, and all required verification
collateral. Verification then runs offline using the embedded trust roots:

1. Strictly parse the document and check the nonce and endorsed-section hashes.
2. Authenticate code provenance, platform policy, and their freshness witnesses.
3. Authenticate the CPU quote and enforce the complete code/platform policy.
4. Use the endorsed TLS key for each HTTPS connection, or the endorsed HPKE key
   when selecting EHBP. A TLS-only enclave may omit HPKE material.

Code and platform witnesses have a seven-day maximum age by default; the
earliest approval or CPU collateral expiry is exposed by the verified facts of
the report that `VerifyV3` and the clients' `EnsureVerified` return, as
`FreshnessExpiresAt`.
Callers using these APIs must retain the deadline and stop authorizing new
requests at or after it, then verify again before accepting more requests.
Re-verifying unchanged witnesses does not extend their deadline. The SDK's
clients enforce this deadline for their own requests.

### Verifying a document you already hold

`verify.Verifier` appraises a document offline. It opens no connections,
holds no cache and is immutable, so it is safe for concurrent use — fetching
the document, caching the result and enforcing its deadline stay with the
caller.

By default, `VerifyV3` samples the appraisal clock once and judges the
freshness witnesses and the vendor certificate and CRL validity windows
against that instant. So the same document is accepted today and rejected once
its witnesses go stale. What a
successful verification reports does not drift, though: `FreshnessExpiresAt` is
derived from authenticated approval timestamps and CPU collateral validity
windows, never from the local clock.

To appraise an archived document as of an earlier instant, `VerifyV3At` takes
that instant in place of the clock for every one of those checks, and reports
it as the report's `Metadata.VerifiedAt`. The caller must authenticate the instant
independently, for example from a trusted timestamp recorded when the document
was received: an earlier instant accepts collateral that has since expired or
been revoked.

The freshness checks cannot be skipped: an archived document must keep the
freshness witnesses and approvals it carried, and `VerifyV3At` judges them at
that instant like everything else.

A timestamped document binds the enclave's time in place of a caller's nonce,
so one document can serve every caller. `VerifyV3Timestamped` verifies one, and
rejects it unless that time lies within `TimestampedMaxAge` before and
`TimestampedMaxAhead` after the verifier's clock. Its freshness therefore rests
on the enclave's clock and on the verifier's own, where a nonce needs neither.

```go
import "github.com/tinfoilsh/tinfoil-go/verify"

verifier, err := verify.NewVerifier(nil, verify.Policy{})
if err != nil {
    return err
}
report, err := verifier.VerifyV3(documentBytes, expectedNonce, verify.Pin{Project: trustedProject})
if err != nil {
    return err
}
verified := report.VerifiedFacts
```

The nonce and the pin are caller-owned expectations; the document cannot
supply either. `Repo` pins a GitHub repository and `Project` a config registry
project; neither is satisfied by the other's collateral, and setting both
accepts either. An empty pin is a usage error unless the verifier configures
its own config trust. After success, bind service traffic to the
returned TLS/HPKE material and stop authorizing new requests at
`FreshnessExpiresAt()`. This package takes no connection state; to pin
your own TLS connection, compare `CertPubkeyFP` of the presented leaf with
`TLSPublicKeyFP()` in `tls.Config.VerifyConnection`, which runs after the
normal certificate checks and before any request is sent:

```go
fp, ok := verified.TLSPublicKeyFP()
if !ok {
    return errors.New("the document endorses no TLS key")
}
config := &tls.Config{
    ServerName: host,
    VerifyConnection: func(cs tls.ConnectionState) error {
        if len(cs.PeerCertificates) == 0 {
            return errors.New("no peer certificate")
        }
        got, err := verify.CertPubkeyFP(cs.PeerCertificates[0])
        if err != nil {
            return err
        }
        if got != fp {
            return fmt.Errorf("TLS key %s is not the attested key %s", got, fp)
        }
        return nil
    },
}
```

The report's `VerifiedFacts` cannot be changed: their
accessors return copies. Only verification creates them, so `VerifiedFacts`
that hold data always came from `VerifyV3`, `VerifyV3At` or
`VerifyV3Timestamped`. To test code that
takes them, verify a captured document with `VerifyV3At` at its capture time.

### Verification reports

`VerifyV3` returns a `VerificationReport` on success, and a
`*VerificationError` whose `Report` describes the failure otherwise; a
`UsageError` carries no report. A report lists one `Step` for each layer, in
order: `envelope`, `provenance`, `quote` and `policy`, each `passed`,
`failed`, `skipped` (provenance, when the verifier embeds every reference
value) or `not_run`. A failed step's message is the error's.

On success, `VerifiedFacts` holds what the document proved. On failure,
`PartialFacts` holds what the steps before the failure established, so that
a caller can show an expected-against-measured comparison without parsing
anything itself:

| Fact | Set once |
|---|---|
| `Measured.TLSPublicKeyFP`, `Measured.HPKEPublicKeyFP`, `Measured.HPKEPQPublicKeyFP` | The envelope passed. Only the policy step binds them to the enclave, so in a failed report they are unverified. The HPKE values are the SHA-256 of the `hpke` key and of the optional `hpke-pq` key, never the keys |
| `Expected` (identities and `CodeMeasurement`) | Provenance passed or was skipped |
| `Measured.CPU.Measurement` | The quote passed. A quote whose authentication failed is never parsed to show its registers |
| `Expected.Measurement`, every register that the quote must attest, including the TDX platform registers | The policy step resolved them, even if a later check of that step failed |

Channel keys come only from `VerifiedFacts`. Never bind a connection to a
value in a failed report.

#### JSON form

`json.Marshal(report)` writes the report in the JSON form that every Tinfoil
SDK writes, so that a user interface, a proxy that serves results to
browsers or an app that relays them reads the reports of every SDK in the
same way. A rejection at the envelope step, for example:

```json
{
  "schema_version": 1,
  "steps": [
    {"layer": "envelope", "status": "failed", "message": "challenge nonce does not match the expected nonce"},
    {"layer": "provenance", "status": "not_run"},
    {"layer": "quote", "status": "not_run"},
    {"layer": "policy", "status": "not_run"}
  ],
  "partial_facts": {},
  "metadata": {"verified_at": "2026-11-24T16:00:00Z"}
}
```

A report that every step accepted has `verified_facts` in place of
`partial_facts`, and `testdata/report-json` holds a full example of each
case.

Members are snake_case, hex is lowercase and times are RFC 3339 in UTC. A
measurement names its `platform` (`sev-snp` or `tdx`) and its registers, and
a code measurement omits the registers that the release leaves to the
platform. A fact that was not established is omitted, and one that was
established but is empty stays, as in `"measured": {}`. `ReportSchemaVersion`
is the `schema_version` that the form carries; a consumer ignores members
that it doesn't know. `metadata.verifier` names this module and its version
only in a build of a released version. `metadata.host` names the host that a
client contacted for the document (the router that a router client chose, or
a gateway replica). The clients set it on every report that they produce or
return, and the verifier, which doesn't know the host, leaves it out; set
`report.Metadata.Host` yourself to name it in a report that you get from the
verifier. It is what the client connected to, not an attested fact, so it
proves nothing about the enclave. `json.Marshal` of `*VerifiedFacts`
gives the `verified_facts` object on its own. `testdata/report-json` holds
golden files of the form.

The form is export only: nothing parses it back into a report or into
verified facts. The JSON never authorizes anything. Anyone can write it, so
it proves nothing about a verification: bind a channel only to the
`VerifiedFacts` of a verification that you ran, never to a key that you read
from the JSON.

The SDK's clients add fetching, caching and transport binding on top.

### Migration from v2

The v3 client always requests a nonce-bound v3 document. Enclaves serving only
legacy v2 documents must upgrade before using this verifier.
Remove calls to `SetNoncedAttestation`; nonce binding is mandatory in v3.
`HardwareMeasurement` is removed; the authenticated MRTD and RTMR0 are the
`MRTD` and `RTMR0` fields of the `measurement.TDX` enclave measurement.

The old `verifier/attestation`, `verifier/sigstore`, `verifier/github`, and
`verifier/config` packages are removed. Measurement types now live in
`verify/measurement`. The legacy `SetAttestationBundleURL`, `VerifyFromBundle`,
`FetchAndVerifyJSON`, `FetchAndVerifyFromURLJSON`, and `VerifyFromBundleJSON`
entry points are removed; use an explicit enclave/repository and `Verify`.
V3 verification obtains collateral from the enclave document, so it no longer
fetches reference values through the old bundle service.

For an already fetched document, use `verify.Verifier` — see [Verifying a
document you already hold](#verifying-a-document-you-already-hold).
It opens no service connection and does not enforce a cache's expiration on
the caller's behalf. Swift callers using the removed bundle APIs also need to migrate before
adopting the v3 framework.

## Verification options

Register pins and the freshness bound are fixed when a verifier is built and
cannot change afterwards. Pins are a `measurement.ExpectedSEVSNP` or
`measurement.ExpectedTDX`; a nil register leaves it to the release and platform.
Pins cannot override release or platform measurements, and `FreshnessMaxAge`
defaults to seven days.

`measurement.ParseExpectedTDX` and `ParseExpectedSEVSNP` build pins from hex,
taking the registers in order and `""` for one left unpinned. To require
exactly what an earlier verification measured, pin
`verified.EnclaveMeasurement().Expected()`.

`verify.NewVerifier` takes the config trust and a `verify.Policy`. A nil
config trust selects Tinfoil's public registry; `verify.Registries`,
`verify.ConfigSigningKeys`, `verify.ConfigAuthorizer`, `verify.EmbeddedConfig`
and `verify.EmbeddedConfigReference` select another source. `Policy.Artifacts`
selects how the runtime and platform artifacts are trusted, and a nil value
keeps the endorsements that Tinfoil's public keys approve:

```go
import (
    "time"

    "github.com/tinfoilsh/tinfoil-go/verify"
    "github.com/tinfoilsh/tinfoil-go/verify/measurement"
)

// Pin RTMR3 only; MRTD, RTMR0, RTMR1 and RTMR2 stay with the release and platform.
pins, err := measurement.ParseExpectedTDX("", "", "", "", rtmr3Hex)
if err != nil {
    return err
}
verifier, err := verify.NewVerifier(nil, verify.Policy{
    PinnedRegisters: pins,
    FreshnessMaxAge: 24 * time.Hour,
})
```

The SDK's clients build their verifiers themselves: pass the same
`verify.Policy` as `EnclaveOptions.Policy`, `RouterOptions.Policy` or
`GatewayOptions.Policy`, and name the enclave client's config trust with its
`tinfoil.Trust` argument. A gateway `ModelPin.Policy` is a `*verify.Policy`:
nil inherits `GatewayOptions.Policy`, and a non-nil policy replaces it
entirely, so that a field that it leaves unset takes the default.

## JavaScript / TypeScript / WASM

### JavaScript / TypeScript SDK

For production JavaScript/TypeScript applications, use the [tinfoil-js](https://github.com/tinfoilsh/tinfoil-js) package, which provides:
- OpenAI-compatible API with built-in verification
- Native JavaScript verification implementation
- EHBP (Encrypted HTTP Body Protocol) for end-to-end encryption
- Support for browsers, Node.js 20+, Deno, Bun, and Cloudflare Workers
- Comprehensive verification reporting with step-by-step diagnostics

```bash
npm install tinfoil
```

See the [tinfoil-js documentation](https://github.com/tinfoilsh/tinfoil-js) for usage examples.

## Auditing the Verification Code

- Document parsing and nonce/hash binding: `document/document.go`.
- Code, platform and freshness provenance: `internal/provenance/`.
- Strict platform-policy parsing: `internal/policy/`.
- CPU authentication and expectation enforcement: `internal/quote/sev/` and
  `internal/quote/tdx/`.
- End-to-end verification: `verifier.go`.
- Fetching, caching, freshness enforcement and TLS pinning: the SDK's
  `internal/enclave` package.

## Arbitrary endorsed material

The verified facts of a successful `VerifyV3` or `EnsureVerified` report retain every endorsed
`CryptoMaterial` item. Select by exact ID and format:

```go
data, ok := verified.CryptoMaterialData("host-ssh", document.KeySPKIV1Format)
if !ok {
    return fmt.Errorf("document endorses no host-ssh key")
}
// data is lowercase hex of full DER SPKI. Decode and validate the key for
// your application's protocol before binding a connection to it.
```

Unknown valid formats are preserved. The SDK does not add protocol-specific
key adapters; SSH conversion and pin installation belong to the CLI/consumer.
Use only successfully verified results and retain the expected workload and
`FreshnessExpiresAt` context. Lookup does not refresh or check expiry. Exporting
a static pin records an enrollment decision; native clients do not enforce the
attestation's expiry on subsequent connections.
