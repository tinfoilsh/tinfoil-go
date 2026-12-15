package tinfoil

import (
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/gateway"
)

// Error is an SDK error: one of the categories below and the error that
// caused it, in Err. errors.Is reports both the category and the cause, and
// errors.As finds the cause's types; errors.Unwrap can't follow an error with
// two parts, so use those instead. Its message is the category, ": ", then
// the cause, as in "attestation error: <cause>". Upstream API errors, such as
// OpenAI's, keep their own types.
//
// The caller's own cancellation is in no category. When a call stops because
// the context that the caller passed in ended, the error matches that
// context's Err() with errors.Is, possibly wrapped: net/http wraps it in a
// *url.Error, for example. A failure that came before the caller cancelled
// keeps its category, and a timeout that the SDK imposes on its own work is an
// ErrNetwork error.
type Error = errs.Error

// The categories of an Error. Check one with errors.Is, for example
// errors.Is(err, tinfoil.ErrAttestation).
var (
	// ErrConfiguration reports invalid caller arguments or client
	// configuration. Retrying won't help.
	ErrConfiguration = errs.ErrConfiguration
	// ErrNetwork reports that the client couldn't reach what it needed: a
	// network failure, a timeout or an HTTP error status while fetching
	// attestation material, or a gateway that keeps routing a request away
	// from its enclave.
	ErrNetwork = errs.ErrNetwork
	// ErrAttestation reports rejected evidence, policy, or channel binding:
	// the enclave couldn't be trusted.
	ErrAttestation = errs.ErrAttestation
)

// ErrModelNotServed reports that the gateway does not serve the model that a
// GatewayHTTPClient's request, EnsureVerified or Reverify names: the gateway
// answered 404 when the client asked it for a replica of the model. It is
// the cause of an ErrConfiguration error, so errors.Is matches both, and no
// other ErrConfiguration error matches it: a server that fronts the SDK can
// check errors.Is(err, tinfoil.ErrModelNotServed) to answer its own caller
// with 404. A client with a GatewayOptions.Catalog never reports it:
// FetchCatalog keeps only the models that have replicas under a reference
// that the client trusts, so a catalog that lacks a model doesn't tell that
// the gateway doesn't serve it.
var ErrModelNotServed = gateway.ErrModelNotServed
