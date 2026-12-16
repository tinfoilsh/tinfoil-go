# Tinfoil Go Client

[![SDK Tests](https://github.com/tinfoilsh/tinfoil-go/actions/workflows/sdk-test.yml/badge.svg)](https://github.com/tinfoilsh/tinfoil-go/actions/workflows/sdk-test.yml)
[![govulncheck](https://github.com/tinfoilsh/tinfoil-go/actions/workflows/govulncheck.yml/badge.svg)](https://github.com/tinfoilsh/tinfoil-go/actions/workflows/govulncheck.yml)
[![Documentation](https://img.shields.io/badge/docs-tinfoil.sh-blue)](https://docs.tinfoil.sh/sdk/go-sdk)

A Go client for verifiably private AI inference with Tinfoil. It wraps the [OpenAI Go client v3](https://pkg.go.dev/github.com/openai/openai-go/v3) with the same API, and before sending any request it verifies the enclave's attestation. The enclave and router clients then pin the TLS connection to the attested key, so only the verified enclave can read the request, headers included. To send their requests through your own proxy, set the `Transport` option to `tinfoil.EHBP{ProxyURL: ...}`, which encrypts request and response bodies to the attested key using [EHBP](https://docs.tinfoil.sh/resources/ehbp) but leaves the method, URL and headers visible to the proxy. The gateway clients always use EHBP, so Tinfoil's gateway sees the method, URL and headers of their requests.

## Installation

```bash
go get github.com/tinfoilsh/tinfoil-go
```

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/openai/openai-go/v3"
	"github.com/openai/openai-go/v3/option"
	"github.com/tinfoilsh/tinfoil-go"
)

func main() {
	client, err := tinfoil.NewClient(context.Background(),
		option.WithAPIKey(os.Getenv("TINFOIL_API_KEY")),
	)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}

	// Enclave verification and encryption happen automatically.
	chatCompletion, err := client.Chat.Completions.New(context.TODO(), openai.ChatCompletionNewParams{
		Messages: []openai.ChatCompletionMessageParamUnion{
			openai.UserMessage("Say this is a test"),
		},
		Model: "gpt-oss-120b", // see https://docs.tinfoil.sh/models/chat
	})
	if err != nil {
		log.Fatalf("Chat completion error: %v", err)
	}

	fmt.Println(chatCompletion.Choices[0].Message.Content)
}
```

## Prompt-Cache Scope Through an Enclave Client

The router and gateway clients scope the prompt cache of chat completion, completion and response requests with a secret: a non-empty `user_cache_secret` that the request already carries wins, then the client's `UserCacheSecret`, then a random secret that is generated once per process. That secret never leaves the client: the body's `user_cache_secret` and `cache_salt` are set to values derived from it, in place of any that the caller wrote. An `EnclaveHTTPClient` sends bodies as they are. When you point one at Tinfoil's router, for example in a service that forwards raw OpenAI-style requests, wrap its transport with `tinfoil.NewCacheSecretTransport`, which sets the fields in the same way:

```go
client, err := tinfoil.NewEnclaveHTTPClient(ctx, "inference.tinfoil.sh",
    tinfoil.ProjectPin{Project: "tinfoilsh/confidential-model-router"}, nil)
if err != nil {
    log.Fatal(err)
}
// An empty secret selects the per-process secret; pass a stable secret of
// your own for a scope that lasts across processes.
secret := ""
client.Transport = tinfoil.NewCacheSecretTransport(client.Transport, secret)
```

The wrapper sits above the attested transport, so the fields are set before the body is sealed (EHBP) or sent over the pinned connection (TLS), and it only rewrites request bodies, so the client still verifies the enclave and refuses other origins. It changes only POST requests to paths that end in `/chat/completions`, `/completions` or `/responses` whose body is one JSON object. An `OpenAIClient` doesn't send through the embedded client's `Transport`, so with one, set the field in each request, for example with `option.WithJSONSet("user_cache_secret", s)`.

## Documentation

- [Go SDK documentation](https://docs.tinfoil.sh/sdk/go-sdk) and [error handling](https://docs.tinfoil.sh/sdk/error-handling).
- Multi-user services must scope prompt caches to each end user with a per-request `user_cache_secret`, or `UserCacheSecret` in the router or gateway client's options; see [Prompt caching](https://docs.tinfoil.sh/sdk/prompt-caching). The enclave client never adds or changes `user_cache_secret` by itself; see [Prompt-cache scope through an enclave client](#prompt-cache-scope-through-an-enclave-client).
- `tinfoil.NewEnclaveHTTPClient` returns a client for one enclave that embeds an `*http.Client` for requests to it; `tinfoil.NewGatewayHTTPClient` returns one that seals each request to a verified replica of its model through Tinfoil's gateway. A gateway client serves the models that its `ModelPins` name. A model pinned to a project is served from that project, such as `tinfoil.ModelPin{Project: "tinfoil-inference/<name>@<revision>"}`, verified against the complete reference in Tinfoil's public registry as a `ProjectPin` is; a request fails with an `ErrAttestation` error, before any replica is contacted, when the gateway names another project. A model pinned with `ModelPin.Repo` is served from the GitHub repository that the pin names instead, and its replicas are verified against that repository alone, as a `RepoPin` is. `Repo` is deprecated: a repository pin matches only v2 collateral, Tinfoil's model enclaves attest through `tinfoil-inference` projects, and `Repo` will be removed with v2. A pin names exactly one of `Project` and `Repo`, and neither is satisfied by a replica that attests through the other namespace under the same name. A gateway client serves a model without a pin only from the `tinfoil-inference` config registry project that the gateway names for it; a request for a model that the gateway serves from anything else fails with an `ErrConfiguration` error. When the gateway itself refuses to select a replica for a request, for example with a `404` for a model that it does not serve, its answer is that request's response, which an `OpenAIClient` reports as an API error. The gateway constructors are experimental and may change in a later release. Each checks its configuration before it returns, so a misconfigured client fails at construction: the enclave client verifies its enclave, and the gateway client, which does no network I/O when it is created, asks the gateway for a replica of a model and verifies it on the model's first request. A request for the model list is sent to the gateway as it is. `tinfoil.NewRouterHTTPClient` discovers and verifies Tinfoil's router the same way, and returns a `RouterHTTPClient` configured by `RouterOptions`. All three take a [`verify.Policy`](verify/README.md#verification-options) in their options to pin registers or set freshness, a `VerificationCheck` that can reject a verified enclave by its `verify.VerifiedFacts`, and an `OnVerificationAttempt` callback that sees every verification attempt. `tinfoil.NewOpenAIClient(httpClient, opts...)` builds an OpenAI client on top of any of the three, without further network I/O; `opts` are openai-go's request options, such as `option.WithAPIKey(key)`, and may include `tinfoil.WithAPIPath(path)`. Its base URL is the API path (`/v1/` by default) joined under the HTTP client's `BaseURL()`: the proxy URL or the enclave's origin, or the gateway's `URL`, which is the gateway's origin (`https://inference-gateway.tinfoil.sh/` by default) or the URL that it is mounted under, never the API path. The SDK sets the base URL after the OpenAI options, so an `option.WithBaseURL` has no effect; pass `tinfoil.WithAPIPath` to the constructor to change the path. It configures the client, so passing it to a request method fails that request.
- Connections that the `TLS` transport pins to the attested key, including the retry after re-verification and WebSocket upgrades to the enclave, offer only TLS 1.3 and the hybrid post-quantum key exchange groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, so a handshake with an enclave that doesn't support TLS 1.3 or any of these groups fails with an `ErrNetwork` error. The SDK sets this on the pinned transport that it builds and changes nothing process-wide: pinned connections take the proxy, dialer, connection-pool and root certificate settings and the certificate verification callbacks of `http.DefaultTransport`, but not its TLS version or key exchange settings. Every other connection that the SDK opens, such as the attestation fetch, router discovery, relays, the gateway catalog and EHBP requests, keeps the TLS settings of `http.DefaultTransport`, whose Go defaults already offer `X25519MLKEM768`.
- An enclave's attestation endorses an HPKE key as its `hpke` item, and may endorse a second, post-quantum one as its `hpke-pq` item. EHBP seals request bodies to the `hpke-pq` key when there is one, and otherwise to the `hpke` key, with the KEM that the key's format names: DHKEM(X25519, HKDF-SHA256) for an `https://tinfoil.sh/key/x25519-hpke/v1` key, or the hybrid post-quantum MLKEM768-X25519 (X-Wing) for an `https://tinfoil.sh/key/mlkem768-x25519-hpke/v1` key. An `hpke-pq` key is always in the MLKEM768-X25519 format. The client never takes the key or the KEM from the enclave's EHBP key discovery. A document with an `hpke` key in any other format, or with an `hpke-pq` key in any format but MLKEM768-X25519, fails verification with an `ErrAttestation` error under either transport. A document without an `hpke` item works with the `TLS` transport, but an EHBP request to it fails with an `ErrAttestation` error before anything is sent, even when the document endorses an `hpke-pq` key. A hybrid key that EHBP would seal to, and whose ML-KEM-768 part fails the encapsulation key check of FIPS 203, fails with an `ErrAttestation` error before anything is sent; a failed `hpke-pq` key is never a reason to seal to the `hpke` key instead. Every platform that Go supports implements MLKEM768-X25519, so the client always seals to the `hpke-pq` key when the enclave endorses one.
- The enclave clients take a required `tinfoil.Trust` that names who vouches for the enclave's config: `RepoPin` (a GitHub repository, v2 collateral), `ProjectPin` (a config registry project, v3 collateral), `SignedBy` (your own config signing keys), `AuthorizedBy` (a callback that approves each config), `EmbeddedConfig` (the exact config bytes) or `EitherPin` (a repository and a project, both required, that accepts v2 collateral for the repository or v3 collateral for the project, for the move from v2 to v3 collateral):

  ```go
  client, err := tinfoil.NewEnclaveHTTPClient(ctx, "inference.tinfoil.sh",
      tinfoil.ProjectPin{Project: "tinfoilsh/confidential-model-router"},
      &tinfoil.EnclaveOptions{Policy: verify.Policy{FreshnessMaxAge: 24 * time.Hour}})
  ```

  A `ProjectPin` with nil `RegistryIDs` trusts Tinfoil's public registry; a non-empty list trusts exactly the registries that it names, and an empty but non-nil list is an `ErrConfiguration` error.
- Every verification produces a `verify.VerificationReport` that lists the four verification steps (envelope, provenance, quote and policy) and what each one established. The enclave and router clients' `EnsureVerified` and `Reverify` return it. Without I/O, `CurrentVerification()` returns the report of the verification that the client's requests are bound to now, and `LastVerificationAttempt()` returns the most recent attempt: its report, or the error that the client reported for it. When the verifier rejects a document, the client's `ErrAttestation` error wraps a `*verify.VerificationError` whose `Report` shows the step that failed, next to what the earlier steps established:

  ```go
  _, err := client.EnsureVerified(ctx)
  var rejected *verify.VerificationError
  if errors.As(err, &rejected) {
      for _, step := range rejected.Report.Steps {
          fmt.Println(step.Layer, step.Status, step.Message)
      }
  }
  ```

  `OnVerificationAttempt(host, report, err)` is called once for every attempt, including retries, re-verification after a key rotation and each router that discovery tries. An attempt that fails before the verifier runs, such as a fetch that fails with an `ErrNetwork` error, has no report. Channel keys come only from a report's `VerifiedFacts`; a failed report holds key fingerprints only, which are unverified.
- The clients split the verification in use from the attempts that produced it:

  | Call | I/O | Returns |
  |---|---|---|
  | `EnsureVerified(ctx)` | Only if needed | The report of a verification that is valid now, verifying first if the cached one has expired or been discarded |
  | `Reverify(ctx)` | Always | The report of a new verification, or its error |
  | `CurrentVerification()` | None | The report of the verification that requests are bound to now: fresh and not discarded. `nil` before the first success, after an `ErrAttestation` failure discarded it, and once it has expired |
  | `LastVerificationAttempt()` | None | The most recent attempt: its report if it passed, its error if it failed |
  | `OnVerificationAttempt` option | Push | Each attempt as it is decided, failed attempts included |

  The two getters differ after a `Reverify` that fails for a reason other than attestation, such as an `ErrNetwork` error: `LastVerificationAttempt()` returns the error, while `CurrentVerification()` still returns the cached report, under which requests still go through until it expires. A `Reverify` that fails with an `ErrAttestation` error discards the cached verification, so `CurrentVerification()` returns `nil` and the next request verifies again.

  - Health and readiness checks call `EnsureVerified`. It returns at once while the cached verification is valid, and verifies when it isn't. Clients don't verify again in the background, so `CurrentVerification()` is `nil` between the expiry of a verification and the next request; don't treat that as a failure.
  - Status displays show `CurrentVerification()` for the verification in use, and `LastVerificationAttempt()` for the outcome of the latest attempt, which may be a failure.
  - Live status and logging use `OnVerificationAttempt`, which sees every attempt, including retries that `LastVerificationAttempt()` has already moved past.

  The gateway client verifies each model's replicas separately. Its `EnsureVerified(ctx, model)` and `Reverify(ctx, model)` take the model, and `Reverify` verifies again the replica that `EnsureVerified` would return for it. When that replica fails with an `ErrAttestation` error, its verification is discarded and `Reverify` moves on to the next replica, as `EnsureVerified` then does; when no replica passes or keeps a valid verification, it returns the last failure. `Replicas()` returns an entry for each replica that the client has tried to verify and still keeps, with its host, the models requested through it, its trusted reference and pinned model, `Current`, which follows `CurrentVerification()`'s rule for that replica, and `LastAttempt`, a `VerificationAttempt` that holds the replica's last attempt as a `Report` or an `Err`.
- A report serializes to one JSON form that every Tinfoil SDK writes, for showing it or passing it on, for example from a proxy to a browser: `json.Marshal(report)` gives snake_case members with a `schema_version`, the steps, exactly one of `verified_facts` and `partial_facts`, and the metadata, with lowercase hex and RFC 3339 times in UTC. A report from one of this package's clients names the host that the client contacted in `metadata.host` (the chosen router, or the gateway replica), so a proxy that passes a report on needn't add the host itself; the host is what the client connected to, not an attested fact. A report from the verifier itself, or from the gomobile bridge, which verifies a document without knowing where it came from, has no `metadata.host`. `verify.ReportSchemaVersion` is the version that it writes, and `json.Marshal` of `*verify.VerifiedFacts` gives the `verified_facts` object on its own. The form is export only: nothing parses it back into a report or into verified facts. The JSON never authorizes anything, since anyone can write it, so a client binds a channel only to the `VerifiedFacts` of a verification that it ran itself, never to a key that it read from the JSON.

  ```go
  report, err := client.EnsureVerified(ctx)
  if err == nil {
      body, _ := json.Marshal(report) // for display or transport only
      w.Write(body)
  }
  ```
- All OpenAI methods and types are unchanged; see the [OpenAI Go client documentation](https://pkg.go.dev/github.com/openai/openai-go/v3).

## Reaching Only Your Own Origin

By default, a client fetches attestation documents directly from enclaves, and the router client fetches each candidate router, together with that router's attestation document, from `https://atc.tinfoil.sh/router-attestation`. To have a client reach only your own origin, for example under a strict content security policy in a browser, or so that enclaves never see your users' IP addresses, serve three endpoints under one URL and point the client at them:

```go
const origin = "https://app.example/tinfoil"
client, err := tinfoil.NewRouterHTTPClient(ctx, &tinfoil.RouterOptions{
    Transport:              tinfoil.EHBP{ProxyURL: origin},
    FetchAttestation:       tinfoil.AttestationRelay{URL: origin},
    FetchRouterAttestation: tinfoil.RouterAttestationRelay{URL: origin},
})
```

| The client sends | Your server forwards it to |
|---|---|
| `GET {URL}/.well-known/tinfoil-attestation?nonce={hex}&enclave={host}` | `GET https://{host}/.well-known/tinfoil-attestation?nonce={hex}`, returning the body unchanged |
| `GET {URL}/router-attestation?nonce={hex}[&exclude={hosts}]` | `GET https://atc.tinfoil.sh/router-attestation` with the same query, returning the status, the body and the `Tinfoil-Router-Host` header unchanged |
| Any other request under `{URL}`, such as `{URL}/v1/chat/completions` | The enclave that its `X-Tinfoil-Enclave-Url` header names, at the path that follows `{URL}` |

Each option also works alone, and `EnclaveOptions` takes `FetchAttestation` too. For anything else, such as your own transport, pass an `AttestationFetcherFunc` or a `RouterAttestationFetcherFunc`. The client verifies every document as it verifies one that it fetched itself, so the relays can make verification fail but can't make an enclave pass. A router that fails verification is excluded from the next router fetch, and a router fetch that fails ends discovery with the fallback, `inference.tinfoil.sh`. Two things remain trusted: the router source, because an attestation document doesn't name the host that serves it, so with EHBP a host that the source pairs with another router's document receives the request headers, including the API key, although not the bodies; and your server, which sees those headers anyway. Forward attestation requests only to enclave hosts that you expect, so that the relay isn't an open proxy.

## Development

Run `go test -race ./...` for local tests. Live tests require explicit opt-in: set `TINFOIL_API_KEY`, `TINFOIL_ENCLAVE`, and `TINFOIL_REPO`, then run:

```sh
RUN_TINFOIL_INTEGRATION=true go test -race -count=1 -timeout 5m -run '^TestLive' ./...
```

## Reporting Vulnerabilities

Please report security vulnerabilities by either:

- Emailing [security@tinfoil.sh](mailto:security@tinfoil.sh)
- Opening an issue on GitHub on this repository

We aim to respond to (legitimate) security reports within 24 hours.
