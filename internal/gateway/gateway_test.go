package gateway

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-go/internal/cachesecret"
	"github.com/tinfoilsh/tinfoil-go/internal/enclave"
	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/testutil"
	"github.com/tinfoilsh/tinfoil-go/internal/transport"
	"github.com/tinfoilsh/tinfoil-go/internal/verifytest"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func staticCatalog(catalog Catalog) func(context.Context) (Catalog, error) {
	return func(context.Context) (Catalog, error) { return catalog, nil }
}

func newResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

const (
	sealTestModel   = "test-model"
	sealTestInitial = "initial.example"
)

// sealTestPolicy pins sealTestModel to the repository that the seal tests'
// catalogs name.
var sealTestPolicy = gatewayPolicy{pins: map[string]pinnedModel{sealTestModel: {repo: "tinfoilsh/test"}}}

// sealTestTransport serves each replica through the transport connect returns
// for its host. Like a transport verifying, a replica calls connect until it
// succeeds, then reuses the result.
func sealTestTransport(connect func(host string) (http.RoundTripper, error)) *Transport {
	return &Transport{
		policy: sealTestPolicy,
		build: func(r replica) (*verifiedReplicaTransport, error) {
			var mu sync.Mutex
			var verified http.RoundTripper
			return &verifiedReplicaTransport{
				transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					mu.Lock()
					defer mu.Unlock()
					return verified.RoundTrip(req)
				}),
				ensureVerified: func(context.Context) (*verify.VerificationReport, error) {
					mu.Lock()
					defer mu.Unlock()
					if verified == nil {
						transport, err := connect(r.host)
						if err != nil {
							return nil, err
						}
						verified = transport
					}
					return nil, nil
				},
			}, nil
		},
		catalog: staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: []string{sealTestInitial}}}),
	}
}

func sealMismatch(enclave string) *http.Response {
	resp := newResponse(http.StatusPreconditionFailed, "")
	resp.Header.Set(sealHeader, enclave)
	return resp
}

func TestSealRerouteIsPerRequest(t *testing.T) {
	verificationErr := errors.New("verification failed")
	var nextBuilds, initialHits int
	seal := sealTestTransport(func(host string) (http.RoundTripper, error) {
		if host != sealTestInitial {
			nextBuilds++
			if nextBuilds == 1 {
				return nil, verificationErr
			}
		}
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if host == sealTestInitial {
				initialHits++
				return sealMismatch("next.example"), nil
			}
			return newResponse(http.StatusNoContent, ""), nil
		}), nil
	})
	get := func() (*http.Response, error) {
		req, err := http.NewRequest(http.MethodGet, "https://gateway.example/reroute", nil)
		require.NoError(t, err)
		req.Header.Set(modelHeader, sealTestModel)
		return seal.RoundTrip(req)
	}
	_, err := get()
	require.ErrorIs(t, err, verificationErr)
	for range 2 {
		resp, err := get()
		require.NoError(t, err)
		resp.Body.Close()
	}
	require.Equal(t, 3, initialHits, "every request starts from its own pick, not the last reroute")
	require.Equal(t, 2, nextBuilds, "a failed verification is retried, a successful one is reused")
}

type sealTestBody struct {
	io.Reader
	reads, closes int
}

func (b *sealTestBody) Read(p []byte) (int, error) {
	b.reads++
	return b.Reader.Read(p)
}

func (b *sealTestBody) Close() error {
	b.closes++
	return nil
}

func TestSealRefusesUpgradesBeforeTouchingReplicas(t *testing.T) {
	tr := sealTestTransport(func(string) (http.RoundTripper, error) {
		t.Error("an upgrade reached a replica")
		return nil, errors.New("unreachable")
	})
	tr.catalog = func(context.Context) (Catalog, error) {
		t.Error("an upgrade read the catalog")
		return nil, errors.New("unreachable")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://gateway.example/v1/realtime?model="+sealTestModel, nil)
	req.Header.Set(modelHeader, sealTestModel)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	_, err := tr.RoundTrip(req)
	require.ErrorIs(t, err, errs.ErrConfiguration)
	require.ErrorContains(t, err, "WebSocket")
}

func TestSealUploadReplay(t *testing.T) {
	const payload = "upload contents"
	replayErr := errors.New("cannot reopen upload")
	for _, tc := range []struct {
		name      string
		getBody   bool
		replayErr error
	}{
		{name: "replays", getBody: true},
		{name: "no GetBody"},
		{name: "GetBody fails", getBody: true, replayErr: replayErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := &sealTestBody{Reader: strings.NewReader(payload)}
			replayed := &sealTestBody{Reader: strings.NewReader(payload)}
			responseBody := &sealTestBody{Reader: strings.NewReader("")}
			var attempts int
			seal := sealTestTransport(func(host string) (http.RoundTripper, error) {
				return roundTripFunc(func(req *http.Request) (*http.Response, error) {
					defer req.Body.Close()
					attempts++
					if host == sealTestInitial {
						require.Same(t, original, req.Body)
						require.Zero(t, original.reads, "headers must reach the transport before the upload is read")
						resp := sealMismatch("next.example")
						resp.Body = responseBody
						return resp, nil
					}
					require.Same(t, replayed, req.Body)
					body, err := io.ReadAll(req.Body)
					require.NoError(t, err)
					require.Equal(t, payload, string(body))
					return newResponse(http.StatusNoContent, ""), nil
				}), nil
			})
			req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/audio/transcriptions", original)
			require.NoError(t, err)
			req.Header.Set("Content-Type", "multipart/form-data; boundary=test")
			req.Header.Set(modelHeader, sealTestModel)
			if tc.getBody {
				req.GetBody = func() (io.ReadCloser, error) {
					if tc.replayErr != nil {
						return nil, tc.replayErr
					}
					return replayed, nil
				}
			}
			resp, err := seal.RoundTrip(req)
			require.Equal(t, 1, original.closes)
			switch {
			case !tc.getBody:
				require.NoError(t, err)
				require.Equal(t, http.StatusPreconditionFailed, resp.StatusCode)
				require.Equal(t, 1, attempts)
				require.Zero(t, responseBody.closes, "the caller owns the returned response")
				resp.Body.Close()
			case tc.replayErr != nil:
				require.ErrorIs(t, err, tc.replayErr)
				testutil.RequireCategory(t, err, errs.ErrNetwork)
				require.Nil(t, resp)
				require.Equal(t, 1, attempts)
				require.Equal(t, 1, responseBody.closes)
			default:
				require.NoError(t, err)
				require.Equal(t, http.StatusNoContent, resp.StatusCode)
				require.Equal(t, 2, attempts)
				require.Equal(t, 1, responseBody.closes)
				require.Equal(t, 1, replayed.closes)
				resp.Body.Close()
			}
		})
	}
}

// The cache salt and prefix of SPEC §14.7.4's vector: secret test-secret,
// Authorization: Bearer test-api-key, and specCacheBody, whose
// prompt_cache_key lets a prompt under the floor carry its prefix.
const (
	specCacheBody   = `{"model":"test-model","prompt_cache_key":"spec","messages":[{"role":"user","content":"hello"}]}`
	specCacheSalt   = "DpKycpNLBpMrAyjpNCVBx66rSpZVwsZJPz5Ty66bBy8"
	specCachePrefix = "bb740d0959bbedefd64313c549e35475238b35a15920b0e05745a5e7a1895ec0"
)

func TestSealJSONRoutingPreservesInjectedBodyAcrossRetries(t *testing.T) {
	for _, contentType := range []string{"application/json", "application/json; charset=utf-8"} {
		t.Run("contentType="+contentType, func(t *testing.T) {
			var bodies, prefixes, urls []string
			seal := sealTestTransport(func(host string) (http.RoundTripper, error) {
				return roundTripFunc(func(req *http.Request) (*http.Response, error) {
					defer req.Body.Close()
					body, err := io.ReadAll(req.Body)
					require.NoError(t, err)
					bodies = append(bodies, string(body))
					urls = append(urls, req.URL.String())
					require.Equal(t, "test-model", req.Header.Get(modelHeader))
					require.Equal(t, host, req.Header.Get(sealHeader))
					prefixes = append(prefixes, req.Header.Get(cachePrefixHeader))
					if host == sealTestInitial {
						return sealMismatch("next.example"), nil
					}
					return newResponse(http.StatusNoContent, ""), nil
				}), nil
			})
			seal.secret = "test-secret"
			// A gateway mounted under a path: the cache salt is still derived,
			// and the re-sealed request goes to the same URL.
			const target = "https://gateway.example/mount/v1/chat/completions"
			req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(specCacheBody))
			require.NoError(t, err)
			req.Header.Set("Content-Type", contentType)
			req.Header.Set("Authorization", "Bearer test-api-key")
			resp, err := seal.RoundTrip(req)
			require.NoError(t, err)
			resp.Body.Close()
			require.Len(t, bodies, 2)
			require.Equal(t, bodies[0], bodies[1])
			require.Equal(t, []string{target, target}, urls, "a seal redirect retries the same URL")
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(bodies[0]), &fields))
			require.NotContains(t, fields, cachesecret.Field)
			require.JSONEq(t, `"`+specCacheSalt+`"`, string(fields[cacheSaltField]))
			require.Equal(t, specCachePrefix, prefixes[0])
			require.Equal(t, prefixes[0], prefixes[1])
			require.Empty(t, req.Header.Get(modelHeader))
			require.Empty(t, req.Header.Get(cachePrefixHeader))
			require.Empty(t, req.Header.Get(sealHeader))
		})
	}
}

func TestSealFallsOverToAReplicaThatVerifies(t *testing.T) {
	hosts := []string{"a.example", "b.example", "c.example"}
	order := rank(hosts, specCachePrefix, "")
	failure := errors.New("verification failed")
	var verified, sent []string
	seal := sealTestTransport(func(host string) (http.RoundTripper, error) {
		verified = append(verified, host)
		if host != order[2] {
			return nil, failure
		}
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.Body.Close()
			sent = append(sent, req.Header.Get(sealHeader))
			return newResponse(http.StatusNoContent, ""), nil
		}), nil
	})
	seal.catalog = staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: hosts}})
	seal.secret = "test-secret"
	req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/chat/completions", strings.NewReader(specCacheBody))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-api-key")
	resp, err := seal.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, order, verified, "replicas are verified in rank order until one passes")
	require.Equal(t, []string{order[2]}, sent, "the request is sealed only to a replica that verified")
}

// sealCacheScope sends body through a gateway transport whose client-level
// secret is clientSecret, and returns the cache_salt and cache prefix the
// replica received.
func sealCacheScope(t *testing.T, clientSecret, authorization, body string) (json.RawMessage, string) {
	t.Helper()
	return sealCacheScopeAt(t, "/v1/chat/completions", clientSecret, authorization, body)
}

// sealCacheScopeAt is sealCacheScope for a request to path.
func sealCacheScopeAt(t *testing.T, path, clientSecret, authorization, body string) (json.RawMessage, string) {
	t.Helper()
	var fields map[string]json.RawMessage
	var prefix string
	seal := sealTestTransport(func(string) (http.RoundTripper, error) {
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			require.NoError(t, json.NewDecoder(req.Body).Decode(&fields))
			prefix = req.Header.Get(cachePrefixHeader)
			return newResponse(http.StatusNoContent, ""), nil
		}), nil
	})
	seal.secret = clientSecret
	req, err := http.NewRequest(http.MethodPost, "https://gateway.example"+path, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := seal.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.NotContains(t, fields, cachesecret.Field, "the secret never leaves the client")
	return fields[cacheSaltField], prefix
}

func TestSealPerRequestCacheSecretOverridesClientSecret(t *testing.T) {
	gotSalt, gotPrefix := sealCacheScope(t, "client-secret", "Bearer test-api-key", `{"model":"test-model","user_cache_secret":"end-user"}`)
	wantSalt, wantPrefix := sealCacheScope(t, "end-user", "Bearer test-api-key", `{"model":"test-model"}`)
	require.Equal(t, wantSalt, gotSalt)
	require.Equal(t, wantPrefix, gotPrefix)
	clientSalt, _ := sealCacheScope(t, "client-secret", "Bearer test-api-key", `{"model":"test-model"}`)
	require.NotEqual(t, clientSalt, gotSalt)
}

func TestSealCacheScopeUsesTheBearerCredential(t *testing.T) {
	for _, authorization := range []string{"Bearer test-api-key", "bearer test-api-key", " BEARER  test-api-key "} {
		salt, prefix := sealCacheScope(t, "test-secret", authorization, specCacheBody)
		require.JSONEq(t, `"`+specCacheSalt+`"`, string(salt), "%q", authorization)
		require.Equal(t, specCachePrefix, prefix, "%q", authorization)
	}

	noKeySalt, noKeyPrefix := sealCacheScope(t, "test-secret", "", specCacheBody)
	for _, authorization := range []string{"Basic test-api-key", "Bearertest-api-key", "Bearer"} {
		salt, prefix := sealCacheScope(t, "test-secret", authorization, specCacheBody)
		require.Equal(t, noKeySalt, salt, "%q carries no Bearer credential", authorization)
		require.Equal(t, noKeyPrefix, prefix, "%q carries no Bearer credential", authorization)
	}

	otherSalt, otherPrefix := sealCacheScope(t, "test-secret", "Bearer other-api-key", specCacheBody)
	for _, salt := range []json.RawMessage{noKeySalt, otherSalt} {
		require.NotEqual(t, `"`+specCacheSalt+`"`, string(salt), "each API key scopes its own cache")
	}
	for _, prefix := range []string{noKeyPrefix, otherPrefix} {
		require.NotEqual(t, specCachePrefix, prefix, "each API key routes on its own prefix")
	}
	require.NotEqual(t, noKeySalt, otherSalt, "each API key scopes its own cache")
	require.NotEqual(t, noKeyPrefix, otherPrefix, "each API key routes on its own prefix")
}

// A header and a payload that make an access token of the subject
// test-api-key, the credential of the vector above.
const (
	specTokenHeader  = `{"alg":"ES256","typ":"at+jwt"}`
	specTokenPayload = `{"sub":"test-api-key"}`
)

// compactToken joins a header and a payload, each encoded in unpadded
// base64url, and a third part that is taken as it is.
func compactToken(header, payload, signature string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + signature
}

// specScopeOf derives, without the transport, the cache salt and the cache
// prefix of specCacheBody under the secret test-secret for identity.
func specScopeOf(t *testing.T, identity string) (salt, prefix string) {
	t.Helper()
	derive := func(info string) []byte {
		key, err := hkdf.Key(sha256.New, []byte("test-secret"), []byte(identity), info, sha256.Size)
		require.NoError(t, err)
		return key
	}
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(specCacheBody), &fields))
	mac := hmac.New(sha256.New, derive(cacheRouteDomainTag))
	mac.Write(prefixInput("/v1/chat/completions", fields))
	return base64.RawURLEncoding.EncodeToString(derive(cacheSaltDomainTag)), hex.EncodeToString(mac.Sum(nil))
}

// The cache salt and the cache prefix are derived for the subject of an
// access token, so that a renewed token keeps both, and for the credential
// itself when it is anything else. The fixed values are the vectors of the
// client specification.
func TestSealCacheScopeUsesAnAccessTokensSubject(t *testing.T) {
	const signature = "c2lnbmF0dXJl"
	salt, prefix := specScopeOf(t, "test-api-key")
	require.Equal(t, []string{specCacheSalt, specCachePrefix}, []string{salt, prefix}, "the derivation that this test repeats is the transport's")

	for name, token := range map[string]string{
		"the type at+jwt": "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkiLCJleHAiOjF9.c2lnbmF0dXJl",
		"the type application/AT+JWT, other claims and another signature": "eyJhbGciOiJFUzI1NiIsInR5cCI6ImFwcGxpY2F0aW9uL0FUK0pXVCJ9.eyJleHAiOjIsInN1YiI6InRlc3QtYXBpLWtleSJ9.YW5vdGhlciBzaWduYXR1cmU",
		"another signature alone": compactToken(specTokenHeader, specTokenPayload, "YW5vdGhlcg"),
	} {
		salt, prefix := sealCacheScope(t, "test-secret", "Bearer "+token, specCacheBody)
		require.JSONEq(t, `"`+specCacheSalt+`"`, string(salt), "%s: the salt of the subject", name)
		require.Equal(t, specCachePrefix, prefix, "%s: the prefix of the subject", name)
	}

	otherSalt, otherPrefix := sealCacheScope(t, "test-secret", "Bearer other-api-key", specCacheBody)
	tokenSalt, tokenPrefix := sealCacheScope(t, "test-secret", "Bearer "+compactToken(specTokenHeader, `{"sub":"other-api-key"}`, signature), specCacheBody)
	require.Equal(t, otherSalt, tokenSalt, "another subject scopes its own cache")
	require.Equal(t, otherPrefix, tokenPrefix, "another subject routes on its own prefix")

	const typedJWT = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0LWFwaS1rZXkifQ.c2lnbmF0dXJl"
	jwtSalt, _ := sealCacheScope(t, "test-secret", "Bearer "+typedJWT, specCacheBody)
	require.JSONEq(t, `"wS6mF4GzU9UiBmthT1fFGDhL0PAgBaPW2pGIs1BID9k"`, string(jwtSalt), "a token of the type JWT is a credential like any other")

	for name, credential := range map[string]string{
		"a type that is not at+jwt":          typedJWT,
		"an empty third part":                compactToken(specTokenHeader, specTokenPayload, ""),
		"a third part that is not base64url": compactToken(specTokenHeader, specTokenPayload, "c2lnbmF0dXJl*"),
		"a padded third part":                compactToken(specTokenHeader, specTokenPayload, "c2k="),
		"two parts":                          strings.TrimSuffix(compactToken(specTokenHeader, specTokenPayload, ""), "."),
		"four parts":                         compactToken(specTokenHeader, specTokenPayload, signature+"."+signature),
		"a header that is not JSON":          compactToken("not JSON", specTokenPayload, signature),
		"a header without a type":            compactToken(`{"alg":"ES256"}`, specTokenPayload, signature),
		"a type under another name":          compactToken(`{"TYP":"at+jwt"}`, specTokenPayload, signature),
		"a payload without a subject":        compactToken(specTokenHeader, `{"exp":1}`, signature),
		"an empty subject":                   compactToken(specTokenHeader, `{"sub":""}`, signature),
		"a subject that is not a string":     compactToken(specTokenHeader, `{"sub":7}`, signature),
		"a payload that is not an object":    compactToken(specTokenHeader, `["sub"]`, signature),
	} {
		salt, prefix := sealCacheScope(t, "test-secret", "Bearer "+credential, specCacheBody)
		wantSalt, wantPrefix := specScopeOf(t, credential)
		require.JSONEq(t, `"`+wantSalt+`"`, string(salt), "%s: the salt of the credential itself", name)
		require.Equal(t, wantPrefix, prefix, "%s: the prefix of the credential itself", name)
	}
}

func TestGatewayReplicasNamesReplicaHosts(t *testing.T) {
	seal := &Transport{}
	failure := errors.New("verification failed")
	for _, host := range []string{"c.example", "b.example", "a.example"} {
		verified := verifytest.NewReport(verifytest.Fields{ConfigRepo: "tinfoilsh/model"})
		seal.enclaves.loadOrStore(replica{host: host, ref: "tinfoilsh/model"}, &verifiedReplicaTransport{
			currentVerification: func() *verify.VerificationReport {
				if host == "a.example" {
					return verified
				}
				return nil
			},
			lastVerification: func() (*verify.VerificationReport, error) {
				switch host {
				case "b.example":
					return nil, failure
				case "c.example":
					return nil, nil // never attempted
				}
				return verified, nil
			},
		})
	}
	got := seal.Replicas()
	require.Len(t, got, 2, "a replica with no attempt has no entry")
	require.Equal(t, "a.example", got[0].Host)
	require.NotNil(t, got[0].Current)
	require.NotNil(t, got[0].LastAttempt.Report)
	require.NoError(t, got[0].LastAttempt.Err)
	require.Equal(t, "b.example", got[1].Host)
	require.Nil(t, got[1].Current)
	require.Nil(t, got[1].LastAttempt.Report)
	require.Same(t, failure, got[1].LastAttempt.Err, "a failed replica keeps its error")
}

// Each replica's entry holds its own last attempt, through the transports
// that the gateway builds, and every attempt is reported with its replica's
// host.
func TestGatewayReplicasKeepTheirOwnLastAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rejected := errs.Attestation(verifytest.Rejected("report signature is invalid"))
		var mu sync.Mutex
		var hosts []string
		onVerification := func(host string, _ *verify.VerificationReport, _ error) {
			mu.Lock()
			defer mu.Unlock()
			hosts = append(hosts, host)
		}
		hostsOrder := []string{"a.example", "b.example"}
		order := rank(hostsOrder, sealTestModel, "")
		bad, good := order[0], order[1]
		seal := &Transport{
			policy:  sealTestPolicy,
			catalog: staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: hostsOrder}}),
			build: func(r replica) (*verifiedReplicaTransport, error) {
				e := enclave.NewForTest(r.host, func() (*verify.VerificationReport, error) {
					if r.host == bad {
						return nil, rejected
					}
					return verifytest.NewReport(verifytest.Fields{CodeTag: r.host, FreshnessExpiresAt: time.Now().Add(time.Hour), CryptoMaterial: []document.CryptoMaterialItem{
						{ID: document.CryptoMaterialIDTLS, Format: document.KeySPKIFPSHA256V1Format, Data: "aa"},
						{ID: document.CryptoMaterialIDHPKE, Format: document.KeyX25519HPKEV1Format, Data: strings.Repeat("11", 32)},
					}}), nil
				}, onVerification)
				keyed := transport.WithEHBP(nil, e)
				return newReplicaTransport(keyed, keyed), nil
			},
		}
		got, err := seal.EnsureVerified(context.Background(), sealTestModel)
		require.NoError(t, err)
		require.Equal(t, good, got.VerifiedFacts.CodeTag())
		requireReportHost(t, good, got)

		entries := seal.Replicas()
		require.Len(t, entries, 2)
		byHost := map[string]ReplicaVerification{entries[0].Host: entries[0], entries[1].Host: entries[1]}
		require.Nil(t, byHost[bad].Current)
		require.Nil(t, byHost[bad].LastAttempt.Report)
		var verr *verify.VerificationError
		require.ErrorAs(t, byHost[bad].LastAttempt.Err, &verr, "the verifier's error and report are reachable")
		requireReportHost(t, bad, verr.Report)
		require.NoError(t, byHost[good].LastAttempt.Err)
		require.Equal(t, good, byHost[good].LastAttempt.Report.VerifiedFacts.CodeTag())
		requireReportHost(t, good, byHost[good].LastAttempt.Report)
		require.Equal(t, byHost[good].LastAttempt.Report, byHost[good].Current)
		requireReportHost(t, good, byHost[good].Current)
		mu.Lock()
		defer mu.Unlock()
		require.Equal(t, []string{bad, bad, good}, hosts, "the bad replica's verification has one retry")
	})
}

func TestGatewayEnsureVerifiedFallsOver(t *testing.T) {
	verified := verifytest.NewReport(verifytest.Fields{ConfigRepo: "tinfoilsh/test"})
	failure := errors.New("verification failed")
	hosts := []string{"a.example", "b.example", "c.example"}
	order := rank(hosts, sealTestModel, "")
	buildFails, expired := order[0], order[1]
	catalog := staticCatalog(Catalog{sealTestModel: {Repo: "tinfoilsh/test", Hosts: hosts}})
	newGateway := func(attempts *[]string, build func(replica) (*verifiedReplicaTransport, error)) *Transport {
		return &Transport{policy: sealTestPolicy, catalog: catalog, build: func(r replica) (*verifiedReplicaTransport, error) {
			*attempts = append(*attempts, r.host)
			return build(r)
		}}
	}

	var attempts []string
	seal := newGateway(&attempts, func(r replica) (*verifiedReplicaTransport, error) {
		switch r.host {
		case buildFails:
			return nil, failure
		case expired:
			return &verifiedReplicaTransport{ensureVerified: func(context.Context) (*verify.VerificationReport, error) { return nil, failure }}, nil
		}
		return &verifiedReplicaTransport{ensureVerified: func(context.Context) (*verify.VerificationReport, error) { return verified, nil }}, nil
	})
	got, err := seal.EnsureVerified(context.Background(), sealTestModel)
	require.NoError(t, err)
	require.Same(t, verified, got)
	require.Equal(t, order, attempts, "replicas are tried in the model's fixed order until one verifies")

	attempts = nil
	unreachable := newGateway(&attempts, func(replica) (*verifiedReplicaTransport, error) { return nil, failure })
	_, err = unreachable.EnsureVerified(context.Background(), sealTestModel)
	require.ErrorIs(t, err, failure)
	require.Equal(t, order, attempts)

	attempts = nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = newGateway(&attempts, func(replica) (*verifiedReplicaTransport, error) { return nil, failure }).EnsureVerified(ctx, sealTestModel)
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, attempts, "a done context stops before any replica is built")
}

func TestGatewayKeepsOneTransportPerReplica(t *testing.T) {
	arrived, proceed := make(chan struct{}, 2), make(chan struct{})
	seal := &Transport{build: func(replica) (*verifiedReplicaTransport, error) {
		arrived <- struct{}{}
		<-proceed
		return &verifiedReplicaTransport{}, nil
	}}
	results := make(chan *verifiedReplicaTransport, 2)
	for range 2 {
		go func() {
			rt, _ := seal.enclave(replica{host: "a.example"})
			results <- rt
		}()
	}
	<-arrived
	<-arrived
	close(proceed)
	first, second := <-results, <-results
	require.NotNil(t, first)
	// One transport means one verification, whose refresh concurrent requests
	// share; internal/transport tests that.
	require.Same(t, first, second, "concurrent first uses share one replica transport")
}

// testKeyRejection is a key rejection as transport.IsKeyRejection reports one.
type testKeyRejection struct{ error }

func (testKeyRejection) KeyRejected() bool { return true }

func TestReplicaChainReplaysAndNamesTheReplica(t *testing.T) {
	var attempts []*http.Request
	conn := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		req.Body.Close()
		attempts = append(attempts, req)
		if len(attempts) == 1 {
			return nil, testKeyRejection{errors.New("rotated key")}
		}
		return newResponse(http.StatusOK, ""), nil
	})
	rt := replicaChain(conn, "replica.example", "https://gateway.example/")
	req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
	require.NoError(t, err)
	resp, err := rt.RoundTrip(req)
	require.NoError(t, err)
	resp.Body.Close()
	require.Len(t, attempts, 2, "a key rejection is replayed once")
	for _, attempt := range attempts {
		require.Equal(t, "https://replica.example", attempt.Header.Get("X-Tinfoil-Enclave-Url"), "SPEC 14.7: every attempt names the replica")
	}
}

func TestPrepareRefusesRepeatedRoutedMembers(t *testing.T) {
	for body, want := range map[string]string{
		`{"model":"test-model","model":"other-model"}`:                                    `request body repeats the "model" member`,
		`{"model":"test-model","user_cache_secret":"a","user_cache_secret":"b"}`:          `request body repeats the "user_cache_secret" member`,
		`{"model":"test-model","cache_salt":"a","cache_salt":"b"}`:                        `request body repeats the "cache_salt" member`,
		`{"model":"test-model","mod\u0065l":"other-model"}`:                               `request body repeats the "model" member`,
		`{"cache_salt":"a","model":"x","cache_salt":"b","model":"y","messages":[]}`:       `request body repeats the "model", "cache_salt" members`,
		`{"model":"m","user_cache_secret":"a","model":"m","user_cache_secret":"a","x":1}`: `request body repeats the "model", "user_cache_secret" members`,
	} {
		for _, path := range []string{"/v1/chat/completions", "/v1/embeddings"} {
			tr := sealTestTransport(func(string) (http.RoundTripper, error) {
				t.Error("a request with a repeated member reached a replica")
				return nil, errors.New("unreachable")
			})
			tr.catalog = func(context.Context) (Catalog, error) {
				t.Error("a request with a repeated member read the catalog")
				return nil, errors.New("unreachable")
			}
			tr.secret = "test-secret"
			req, err := http.NewRequest(http.MethodPost, "https://gateway.example"+path, strings.NewReader(body))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(modelHeader, sealTestModel)
			_, err = tr.RoundTrip(req)
			require.ErrorIs(t, err, errs.ErrConfiguration, "%s %s", path, body)
			require.EqualError(t, err, "configuration error: "+want, "%s %s", path, body)
		}
	}
}

// A body that the gateway can't read while it prepares the request fails it
// as the HTTP stack would: with a network error. An upload over the limit is
// the caller's mistake.
func TestPrepareClassifiesBodyFailures(t *testing.T) {
	cause := errors.New("read failed")
	for name, tc := range map[string]struct {
		contentType string
		body        io.Reader
		category    error
	}{
		"JSON body that fails to read":      {"application/json", iotest.ErrReader(cause), errs.ErrNetwork},
		"multipart body that fails to read": {"multipart/form-data; boundary=b", iotest.ErrReader(cause), errs.ErrNetwork},
		"multipart body over the limit":     {"multipart/form-data; boundary=b", io.LimitReader(zeros{}, maxMultipartBodySize+1), errs.ErrConfiguration},
	} {
		t.Run(name, func(t *testing.T) {
			tr := sealTestTransport(func(string) (http.RoundTripper, error) {
				t.Error("a request that failed to prepare reached a replica")
				return nil, errors.New("unreachable")
			})
			req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/chat/completions", tc.body)
			require.NoError(t, err)
			req.Header.Set("Content-Type", tc.contentType)
			_, err = tr.RoundTrip(req)
			testutil.RequireCategory(t, err, tc.category)
		})
	}
}

// zeros reads as an endless run of zero bytes.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// In FIPS 140-only mode, a cache secret that is too short to derive the cache
// salt from is the caller's mistake. The test runs itself again in that mode.
func TestCacheScopeRefusesAShortSecretInFIPSOnlyMode(t *testing.T) {
	if os.Getenv("TINFOIL_TEST_FIPS_ONLY") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCacheScopeRefusesAShortSecretInFIPSOnlyMode$")
		cmd.Env = append(os.Environ(), "TINFOIL_TEST_FIPS_ONLY=1", "GODEBUG=fips140=only")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		return
	}
	tr := &Transport{secret: "short"}
	_, err := tr.scopeCache(http.Header{}, "", map[string]json.RawMessage{}, []byte(`{}`))
	testutil.RequireCategory(t, err, errs.ErrConfiguration)
}

func TestPrepareForwardsOtherBodiesWithRepeats(t *testing.T) {
	for _, tc := range []struct {
		body string
		// header is the X-Tinfoil-Model that the caller sets, if any.
		header string
	}{
		{body: `{"model":"test-model","temperature":0,"temperature":1}`},
		{body: `{"model":"test-model","n":{"model":"a","model":"b"}}`},
		{body: `[{"model":"a"},{"model":"b"}]`, header: sealTestModel},
		{body: `"model"`, header: sealTestModel},
		{body: `{"model":"a","model":"b"`, header: sealTestModel},
		{body: `{"model":"a","model":"b"} {}`, header: sealTestModel},
	} {
		var got []string
		tr := sealTestTransport(func(string) (http.RoundTripper, error) {
			return roundTripFunc(func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				body, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				got = append(got, string(body))
				require.Equal(t, sealTestModel, req.Header.Get(modelHeader))
				return newResponse(http.StatusNoContent, ""), nil
			}), nil
		})
		req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/embeddings", strings.NewReader(tc.body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if tc.header != "" {
			req.Header.Set(modelHeader, tc.header)
		}
		resp, err := tr.RoundTrip(req)
		require.NoError(t, err, tc.body)
		resp.Body.Close()
		require.Equal(t, []string{tc.body}, got, "the body is forwarded as it was sent")
	}
}

func TestNewTransportCacheSecret(t *testing.T) {
	t.Setenv("TINFOIL_USER_CACHE_SECRET", "from-env")
	catalog := func() Catalog { return Catalog{} }
	pins := map[string]ModelPin{"pinned": {Repo: "tinfoilsh/pinned"}}
	first, err := NewTransport(Config{ModelPins: pins, Catalog: catalog})
	require.NoError(t, err)
	second, err := NewTransport(Config{ModelPins: pins, Catalog: catalog})
	require.NoError(t, err)
	require.Len(t, first.secret, 64)
	require.Equal(t, first.secret, second.secret, "clients in one process share the generated secret")
	require.NotEqual(t, "from-env", first.secret, "the environment is not read")

	explicit, err := NewTransport(Config{ModelPins: pins, Catalog: catalog, UserCacheSecret: "from-option"})
	require.NoError(t, err)
	require.Equal(t, "from-option", explicit.secret)
}

// A pin without a Policy inherits the gateway's; a pin with one replaces it
// entirely, so an unset freshness bound takes the default.
func TestModelPinPolicyInheritsOrReplaces(t *testing.T) {
	defaults, err := verify.NewVerifier(nil, verify.Policy{})
	require.NoError(t, err)
	gatewayPolicy := verify.Policy{FreshnessMaxAge: time.Hour}
	pinPolicy := verify.Policy{}
	p, err := newGatewayPolicy(map[string]ModelPin{
		"inherits": {Repo: "tinfoilsh/inherits"},
		"replaces": {Repo: "tinfoilsh/replaces", Policy: &pinPolicy},
	}, gatewayPolicy)
	require.NoError(t, err)
	pinPolicy.FreshnessMaxAge = time.Minute // copied at construction
	require.Equal(t, time.Hour, p.verifierFor(replica{model: "inherits"}).FreshnessMaxAge())
	require.Equal(t, defaults.FreshnessMaxAge(), p.verifierFor(replica{model: "replaces"}).FreshnessMaxAge())
}

// A model without a pin is served only from a project of the trusted
// namespace that the catalog names, and its replicas are verified against
// that project alone.
func TestUnpinnedModelIsVerifiedAgainstItsCatalogProject(t *testing.T) {
	p, err := newGatewayPolicy(map[string]ModelPin{"pinned": {Repo: "tinfoilsh/pinned"}}, verify.Policy{})
	require.NoError(t, err)
	hosts := []string{"a.example"}
	catalog := Catalog{
		"project":    {Repo: "tinfoilsh/project", Project: "tinfoil-inference/project", Hosts: hosts},
		"pinned":     {Repo: "tinfoilsh/pinned", Project: "tinfoil-inference/pinned", Hosts: hosts},
		"repository": {Repo: "tinfoilsh/repository", Hosts: hosts},
		"elsewhere":  {Project: "tinfoilsh/elsewhere", Hosts: hosts},
		"revision":   {Project: "tinfoil-inference/revision@v1", Hosts: hosts},
	}
	got, r, err := p.resolve("project", catalog)
	require.NoError(t, err)
	require.Equal(t, hosts, got)
	require.Equal(t, verify.Pin{Project: "tinfoil-inference/project"}, r.pin())
	require.Same(t, p.verifier, p.verifierFor(r))

	_, r, err = p.resolve("pinned", catalog)
	require.NoError(t, err)
	require.Equal(t, verify.Pin{Repo: "tinfoilsh/pinned"}, r.pin(), "a pin takes precedence over the catalog's project, and names the repository alone")

	for _, model := range []string{"repository", "elsewhere", "revision", "missing"} {
		_, _, err := p.resolve(model, catalog)
		require.ErrorIs(t, err, errs.ErrConfiguration, model)
	}
}

// A pinned model's replicas are verified against the pinned project or
// repository alone. A document's collateral format selects which half of the
// pin applies, so a replica whose document is in the other namespace's format
// fails the pin before any of its entries are examined, and so before the
// request body is read, whatever its entries name. A document in the pinned
// namespace's format gets past the pin to that namespace's own checks, which
// these documents, without entries, then fail. A repository pin used to name
// a project of the repository's name too, so a registry-format document went
// on to the project's config checks.
func TestPinnedModelRefusesTheOtherNamespacesCollateralFormat(t *testing.T) {
	const model, host = "pinned", "a.example"
	const repo, project = "tinfoilsh/pinned", "tinfoil-inference/pinned"
	for _, tc := range []struct {
		name, format, want string
		pin                ModelPin
	}{
		{"repository pin, registry format", collateral.FormatV3, "only a GitHub repository is pinned", ModelPin{Repo: repo}},
		{"repository pin, repository format", collateral.FormatV2, collateral.SigstoreCodeV1Format, ModelPin{Repo: repo}},
		{"project pin, repository format", collateral.FormatV2, "only a registry project is pinned", ModelPin{Project: project}},
		{"project pin, registry format", collateral.FormatV3, collateral.ConfigID, ModelPin{Project: project}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				original := http.DefaultTransport
				defer func() { http.DefaultTransport = original }()
				fetches := 0
				http.DefaultTransport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					require.Equal(t, http.MethodGet, req.Method, "only attestation is fetched")
					require.Equal(t, host, req.URL.Query().Get("enclave"))
					fetches++
					nonce, err := hex.DecodeString(req.URL.Query().Get("nonce"))
					require.NoError(t, err)
					raw, err := document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: tc.format}, func([64]byte) (string, []byte, error) {
						return document.SEVSNPReportV1Format, []byte("quote"), nil
					})
					require.NoError(t, err)
					return newResponse(http.StatusOK, string(raw)), nil
				})
				tr, err := NewTransport(Config{
					BaseURL:   "https://gateway.example/",
					ModelPins: map[string]ModelPin{model: tc.pin},
					Catalog: func() Catalog {
						return Catalog{model: {Repo: repo, Project: project, Hosts: []string{host}}}
					},
				})
				require.NoError(t, err)
				body := iotest.ErrReader(errors.New("the request body was read"))
				req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/chat/completions", io.NopCloser(body))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/octet-stream")
				req.Header.Set(modelHeader, model)
				_, err = tr.RoundTrip(req)
				require.ErrorIs(t, err, errs.ErrAttestation)
				require.ErrorContains(t, err, tc.want)
				require.NotZero(t, fetches, "the replica's attestation is fetched")
			})
		})
	}
}

// A pin names exactly one of a project of the trusted namespace and a
// repository of the trusted owner, as a well-formed reference.
func TestNewGatewayPolicyRefusesInvalidPins(t *testing.T) {
	for name, pin := range map[string]ModelPin{
		"both":                       {Project: "tinfoil-inference/m", Repo: "tinfoilsh/m"},
		"neither":                    {},
		"project outside namespace":  {Project: "tinfoilsh/m"},
		"project of another org":     {Project: "acme/m"},
		"malformed project":          {Project: "tinfoil-inference/m@"},
		"malformed project digest":   {Project: "tinfoil-inference/m@sha256:bad"},
		"repository outside owner":   {Repo: "acme/m"},
		"repository in project form": {Repo: "tinfoil-inference/m"},
		"malformed repository":       {Repo: "tinfoilsh/m@"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newGatewayPolicy(map[string]ModelPin{"m": pin}, verify.Policy{})
			require.Error(t, err)
			_, err = NewTransport(Config{BaseURL: "https://gateway.example/", ModelPins: map[string]ModelPin{"m": pin}})
			require.ErrorIs(t, err, errs.ErrConfiguration)
		})
	}
	_, err := newGatewayPolicy(map[string]ModelPin{" ": {Project: "tinfoil-inference/m"}}, verify.Policy{})
	require.Error(t, err, "an empty model name")
}

// A model pinned to a project is served only from the project that the
// catalog names for it, and its replicas are verified against the complete
// pinned reference under the pin's policy.
func TestProjectPinIsVerifiedAgainstItsCompleteReference(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	pinned := "tinfoil-inference/pinned@v1@sha256:" + digest
	p, err := newGatewayPolicy(map[string]ModelPin{
		"pinned":    {Project: pinned, Policy: &verify.Policy{FreshnessMaxAge: time.Minute}},
		"bare":      {Project: "tinfoil-inference/bare"},
		"repo-only": {Project: "tinfoil-inference/repo-only"},
		"missing":   {Project: "tinfoil-inference/missing"},
		"elsewhere": {Project: "tinfoil-inference/elsewhere"},
	}, verify.Policy{})
	require.NoError(t, err)
	hosts := []string{"a.example"}
	catalog := Catalog{
		"pinned":    {Repo: "tinfoilsh/pinned", Project: "tinfoil-inference/pinned", Hosts: hosts},
		"bare":      {Project: "tinfoil-inference/bare", Hosts: hosts},
		"unpinned":  {Project: "tinfoil-inference/bare", Hosts: hosts},
		"repo-only": {Repo: "tinfoilsh/repo-only", Hosts: hosts},
		"elsewhere": {Project: "tinfoil-inference/other", Hosts: hosts},
	}
	got, r, err := p.resolve("pinned", catalog)
	require.NoError(t, err)
	require.Equal(t, hosts, got)
	require.Equal(t, verify.Pin{Project: pinned}, r.pin(), "the revision and digest are pinned, and the catalog's repository is not used")
	require.Equal(t, pinned, r.ref, "replicas report the pinned reference")
	require.Equal(t, time.Minute, p.verifierFor(r).FreshnessMaxAge(), "under the pin's policy")

	// A project pin and the unpinned path for the same project are cached
	// and verified independently, each under its own policy.
	_, bare, err := p.resolve("bare", catalog)
	require.NoError(t, err)
	_, unpinned, err := p.resolve("unpinned", catalog)
	require.NoError(t, err)
	require.Equal(t, bare.pin(), unpinned.pin())
	require.NotEqual(t, bare, unpinned)
	require.Same(t, p.verifier, p.verifierFor(unpinned))

	for _, model := range []string{"repo-only", "missing"} {
		_, _, err := p.resolve(model, catalog)
		require.ErrorIs(t, err, errs.ErrConfiguration, model)
	}
	_, _, err = p.resolve("elsewhere", catalog)
	require.ErrorIs(t, err, errs.ErrAttestation)
	require.ErrorContains(t, err, `model "elsewhere": expected project "tinfoil-inference/elsewhere", gateway offered "tinfoil-inference/other"`)
}

// A catalog that names another project or repository than a pin refuses the
// model before any replica is used or contacted, even one already verified.
func TestPinMismatchRefusesACachedReplica(t *testing.T) {
	for name, tc := range map[string]struct {
		pin              ModelPin
		matches, differs CatalogEntry
	}{
		"project": {
			ModelPin{Project: "tinfoil-inference/m"},
			CatalogEntry{Project: "tinfoil-inference/m", Hosts: []string{"a.example"}},
			CatalogEntry{Project: "tinfoil-inference/other", Hosts: []string{"a.example"}},
		},
		"repository": {
			ModelPin{Repo: "tinfoilsh/m"},
			CatalogEntry{Repo: "tinfoilsh/m", Hosts: []string{"a.example"}},
			CatalogEntry{Repo: "tinfoilsh/other", Hosts: []string{"a.example"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			policy, err := newGatewayPolicy(map[string]ModelPin{"m": tc.pin}, verify.Policy{})
			require.NoError(t, err)
			entry := tc.matches
			builds, verifications, sent := 0, 0, 0
			tr := &Transport{
				policy:  policy,
				catalog: func(context.Context) (Catalog, error) { return Catalog{"m": entry}, nil },
				build: func(replica) (*verifiedReplicaTransport, error) {
					builds++
					return &verifiedReplicaTransport{
						transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
							sent++
							return newResponse(http.StatusNoContent, ""), nil
						}),
						ensureVerified: func(context.Context) (*verify.VerificationReport, error) {
							verifications++
							return nil, nil
						},
					}, nil
				},
			}
			_, err = tr.EnsureVerified(t.Context(), "m")
			require.NoError(t, err)
			require.Equal(t, 1, builds)
			entry = tc.differs
			_, err = tr.EnsureVerified(t.Context(), "m")
			require.ErrorIs(t, err, errs.ErrAttestation)
			req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/json")
			_, err = tr.RoundTrip(req)
			require.ErrorIs(t, err, errs.ErrAttestation)
			require.Equal(t, 1, builds, "no replica is contacted")
			require.Equal(t, 1, verifications, "the cached replica isn't used")
			require.Zero(t, sent, "no body is sent")
		})
	}
}

// requireReportHost requires report to name host, in its metadata and in its
// JSON form.
func requireReportHost(t *testing.T, host string, report *verify.VerificationReport) {
	t.Helper()
	require.NotNil(t, report)
	require.Equal(t, host, report.Metadata.Host)
	encoded, err := json.Marshal(report)
	require.NoError(t, err)
	var decoded struct {
		Metadata map[string]any `json:"metadata"`
	}
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	require.Equal(t, host, decoded.Metadata["host"], "%s", encoded)
}
