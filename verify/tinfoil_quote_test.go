package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	configendorsement "github.com/tinfoilsh/tinfoil-go/endorsement/config"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

// The fixture is a document that a guest on a TDX machine served with a
// Tinfoil quote, and the references that the test verifier embeds for it.
func TestTinfoilTDXQuoteRequirement(t *testing.T) {
	const (
		nonceHex     = "4c007c4fea8b39e0960234143f2719b5c00c8d68f6afe2e5de96579bbc2eb21d"
		configDigest = "887014b2171cc7d46125569d12819ee176b0c0fc9ea731d1c7276a1700c68205"
		runtimeTag   = "v0.15.7-pqtest.1"
		// revocationsNextUpdate is when the fixture's revocation list ends.
		revocationsNextUpdate = 1799113510
	)
	verifiedAt := time.Date(2026, time.December, 6, 19, 0, 0, 0, time.UTC)
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join("testdata", "tinfoil-tdx-quote", name))
		require.NoError(t, err)
		return data
	}
	raw, manifest, platform := read("document.json"), read("runtime.json"), read("platform.json")
	nonce, err := hex.DecodeString(nonceHex)
	require.NoError(t, err)
	manifestDigest := sha256.Sum256(manifest)
	verifier := func(required bool) *Verifier {
		v, err := NewVerifier(
			EmbeddedConfigReference{Digest: configDigest, Runtime: configendorsement.RuntimeReference{
				Repo: configendorsement.RuntimeRepo, Tag: runtimeTag, Digest: hex.EncodeToString(manifestDigest[:]),
			}},
			Policy{RequireTinfoilTDXQuote: required, Artifacts: EmbeddedArtifacts{Runtime: manifest, Platform: platform}},
		)
		require.NoError(t, err)
		return v
	}
	without := func(formats ...string) []byte {
		return editDocument(t, raw, func(doc map[string]any) {
			var kept []any
			for _, entry := range doc["collateral"].([]any) {
				if !slices.Contains(formats, entry.(map[string]any)["format"].(string)) {
					kept = append(kept, entry)
				}
			}
			doc["collateral"] = kept
		})
	}

	report, err := verifier(true).VerifyV3At(raw, nonce, Pin{}, verifiedAt)
	require.NoError(t, err)
	require.Equal(t, time.Unix(revocationsNextUpdate, 0), report.VerifiedFacts.FreshnessExpiresAt())
	_, err = verifier(true).VerifyV3At(raw, nonce, Pin{}, time.Unix(revocationsNextUpdate, 0))
	requireRejectedAt(t, err, LayerQuote)

	unsigned := without(collateral.TinfoilTDXQuoteV1Format, collateral.TinfoilTDXRevocationsV1Format)
	_, err = verifier(true).VerifyV3At(unsigned, nonce, Pin{}, verifiedAt)
	requireRejectedAt(t, err, LayerQuote)
	require.ErrorContains(t, err, "no tinfoil-tdx-quote")
	_, err = verifier(false).VerifyV3At(unsigned, nonce, Pin{}, verifiedAt)
	require.NoError(t, err)

	// A Tinfoil quote that a document carries must verify even when it is not required.
	_, err = verifier(false).VerifyV3At(without(collateral.TinfoilTDXRevocationsV1Format), nonce, Pin{}, verifiedAt)
	requireRejectedAt(t, err, LayerQuote)
	require.ErrorContains(t, err, "no tinfoil-tdx-revocations")
}
