package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/fetch"
	"github.com/tinfoilsh/tinfoil-go/internal/sdkinfo"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

const (
	catalogPath         = "catalog"
	catalogFetchTimeout = 10 * time.Second
	maxCatalogBytes     = 2 << 20
	trustedRepoOwner    = "tinfoilsh/"
	// trustedProjectNamespace is the config registry namespace of Tinfoil's
	// model enclaves, which the client trusts without a pin.
	trustedProjectNamespace = "tinfoil-inference/"
)

type CatalogEntry struct {
	Repo    string   `json:"repo"`
	Project string   `json:"project"`
	Hosts   []string `json:"hosts"`
}

// Catalog maps model names to untrusted repository and replica entries.
type Catalog map[string]CatalogEntry

// FetchCatalog reads the catalog of the gateway at gatewayURL, from catalog
// joined under its path, keeping only models with replicas of a bare
// tinfoilsh/ repository or tinfoil-inference/ project. It reports a failure to
// fetch or read the catalog as a network error, except that a request or read
// that stops because ctx ended returns its error with no category, matching
// ctx.Err() with errors.Is. A failure that came first, or its own 10-second
// limit, is a network error.
func FetchCatalog(ctx context.Context, gatewayURL string) (Catalog, error) {
	target, err := url.JoinPath(gatewayURL, catalogPath)
	if err != nil {
		return nil, errs.Configuration(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errs.Configuration(err)
	}
	sdkinfo.SetHeader(req.Header)
	resp, err := (&http.Client{Timeout: catalogFetchTimeout, CheckRedirect: fetch.RefuseInsecureRedirects}).Do(req)
	if err != nil {
		return nil, errs.Interrupted(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errs.Network(fmt.Errorf("fetching gateway catalog: %s", resp.Status))
	}
	return readCatalog(ctx, resp.Body)
}

// readCatalog decodes at most maxCatalogBytes of an untrusted gateway's
// catalog, so an oversized one can't exhaust memory. A failed read is
// classified under ctx, the caller's context.
func readCatalog(ctx context.Context, r io.Reader) (Catalog, error) {
	// LimitReader truncates silently. Reading one byte past the limit tells an
	// oversized catalog apart from one of exactly the maximum size.
	body, err := io.ReadAll(io.LimitReader(r, maxCatalogBytes+1))
	if err != nil {
		return nil, errs.Interrupted(ctx, fmt.Errorf("reading gateway catalog: %w", err))
	}
	if len(body) > maxCatalogBytes {
		return nil, errs.Network(fmt.Errorf("gateway catalog exceeds %d bytes", maxCatalogBytes))
	}
	var catalog Catalog
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&catalog); err != nil {
		return nil, errs.Network(fmt.Errorf("decoding gateway catalog: %w", err))
	}
	maps.DeleteFunc(catalog, func(_ string, entry CatalogEntry) bool { return !entry.trusted() })
	return catalog, nil
}

func (e CatalogEntry) trusted() bool {
	return e.trustedRepo() || e.trustedProject()
}

func (e CatalogEntry) trustedRepo() bool {
	return bareUnder(e.Repo, trustedRepoOwner) && len(e.Hosts) > 0
}

func (e CatalogEntry) trustedProject() bool {
	return bareUnder(e.Project, trustedProjectNamespace) && len(e.Hosts) > 0
}

// bareUnder reports whether ref is owner's name, without a tag or digest.
func bareUnder(ref, owner string) bool {
	name, _, _, err := verify.ParseReference(ref)
	return err == nil && name == ref && strings.HasPrefix(name, owner)
}
