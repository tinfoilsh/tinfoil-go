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
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/fetch"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

const (
	catalogPath         = "catalog"
	catalogFetchTimeout = 10 * time.Second
	// The gateway lists only replicas passing its health checks and reloads
	// its config every 10 seconds, so a client refreshes as often.
	catalogRefreshInterval = 10 * time.Second
	maxCatalogBytes        = 2 << 20
	trustedRepoOwner       = "tinfoilsh/"
	// trustedProjectNamespace is the config registry namespace of Tinfoil's
	// model enclaves, which the client trusts without a pin.
	trustedProjectNamespace = "tinfoil-inference/"
	// maxCallerCatalogs is how many credentials' catalogs a transport keeps.
	maxCallerCatalogs = 1024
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
	return fetchCatalog(ctx, gatewayURL, "")
}

// fetchCatalog is FetchCatalog for one caller: authorization is the
// Authorization header of the caller's requests, and the gateway answers with
// the replicas that serve it. Without one the gateway answers with the
// replicas that serve a caller that has none of its own.
func fetchCatalog(ctx context.Context, gatewayURL, authorization string) (Catalog, error) {
	target, err := url.JoinPath(gatewayURL, catalogPath)
	if err != nil {
		return nil, errs.Configuration(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errs.Configuration(err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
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

// catalogCache fetches the catalog on first use and refreshes it on use once
// catalogRefreshInterval has passed. Concurrent callers share one fetch. Until
// a fetch succeeds, callers wait for it and a failure is retried on the next
// use. After that, callers never wait: a stale catalog is returned while a
// refresh runs, and a failed refresh keeps it for another interval.
type catalogCache struct {
	fetch func(context.Context) (Catalog, error)
	group singleflight.Group

	// mu is held from a caller's check through its DoChan, so a fetch that
	// finishes after the check can't be followed by a redundant one.
	mu      sync.Mutex
	catalog Catalog
	loaded  bool
	// refreshAt is when the next refresh may start.
	refreshAt time.Time
}

func (c *catalogCache) get(ctx context.Context) (Catalog, error) {
	c.mu.Lock()
	if c.loaded {
		defer c.mu.Unlock()
		if !time.Now().Before(c.refreshAt) {
			// Only this caller starts the refresh. Moving refreshAt ahead now,
			// rather than when the fetch finishes, keeps later callers from
			// calling DoChan, each of which would add a result channel that
			// nobody reads until the fetch completes. They get the same cached
			// catalog either way, and load resets refreshAt when it finishes.
			c.refreshAt = time.Now().Add(catalogRefreshInterval)
			c.group.DoChan("", c.load)
		}
		return c.catalog, nil
	}
	fetched := c.group.DoChan("", c.load)
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-fetched:
		if result.Err != nil {
			return nil, result.Err
		}
		return result.Val.(Catalog), nil
	}
}

func (c *catalogCache) load() (any, error) {
	// One fetch serves every waiter, so no single caller's context applies;
	// the fetch has its own timeout.
	catalog, err := c.fetch(context.Background())
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		c.catalog, c.loaded = catalog, true
	}
	if c.loaded {
		c.refreshAt = time.Now().Add(catalogRefreshInterval)
	}
	return catalog, err
}

// callerCatalogs keeps the gateway's catalog of each credential that sends
// requests, since the gateway lists a caller the replicas that serve it.
// When the table is full a new credential takes the place of one other.
type callerCatalogs struct {
	fetch func(ctx context.Context, authorization string) (Catalog, error)

	mu     sync.Mutex
	caches map[string]*catalogCache
}

func (c *callerCatalogs) get(ctx context.Context, authorization string) (Catalog, error) {
	c.mu.Lock()
	cache := c.caches[authorization]
	if cache == nil {
		if c.caches == nil {
			c.caches = map[string]*catalogCache{}
		}
		if len(c.caches) >= maxCallerCatalogs {
			// Whichever the map gives first: every other credential keeps
			// its catalog.
			for other := range c.caches {
				delete(c.caches, other)
				break
			}
		}
		cache = &catalogCache{fetch: func(ctx context.Context) (Catalog, error) { return c.fetch(ctx, authorization) }}
		c.caches[authorization] = cache
	}
	c.mu.Unlock()
	return cache.get(ctx)
}
