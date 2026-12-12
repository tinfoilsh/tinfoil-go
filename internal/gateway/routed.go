package gateway

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/tinfoilsh/tinfoil-go/internal/errs"
	"github.com/tinfoilsh/tinfoil-go/internal/fetch"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
)

const (
	replicaAttestationPath = "replica-attestation"
	modelsPath             = "v1/models"
	projectHeader          = "X-Tinfoil-Project"
	repoHeader             = "X-Tinfoil-Repo"
	// maxCallers is how many callers' replicas a transport keeps, and
	// maxCallerReplicas how many replicas of each.
	maxCallers        = 1024
	maxCallerReplicas = 64
	// maxPickAttempts is how many replicas a request asks the gateway for
	// while each one fails verification.
	maxPickAttempts = 3
	maxModelsBytes  = 2 << 20
)

// caller is who a gateway picks replicas for: the requests for one model
// under one Authorization header.
type caller struct{ model, authorization string }

// routes is what a transport knows of a gateway that picks replicas itself:
// for each caller, the replicas that the gateway named and that verified. The
// gateway names a replica by a label, which stands where a catalog's host
// stands and is never resolved or connected to.
type routes struct {
	// pick asks the gateway for a replica for c's request with prefix, and
	// returns its label, what the gateway says to verify it against and its
	// attestation document for nonce.
	pick func(ctx context.Context, c caller, prefix string, nonce []byte, exclude []string) (string, CatalogEntry, []byte, error)
	// models lists the gateway's models as a catalog without replicas.
	models func(ctx context.Context) (Catalog, error)

	mu    sync.Mutex
	known map[caller][]replica
}

func newRoutes(baseURL string) *routes {
	return &routes{
		pick: func(ctx context.Context, c caller, prefix string, nonce []byte, exclude []string) (string, CatalogEntry, []byte, error) {
			return fetchReplica(ctx, baseURL, c, prefix, nonce, exclude)
		},
		models: func(ctx context.Context) (Catalog, error) { return fetchModels(ctx, baseURL) },
	}
}

// of returns the replicas known for c.
func (rs *routes) of(c caller) []replica {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return slices.Clone(rs.known[c])
}

// learn adds r to the replicas known for c. A full table gives up one other
// caller's replicas, and a caller's full list its oldest.
func (rs *routes) learn(c caller, r replica) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	known := rs.known[c]
	if slices.Contains(known, r) {
		return
	}
	if rs.known == nil {
		rs.known = map[caller][]replica{}
	}
	if known == nil && len(rs.known) >= maxCallers {
		for other := range rs.known {
			delete(rs.known, other)
			break
		}
	}
	if len(known) >= maxCallerReplicas {
		known = known[1:]
	}
	rs.known[c] = append(slices.Clone(known), r)
}

// forget drops r from the replicas known for c.
func (rs *routes) forget(c caller, r replica) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rest := slices.DeleteFunc(slices.Clone(rs.known[c]), func(known replica) bool { return known == r })
	if len(rest) == 0 {
		delete(rs.known, c)
		return
	}
	rs.known[c] = rest
}

// fetchReplica asks the gateway at baseURL for a replica for c's request with
// prefix, leaving out the replicas labelled in exclude, and returns the
// replica's label, the repository and project to verify it against, and its
// attestation document for nonce. All of it is untrusted. A model that the
// gateway does not serve is a configuration error, and any other failure a
// network error, except a cancelled ctx, whose error is returned as it is.
func fetchReplica(ctx context.Context, baseURL string, c caller, prefix string, nonce []byte, exclude []string) (string, CatalogEntry, []byte, error) {
	if len(nonce) != document.NonceSize {
		return "", CatalogEntry{}, nil, errs.Configuration(fmt.Errorf("nonce must be %d bytes, got %d", document.NonceSize, len(nonce)))
	}
	u, err := fetch.ParseBaseURL(baseURL)
	if err != nil {
		return "", CatalogEntry{}, nil, errs.Configuration(err)
	}
	u = u.JoinPath(replicaAttestationPath)
	u.RawQuery = "nonce=" + hex.EncodeToString(nonce)
	if len(exclude) > 0 {
		escaped := make([]string, len(exclude))
		for i, label := range exclude {
			escaped[i] = url.QueryEscape(label)
		}
		u.RawQuery += "&exclude=" + strings.Join(escaped, ",")
	}
	request := http.Header{}
	request.Set(modelHeader, c.model)
	if c.authorization != "" {
		request.Set("Authorization", c.authorization)
	}
	if prefix != "" {
		request.Set(cachePrefixHeader, prefix)
	}
	doc, answer, err := fetch.GetWithRequestHeader(ctx, u.String(), request, fetch.MaxDocumentBytes, "replica attestation document")
	if err != nil {
		var status *fetch.StatusError
		if errors.As(err, &status) && status.Code == http.StatusNotFound {
			return "", CatalogEntry{}, nil, errs.Configuration(fmt.Errorf("model %q is not served by the gateway", c.model))
		}
		return "", CatalogEntry{}, nil, err
	}
	// A repeated header would name more than one replica for one document.
	if labels := answer.Values(sealHeader); len(labels) != 1 {
		return "", CatalogEntry{}, nil, errs.Network(fmt.Errorf("gateway named %d replicas in %s", len(labels), sealHeader))
	}
	label := answer.Get(sealHeader)
	if err := fetch.CheckHost(label); err != nil {
		return "", CatalogEntry{}, nil, errs.Network(fmt.Errorf("gateway named a replica by an invalid label: %w", err))
	}
	return label, CatalogEntry{Repo: answer.Get(repoHeader), Project: answer.Get(projectHeader), Hosts: []string{label}}, doc, nil
}

// fetchModels reads the model list of the gateway at baseURL as a catalog
// that names no replica: each entry has the model itself in place of hosts,
// since the gateway lists only models that it has a replica for. It keeps the
// entries that FetchCatalog keeps, and reports failures as FetchCatalog does.
func fetchModels(ctx context.Context, baseURL string) (Catalog, error) {
	target, err := url.JoinPath(baseURL, modelsPath)
	if err != nil {
		return nil, errs.Configuration(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errs.Configuration(err)
	}
	resp, err := (&http.Client{Timeout: catalogFetchTimeout, CheckRedirect: fetch.RefuseInsecureRedirects}).Do(req)
	if err != nil {
		return nil, errs.Interrupted(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errs.Network(fmt.Errorf("fetching gateway models: %s", resp.Status))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxModelsBytes+1))
	if err != nil {
		return nil, errs.Interrupted(ctx, fmt.Errorf("reading gateway models: %w", err))
	}
	if len(body) > maxModelsBytes {
		return nil, errs.Network(fmt.Errorf("gateway models exceed %d bytes", maxModelsBytes))
	}
	var list struct {
		Data []struct {
			ID      string `json:"id"`
			Repo    string `json:"repo"`
			Project string `json:"project"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, errs.Network(fmt.Errorf("decoding gateway models: %w", err))
	}
	catalog := make(Catalog, len(list.Data))
	for _, model := range list.Data {
		catalog[model.ID] = CatalogEntry{Repo: model.Repo, Project: model.Project, Hosts: []string{model.ID}}
	}
	maps.DeleteFunc(catalog, func(_ string, entry CatalogEntry) bool { return !entry.trusted() })
	return catalog, nil
}
