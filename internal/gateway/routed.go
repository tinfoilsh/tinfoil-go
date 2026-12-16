package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
	// timestampedReplicaAttestationPath asks for the replica's timestamped
	// document, which answers no nonce.
	timestampedReplicaAttestationPath = replicaAttestationPath + "/timestamped"
	// modelsPath ends the path of a request for the model list.
	modelsPath    = "/models"
	projectHeader = "X-Tinfoil-Project"
	repoHeader    = "X-Tinfoil-Repo"
	// maxCallers is how many callers' replicas a transport keeps, and
	// maxCallerReplicas how many replicas of each.
	maxCallers        = 1024
	maxCallerReplicas = 64
	// maxPickAttempts is how many replicas a request asks the gateway for
	// while each one fails verification.
	maxPickAttempts = 3
	// maxVerifiedLabels is how many replicas a request for a replica lists
	// as verified.
	maxVerifiedLabels = 64
)

// caller is who a gateway picks replicas for: the requests for one model
// under one Authorization header.
type caller struct{ model, authorization string }

// callerKey is what a transport keeps a caller's replicas under. A digest
// stands for the Authorization header, which goes with the caller's request
// for a replica and is not kept.
type callerKey struct {
	model         string
	authorization [sha256.Size]byte
}

func (c caller) key() callerKey {
	return callerKey{model: c.model, authorization: sha256.Sum256([]byte(c.authorization))}
}

// routes is what a transport knows of a gateway that picks replicas itself:
// for each caller, the replicas that the gateway named and that verified. The
// gateway names a replica by a label, which stands where a catalog's host
// stands and is never resolved or connected to.
type routes struct {
	// pick asks the gateway for a replica for c's request with prefix, and
	// returns its label, what the gateway says to verify it against and its
	// attestation document for nonce, or its timestamped document when
	// nonce is nil. The document is nil when the gateway answered without
	// one, as it may for a replica labelled in verified.
	pick func(ctx context.Context, c caller, prefix string, nonce []byte, exclude, verified []string) (string, CatalogEntry, []byte, error)

	mu    sync.Mutex
	known map[callerKey][]replica
}

func newRoutes(baseURL string) *routes {
	return &routes{
		pick: func(ctx context.Context, c caller, prefix string, nonce []byte, exclude, verified []string) (string, CatalogEntry, []byte, error) {
			return fetchReplica(ctx, baseURL, c, prefix, nonce, exclude, verified)
		},
	}
}

// of returns the replicas known for c.
func (rs *routes) of(c caller) []replica {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return slices.Clone(rs.known[c.key()])
}

// learn adds r to the replicas known for c. A full table gives up one other
// caller's replicas, and a caller's full list its oldest.
func (rs *routes) learn(c caller, r replica) {
	key := c.key()
	rs.mu.Lock()
	defer rs.mu.Unlock()
	known := rs.known[key]
	if slices.Contains(known, r) {
		return
	}
	if rs.known == nil {
		rs.known = map[callerKey][]replica{}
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
	rs.known[key] = append(slices.Clone(known), r)
}

// forget drops r from the replicas known for c.
func (rs *routes) forget(c caller, r replica) {
	key := c.key()
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.remove(key, r)
}

// drop drops r from the replicas known for every caller.
func (rs *routes) drop(r replica) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for key, known := range rs.known {
		if slices.Contains(known, r) {
			rs.remove(key, r)
		}
	}
}

// remove drops r from the replicas known under key, with rs.mu held.
func (rs *routes) remove(key callerKey, r replica) {
	rest := slices.DeleteFunc(slices.Clone(rs.known[key]), func(known replica) bool { return known == r })
	if len(rest) == 0 {
		delete(rs.known, key)
		return
	}
	rs.known[key] = rest
}

// refusal is the gateway's answer, with a client or server error status, to
// a request for a replica with a nonce. For a caller's request it is the
// gateway's answer to that request, and err is what it amounts to for a
// verification that no request started.
type refusal struct {
	answer *fetch.StatusError
	err    error
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

// response returns the gateway's answer as the response to req: its status,
// its headers and its body, none of which is authenticated.
func (r *refusal) response(req *http.Request) *http.Response {
	return &http.Response{
		Status:        r.answer.Status,
		StatusCode:    r.answer.Code,
		Proto:         req.Proto,
		ProtoMajor:    req.ProtoMajor,
		ProtoMinor:    req.ProtoMinor,
		Header:        r.answer.Header.Clone(),
		Body:          io.NopCloser(bytes.NewReader(r.answer.Body)),
		ContentLength: int64(len(r.answer.Body)),
		Request:       req,
	}
}

// fetchReplica asks the gateway at baseURL for a replica for c's request with
// prefix, leaving out the replicas labelled in exclude, and returns the
// replica's label, the repository and project to verify it against, and its
// attestation document for nonce, or its timestamped document when nonce is
// nil. All of it is untrusted. A model that the
// gateway does not serve is a configuration error, and any other failure a
// network error, except a cancelled ctx, whose error is returned as it is.
// The request lists the replicas labelled in verified as ones that the
// client has verified. A gateway that selects one of them may answer 204,
// without its document, and the document returned is then nil.
// The error for a client or server error status in answer to a request with
// a nonce is a refusal, which holds the answer.
func fetchReplica(ctx context.Context, baseURL string, c caller, prefix string, nonce []byte, exclude, verified []string) (string, CatalogEntry, []byte, error) {
	if nonce != nil && len(nonce) != document.NonceSize {
		return "", CatalogEntry{}, nil, errs.Configuration(fmt.Errorf("nonce must be %d bytes, got %d", document.NonceSize, len(nonce)))
	}
	u, err := fetch.ParseBaseURL(baseURL)
	if err != nil {
		return "", CatalogEntry{}, nil, errs.Configuration(err)
	}
	var query []string
	if nonce == nil {
		u = u.JoinPath(timestampedReplicaAttestationPath)
	} else {
		u = u.JoinPath(replicaAttestationPath)
		query = append(query, "nonce="+hex.EncodeToString(nonce))
	}
	if len(exclude) > 0 {
		query = append(query, "exclude="+labelList(exclude))
	}
	if len(verified) > 0 {
		query = append(query, "verified="+labelList(verified))
	}
	u.RawQuery = strings.Join(query, "&")
	request := http.Header{}
	request.Set(modelHeader, c.model)
	if c.authorization != "" {
		request.Set("Authorization", c.authorization)
	}
	if prefix != "" {
		request.Set(cachePrefixHeader, prefix)
	}
	doc, answer, code, err := fetch.GetWithRequestHeader(ctx, u.String(), request, fetch.MaxDocumentBytes, "replica attestation document")
	if err != nil {
		var status *fetch.StatusError
		if errors.As(err, &status) && status.Code == http.StatusNotFound {
			err = errs.Configuration(fmt.Errorf("model %q is not served by the gateway", c.model))
		}
		if nonce != nil && status != nil && status.Code >= http.StatusBadRequest {
			err = &refusal{answer: status, err: err}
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
	if code == http.StatusNoContent {
		doc = nil
	}
	return label, CatalogEntry{Repo: answer.Get(repoHeader), Project: answer.Get(projectHeader), Hosts: []string{label}}, doc, nil
}

// labelList joins labels as the value of a query parameter: each encoded as a
// query value, separated by commas.
func labelList(labels []string) string {
	escaped := make([]string, len(labels))
	for i, label := range labels {
		escaped[i] = url.QueryEscape(label)
	}
	return strings.Join(escaped, ",")
}
