package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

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
	// maxPickAttempts is how many replicas a request asks the gateway for
	// while each one fails verification.
	maxPickAttempts = 3
	// maxVerifiedLabels is how many replicas a request for a replica lists
	// as verified.
	maxVerifiedLabels = 64
)

// caller is what a gateway picks a replica by: a request's model, its
// Authorization header and its cache hints.
type caller struct{ model, authorization, hints string }

// selection is a gateway's answer to a request for a replica: the replica's
// label, the model's entry to verify the replica against, the replica's
// attestation document, and the answer's routing rule, which is the members
// of the cache hints that it covers, the labels of its further replicas and
// its lifetime, zero when it states none.
// All of it is untrusted. The document is nil when the gateway answered
// without one.
type selection struct {
	label    string
	entry    CatalogEntry
	doc      []byte
	covers   hintSet
	also     []string
	lifetime time.Duration
}

// refusal is the gateway's answer, with a client or server error status, to
// a request for a replica: to one with a nonce, or to one for a timestamped
// document when the answer names no replica, which the gateway then did not
// pick. For a caller's request it is the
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

// fetchReplica asks the gateway at baseURL for a replica for c's request,
// leaving out the replicas labelled in exclude, and returns the gateway's
// answer, with the replica's
// attestation document for nonce, or its timestamped document when nonce is
// nil. A model that the
// gateway does not serve is a configuration error, and any other failure a
// network error, except a cancelled ctx, whose error is returned as it is.
// The request lists the replicas labelled in verified as ones that the
// client has verified. A gateway that selects one of them may answer 204,
// without its document, and the document returned is then nil.
// The error for a client or server error status is a refusal, which holds
// the answer, unless the answer to a request for a timestamped document
// names a replica: the gateway picked that replica and has no such document
// of it.
func fetchReplica(ctx context.Context, baseURL string, c caller, nonce []byte, exclude, verified []string) (selection, error) {
	if nonce != nil && len(nonce) != document.NonceSize {
		return selection{}, errs.Configuration(fmt.Errorf("nonce must be %d bytes, got %d", document.NonceSize, len(nonce)))
	}
	u, err := fetch.ParseBaseURL(baseURL)
	if err != nil {
		return selection{}, errs.Configuration(err)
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
	if c.hints != "" {
		request.Set(hintsHeader, c.hints)
	}
	doc, answer, code, err := fetch.GetWithRequestHeader(ctx, u.String(), request, fetch.MaxDocumentBytes, "replica attestation document")
	if err != nil {
		var status *fetch.StatusError
		if errors.As(err, &status) && status.Code == http.StatusNotFound {
			err = errs.Configuration(fmt.Errorf("model %q is not served by the gateway", c.model))
		}
		if status != nil && status.Code >= http.StatusBadRequest && (nonce != nil || status.Header.Get(sealHeader) == "") {
			err = &refusal{answer: status, err: err}
		}
		return selection{}, err
	}
	// A repeated header would name more than one replica for one document.
	if labels := answer.Values(sealHeader); len(labels) != 1 {
		return selection{}, errs.Network(fmt.Errorf("gateway named %d replicas in %s", len(labels), sealHeader))
	}
	label := answer.Get(sealHeader)
	if err := fetch.CheckHost(label); err != nil {
		return selection{}, errs.Network(fmt.Errorf("gateway named a replica by an invalid label: %w", err))
	}
	if code == http.StatusNoContent {
		doc = nil
	}
	covers, also, lifetime, _ := sealRule(answer)
	entry := CatalogEntry{Repo: answer.Get(repoHeader), Project: answer.Get(projectHeader), Hosts: []string{label}}
	return selection{label: label, entry: entry, doc: doc, covers: covers, also: also, lifetime: lifetime}, nil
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
