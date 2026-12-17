package transport

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
)

const (
	// maxReplayableSealedBody is how much of a sealed body is kept in memory
	// so that it can be sent again: the size up to which the gateway client
	// reads an upload into memory to make it replayable.
	maxReplayableSealedBody = 64 << 20
	// sealedReadBytes is the room that each read of a sealed body offers.
	// The sealing reader frames what one read asks for, so this is the room
	// that the HTTP transport's own reads offer, and the frames are the same.
	sealedReadBytes = 32 << 10
	// sealedGrowthShare is the room that the buffer for a sealed body leaves
	// for what sealing adds, a tag and a length in every frame: one part in
	// this many of the body.
	sealedGrowthShare = 64
)

// sealedReads holds the buffers that sealed bodies are read through.
var sealedReads = sync.Pool{New: func() any { return new([sealedReadBytes]byte) }}

// replayableBodyKey is the context key under which a request whose body the
// caller can send again carries that body's length, or a length that is not
// positive when the caller declares none.
type replayableBodyKey struct{}

// markReplayable returns req, marked for a sealedReplay below the sealing
// layer when its body is replayable. Sealing turns every body into a stream
// that is read once, so the mark is what tells such a request from one whose
// body the caller streams.
func markReplayable(req *http.Request) *http.Request {
	if req.GetBody == nil || req.Body == nil || req.Body == http.NoBody {
		return req
	}
	return req.WithContext(context.WithValue(req.Context(), replayableBodyKey{}, req.ContentLength))
}

// sealedReplay sends a sealed request over next, or over
// http.DefaultTransport when next is nil. It reads the sealed body of a
// request that markReplayable marked into memory, and sends it with its
// length and a GetBody, as the caller's request had. The HTTP transport can
// then send the same sealed bytes again where it knows that the server did
// not process them, such as a stream that a connection that is closing
// refused, and the response opens as the response to the first attempt
// would. A sealed body of more than limit bytes is sent as the stream that
// it is, read once, and none of it is read ahead when the caller's body
// already declares more.
type sealedReplay struct {
	next  http.RoundTripper
	limit int
}

func (t *sealedReplay) RoundTrip(req *http.Request) (*http.Response, error) {
	next := t.next
	if next == nil {
		next = http.DefaultTransport
	}
	length, replayable := req.Context().Value(replayableBodyKey{}).(int64)
	if !replayable || length > int64(t.limit) || req.Body == nil || req.Body == http.NoBody {
		return next.RoundTrip(req)
	}
	sealed, complete, err := readSealed(req.Body, length, t.limit)
	if err != nil {
		req.Body.Close()
		return nil, err
	}
	out := req.Clone(req.Context())
	if !complete {
		out.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(sealed), req.Body), req.Body}
		return next.RoundTrip(out)
	}
	req.Body.Close()
	out.Body = io.NopCloser(bytes.NewReader(sealed))
	out.ContentLength = int64(len(sealed))
	out.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(sealed)), nil
	}
	// A request declares its length or its transfer encoding, not both, and
	// the length that it declares is that of the sealed body.
	out.TransferEncoding = nil
	out.Header.Del("Transfer-Encoding")
	out.Header.Del("Content-Length")
	return next.RoundTrip(out)
}

// readSealed reads body, the sealed form of a body of length bytes when
// length is positive, until it ends or has yielded more than limit bytes. It
// returns what it read, and whether body ended within limit. It holds no
// more than limit bytes and one read.
func readSealed(body io.Reader, length int64, limit int) ([]byte, bool, error) {
	most := limit + sealedReadBytes
	var sealed []byte
	if length > 0 {
		sealed = make([]byte, 0, min(length+length/sealedGrowthShare, int64(most)))
	}
	read := sealedReads.Get().(*[sealedReadBytes]byte)
	defer sealedReads.Put(read)
	for len(sealed) <= limit {
		n, err := body.Read(read[:])
		if len(sealed)+n > cap(sealed) {
			grown := make([]byte, len(sealed), min(max(2*cap(sealed), len(sealed)+n), most))
			copy(grown, sealed)
			sealed = grown
		}
		sealed = append(sealed, read[:n]...)
		if err == io.EOF {
			return sealed, len(sealed) <= limit, nil
		}
		if err != nil {
			return nil, false, err
		}
	}
	return sealed, false, nil
}
