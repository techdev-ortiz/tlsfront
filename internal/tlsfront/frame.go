// Package tlsfront holds the wire framing, the TLS client configuration and
// the self-signed certificate helper used by dfserver and dfclient.
package tlsfront

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// Frame types of the test protocol.
//
// Header: 1 byte type, 4 bytes big-endian body length, then the body.
const (
	TypePing byte = 1 // request: any body
	TypePong byte = 2 // reply to ping: same body
	TypeEcho byte = 3 // request and reply: same body
	TypeLen  byte = 4 // request: 4 bytes big-endian count N
	TypeData byte = 5 // reply to len: header length N, then N raw bytes
	TypeHost byte = 7 // request and reply: Host header to test (string)
)

const (
	// HeaderLen is the size of the frame header in bytes.
	HeaderLen = 5
	// DefaultMaxBody is the largest control frame body ReadFrame accepts.
	DefaultMaxBody = 1 << 20
	// MaxLenRequest is the largest padding block the server sends.
	MaxLenRequest = 512 << 20
)

// ErrBodyTooLarge is returned when a frame body is larger than the limit.
var ErrBodyTooLarge = errors.New("tlsfront: frame body too large")

// Frame is one protocol frame.
type Frame struct {
	Type byte
	Body []byte
}

// WriteFrame writes one frame with its header.
func WriteFrame(w io.Writer, typ byte, body []byte) error {
	if uint64(len(body)) > math.MaxUint32 {
		return fmt.Errorf("tlsfront: body length %d does not fit in 4 bytes", len(body))
	}
	buf := make([]byte, HeaderLen+len(body))
	buf[0] = typ
	binary.BigEndian.PutUint32(buf[1:HeaderLen], uint32(len(body)))
	copy(buf[HeaderLen:], body)
	_, err := w.Write(buf)
	return err
}

// WriteHeader writes a frame header only. The caller then writes n raw bytes.
func WriteHeader(w io.Writer, typ byte, n uint32) error {
	var hdr [HeaderLen]byte
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], n)
	_, err := w.Write(hdr[:])
	return err
}

// ReadHeader reads a frame header. A clean EOF before the first byte returns io.EOF.
func ReadHeader(r io.Reader) (typ byte, n uint32, err error) {
	var hdr [HeaderLen]byte
	if _, err = io.ReadFull(r, hdr[:1]); err != nil {
		return 0, 0, err
	}
	if _, err = io.ReadFull(r, hdr[1:]); err != nil {
		return 0, 0, err
	}
	return hdr[0], binary.BigEndian.Uint32(hdr[1:]), nil
}

// ReadFrame reads one whole frame. maxBody 0 means DefaultMaxBody.
func ReadFrame(r io.Reader, maxBody uint32) (Frame, error) {
	if maxBody == 0 {
		maxBody = DefaultMaxBody
	}
	typ, n, err := ReadHeader(r)
	if err != nil {
		return Frame{}, err
	}
	if n > maxBody {
		return Frame{}, fmt.Errorf("%w: type %d length %d > %d", ErrBodyTooLarge, typ, n, maxBody)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return Frame{}, err
	}
	return Frame{Type: typ, Body: body}, nil
}

// EncodeLenRequest builds the body of a len request.
func EncodeLenRequest(n uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return b[:]
}

// DecodeLenRequest reads the body of a len request.
func DecodeLenRequest(body []byte) (uint32, error) {
	if len(body) != 4 {
		return 0, fmt.Errorf("tlsfront: len body must be 4 bytes, got %d", len(body))
	}
	return binary.BigEndian.Uint32(body), nil
}

// Name returns a readable name for a frame type.
func Name(typ byte) string {
	switch typ {
	case TypePing:
		return "ping"
	case TypePong:
		return "pong"
	case TypeEcho:
		return "echo"
	case TypeLen:
		return "len"
	case TypeData:
		return "data"
	case TypeHost:
		return "host"
	default:
		return fmt.Sprintf("unknown(%d)", typ)
	}
}
