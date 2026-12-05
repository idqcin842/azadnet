// Package xrf implements the AzadNet wire frame format used between the
// client and the Cloudflare Worker relay.
//
// Frame layout (big-endian):
//
//	+--------+--------+--------+--------+--------+--------+--------+--------+--------+
//	| type   | sid ................ | len .................. | payload ...         |
//	+--------+--------+--------+--------+--------+--------+--------+--------+--------+
//
//	type    1 byte   frame type (see constants)
//	sid     4 bytes  session id (uint32)
//	len     4 bytes  payload length (uint32)
//	payload len bytes
package xrf

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Type identifies the frame kind.
type Type byte

const (
	Open  Type = 1 // payload: "host:port"
	Data  Type = 2 // payload: raw stream bytes
	Close Type = 3 // teardown
	Ping  Type = 4 // keepalive
	Pong  Type = 5 // keepalive reply
	Ok    Type = 6 // open accepted
	Err   Type = 7 // payload: error message
)

// HeaderSize is the fixed frame header size in bytes.
const HeaderSize = 9

// MaxPayload bounds a single frame payload (64 KiB).
const MaxPayload = 64 << 10

// Frame is one protocol frame.
type Frame struct {
	Type    Type
	SID     uint32
	Payload []byte
}

var (
	// ErrTruncated is returned when the buffer does not hold complete frames.
	ErrTruncated = errors.New("xrf: truncated frame")
	// ErrTooLarge is returned when a frame declares an oversized payload.
	ErrTooLarge = errors.New("xrf: payload too large")
)

// Encode appends the encoded frame to dst and returns the extended slice.
func Encode(dst []byte, f Frame) []byte {
	var h [HeaderSize]byte
	h[0] = byte(f.Type)
	binary.BigEndian.PutUint32(h[1:5], f.SID)
	binary.BigEndian.PutUint32(h[5:9], uint32(len(f.Payload)))
	dst = append(dst, h[:]...)
	return append(dst, f.Payload...)
}

// Append encodes several frames into one buffer.
func Append(dst []byte, frames ...Frame) []byte {
	for _, f := range frames {
		dst = Encode(dst, f)
	}
	return dst
}

// DecodeAll parses every complete frame in b. It returns ErrTruncated when
// b ends mid-frame.
func DecodeAll(b []byte) ([]Frame, error) {
	var out []Frame
	for len(b) > 0 {
		if len(b) < HeaderSize {
			return nil, ErrTruncated
		}
		t := Type(b[0])
		sid := binary.BigEndian.Uint32(b[1:5])
		n := binary.BigEndian.Uint32(b[5:9])
		if n > MaxPayload {
			return nil, fmt.Errorf("%w: %d bytes", ErrTooLarge, n)
		}
		if uint64(len(b)-HeaderSize) < uint64(n) {
			return nil, ErrTruncated
		}
		p := make([]byte, n)
		copy(p, b[HeaderSize:HeaderSize+n])
		out = append(out, Frame{Type: t, SID: sid, Payload: p})
		b = b[HeaderSize+n:]
	}
	return out, nil
}
