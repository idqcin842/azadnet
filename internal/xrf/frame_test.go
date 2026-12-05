package xrf

import (
	"bytes"
	"errors"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	frames := []Frame{
		{Type: Open, SID: 1, Payload: []byte("example.com:443")},
		{Type: Data, SID: 42, Payload: bytes.Repeat([]byte{0xAB}, 1000)},
		{Type: Close, SID: 7, Payload: nil},
		{Type: Ping, SID: 0, Payload: []byte("p")},
	}
	buf := Append(nil, frames...)
	got, err := DecodeAll(buf)
	if err != nil {
		t.Fatalf("DecodeAll: %v", err)
	}
	if len(got) != len(frames) {
		t.Fatalf("got %d frames, want %d", len(got), len(frames))
	}
	for i := range frames {
		if got[i].Type != frames[i].Type || got[i].SID != frames[i].SID {
			t.Errorf("frame %d header mismatch: %+v vs %+v", i, got[i], frames[i])
		}
		if !bytes.Equal(got[i].Payload, frames[i].Payload) {
			t.Errorf("frame %d payload mismatch", i)
		}
	}
}

func TestDecodeTruncated(t *testing.T) {
	buf := Encode(nil, Frame{Type: Data, SID: 3, Payload: []byte("hello")})
	for cut := 1; cut < len(buf); cut++ {
		if _, err := DecodeAll(buf[:cut]); !errors.Is(err, ErrTruncated) {
			t.Fatalf("cut=%d: err=%v, want ErrTruncated", cut, err)
		}
	}
}

func TestDecodeEmpty(t *testing.T) {
	got, err := DecodeAll(nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v; want empty", got, err)
	}
}

func TestDecodeTooLarge(t *testing.T) {
	// Craft a header declaring an oversized payload.
	buf := []byte{byte(Data), 0, 0, 0, 1, 0xFF, 0xFF, 0xFF, 0xFF}
	if _, err := DecodeAll(buf); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err=%v, want ErrTooLarge", err)
	}
}
