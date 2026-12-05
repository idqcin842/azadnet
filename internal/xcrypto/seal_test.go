package xcrypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestSealOpenRoundTrip(t *testing.T) {
	key := DeriveKey([]byte("test-psk-material"), LabelFrame)
	msg := []byte("salam donya — hello world, این یک تست است")
	sealed := Seal(key, msg)
	if bytes.Equal(sealed, msg) {
		t.Fatal("sealed equals plaintext")
	}
	got, err := Open(key, sealed)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("round trip mismatch: %q", got)
	}
}

func TestOpenWrongKey(t *testing.T) {
	k1 := DeriveKey([]byte("a"), LabelFrame)
	k2 := DeriveKey([]byte("b"), LabelFrame)
	sealed := Seal(k1, []byte("x"))
	if _, err := Open(k2, sealed); !errors.Is(err, ErrAuthenticity) {
		t.Fatalf("err=%v, want ErrAuthenticity", err)
	}
}

func TestOpenTampered(t *testing.T) {
	key := DeriveKey([]byte("a"), LabelFrame)
	sealed := Seal(key, []byte("payload"))
	sealed[len(sealed)-1] ^= 0xFF
	if _, err := Open(key, sealed); !errors.Is(err, ErrAuthenticity) {
		t.Fatalf("err=%v, want ErrAuthenticity", err)
	}
}

func TestDeriveKeyDeterministic(t *testing.T) {
	a := DeriveKey([]byte("same"), LabelAuth)
	b := DeriveKey([]byte("same"), LabelAuth)
	c := DeriveKey([]byte("same"), LabelFrame)
	if !bytes.Equal(a, b) {
		t.Fatal("derivation not deterministic")
	}
	if bytes.Equal(a, c) {
		t.Fatal("different labels must produce different keys")
	}
	if len(a) != KeySize {
		t.Fatalf("key length %d, want %d", len(a), KeySize)
	}
}

// TestHKDFVector pins the derivation to RFC 5869 semantics so the JavaScript
// worker (WebCrypto HKDF, worker/core.mjs) derives the same keys. The vectors
// are generated with Node WebCrypto and asserted in worker/core.test.mjs too.
func TestHKDFVector(t *testing.T) {
	ikm := []byte("azadnet-vector-ikm")
	gotFrame := DeriveKey(ikm, "frame-v1")
	wantFrame, _ := hex.DecodeString("eb7e2efdbc6563c33ab31e20a57feba991a31503b0c73f19a4e5dbdb59d0c19c")
	if !bytes.Equal(gotFrame, wantFrame) {
		t.Fatalf("frame key mismatch:\n got %x\nwant %x", gotFrame, wantFrame)
	}
	gotAuth := DeriveKey(ikm, "auth-v1")
	wantAuth, _ := hex.DecodeString("05c62515bfc8e64019044b5c436f30a51f314517760937a7a41c5dda2e768f4d")
	if !bytes.Equal(gotAuth, wantAuth) {
		t.Fatalf("auth key mismatch:\n got %x\nwant %x", gotAuth, wantAuth)
	}
}

func TestAuthHeadersAndCheck(t *testing.T) {
	authKey := DeriveKey([]byte("psk"), LabelAuth)
	now := time.Unix(1_700_000_000, 0)
	body := []byte("request-body")
	ts, mac := AuthHeaders(authKey, body, now)
	if err := CheckAuth(authKey, ts, mac, body, now); err != nil {
		t.Fatalf("valid auth rejected: %v", err)
	}
	// Wrong body
	if err := CheckAuth(authKey, ts, mac, []byte("other"), now); err == nil {
		t.Fatal("wrong body accepted")
	}
	// Stale timestamp
	if err := CheckAuth(authKey, ts, mac, body, now.Add(10*time.Minute)); err == nil {
		t.Fatal("stale timestamp accepted")
	}
	// Future timestamp
	if err := CheckAuth(authKey, ts, mac, body, now.Add(-10*time.Minute)); err == nil {
		t.Fatal("future timestamp accepted")
	}
	// Empty body (websocket handshake) round trip
	ts2, mac2 := AuthHeaders(authKey, nil, now)
	if err := CheckAuth(authKey, ts2, mac2, nil, now); err != nil {
		t.Fatalf("empty body auth rejected: %v", err)
	}
}

func TestDeriveInstallPSK(t *testing.T) {
	a := DeriveInstallPSK("random-1", "123:ABC")
	b := DeriveInstallPSK("random-1", "123:ABC")
	c := DeriveInstallPSK("random-1", "123:XYZ")
	if !bytes.Equal(a, b) {
		t.Fatal("install psk not deterministic")
	}
	if bytes.Equal(a, c) {
		t.Fatal("different bots must derive different psk")
	}
}
