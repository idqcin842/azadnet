// Package xcrypto provides the end-to-end encryption and request
// authentication primitives shared by the AzadNet client and worker.
//
// All traffic between the client and the worker is sealed with AES-256-GCM.
// Keys are derived from the install PSK with HKDF-SHA256 so the worker never
// needs to know the raw bot token: only the derived keys embedded at deploy.
package xcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"
)

const (
	// NonceSize is the AES-GCM nonce size prepended to every sealed message.
	NonceSize = 12
	// KeySize is the AES-256 key size.
	KeySize = 32
	salt    = "azadnet-v1"
)

// Labels for per-purpose key derivation.
const (
	LabelPSK    = "psk-v1"
	LabelFrame  = "frame-v1"
	LabelAuth   = "auth-v1"
	AuthWindow  = 5 * time.Minute
	emptyDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // sha256("")
)

// DeriveKey derives a 32-byte key from ikm using HKDF-SHA256 with the shared
// AzadNet salt and a purpose label. The worker derives identical keys.
func DeriveKey(ikm []byte, label string) []byte {
	key, err := hkdf.Key(sha256.New, ikm, []byte(salt), label, KeySize)
	if err != nil {
		panic(fmt.Sprintf("hkdf: %v", err))
	}
	return key
}

// Keys holds the per-install derived keys.
type Keys struct {
	Seal []byte // frame sealing key (AES-256-GCM)
	Auth []byte // request authentication key (HMAC-SHA256)
}

// DeriveKeys derives both purpose keys from the install PSK.
func DeriveKeys(psk []byte) Keys {
	return Keys{
		Seal: DeriveKey(psk, LabelFrame),
		Auth: DeriveKey(psk, LabelAuth),
	}
}

// DeriveInstallPSK derives the install PSK from random material and the SHA-256
// of the bot token, so each bot installation gets its own key space.
func DeriveInstallPSK(random32, botToken string) []byte {
	h := sha256.Sum256([]byte(botToken))
	ikm := append(append([]byte{}, random32...), h[:]...)
	return DeriveKey(ikm, LabelPSK)
}

// Seal encrypts plaintext with AES-256-GCM, returning nonce||ciphertext||tag.
func Seal(key, plaintext []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return gcm.Seal(nonce, nonce, plaintext, nil)
}

// ErrAuthenticity marks a failed decryption.
var ErrAuthenticity = errors.New("xcrypto: message authentication failed")

// Open decrypts a message produced by Seal.
func Open(key, msg []byte) ([]byte, error) {
	if len(msg) < NonceSize {
		return nil, ErrAuthenticity
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, msg[:NonceSize], msg[NonceSize:], nil)
	if err != nil {
		return nil, ErrAuthenticity
	}
	return pt, nil
}

// authDigest is hex(sha256(body)) with the well-known empty-body digest fixed.
func authDigest(body []byte) string {
	if len(body) == 0 {
		return emptyDigest
	}
	h := sha256.Sum256(body)
	return hex.EncodeToString(h[:])
}

// AuthHeaders returns the timestamp and MAC headers that authenticate body
// with the given auth key. Both sides compute:
//
//	mac = HMAC-SHA256(authKey, ts + "." + hex(sha256(body)))
func AuthHeaders(authKey, body []byte, now time.Time) (ts, mac string) {
	ts = strconv.FormatInt(now.Unix(), 10)
	mac = computeMAC(authKey, ts, body)
	return ts, mac
}

func computeMAC(authKey []byte, ts string, body []byte) string {
	m := hmac.New(sha256.New, authKey)
	m.Write([]byte(ts))
	m.Write([]byte("."))
	m.Write([]byte(authDigest(body)))
	return hex.EncodeToString(m.Sum(nil))
}

// CheckAuth verifies request authentication headers against the auth key.
func CheckAuth(authKey []byte, ts, mac string, body []byte, now time.Time) error {
	secs, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return errors.New("xcrypto: bad timestamp")
	}
	at := time.Unix(secs, 0)
	if d := now.Sub(at); d > AuthWindow || d < -AuthWindow {
		return errors.New("xcrypto: timestamp outside window")
	}
	want := computeMAC(authKey, ts, body)
	if !hmac.Equal([]byte(want), []byte(mac)) {
		return errors.New("xcrypto: bad mac")
	}
	return nil
}
