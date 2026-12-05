// Package store persists AzadNet settings. Secret values (API tokens, the
// install PSK) are sealed with AES-256-GCM under a per-install key file.
package store

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/idqcin842/azadnet/internal/xcrypto"
)

const (
	keyFile  = "secret.key"
	cfgFile  = "config.json"
	dirPerm  = 0o700
	filePerm = 0o600
)

// Config is the persisted application state. Secret fields are base64 sealed.
type Config struct {
	Lang        string `json:"lang"`
	WorkerURL   string `json:"worker_url"`
	WorkerName  string `json:"worker_name"`
	AccountID   string `json:"account_id"`
	AccountName string `json:"account_name"`
	SocksAddr   string `json:"socks_addr,omitempty"`
	CFTokenEnc  string `json:"cf_token_enc,omitempty"`
	BotTokenEnc string `json:"bot_token_enc,omitempty"`
	BotUsername string `json:"bot_username,omitempty"`
	BotChatID   int64  `json:"bot_chat_id,omitempty"`
	PSKEnc      string `json:"psk_enc,omitempty"`
}

// Store reads and writes the config under a data directory.
type Store struct {
	dir string
	key []byte
}

// Open loads or creates the data directory and its key file.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, err
	}
	kp := filepath.Join(dir, keyFile)
	key, err := os.ReadFile(kp)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		key = make([]byte, xcrypto.KeySize)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.WriteFile(kp, key, filePerm); err != nil {
			return nil, err
		}
	} else if len(key) != xcrypto.KeySize {
		return nil, fmt.Errorf("store: corrupt key file %s", kp)
	}
	return &Store{dir: dir, key: xcrypto.DeriveKey(key, "store-v1")}, nil
}

// Load reads the config, returning an empty one when none exists yet.
func (s *Store) Load() (*Config, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, cfgFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Config{Lang: "en"}, nil
		}
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("store: corrupt config: %w", err)
	}
	if c.Lang == "" {
		c.Lang = "en"
	}
	return &c, nil
}

// Save writes the config atomically with 0600 permissions.
func (s *Store) Save(c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, cfgFile+".tmp")
	if err := os.WriteFile(tmp, b, filePerm); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, cfgFile))
}

// SealString encrypts a secret for storage.
func (s *Store) SealString(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	return base64.StdEncoding.EncodeToString(xcrypto.Seal(s.key, []byte(plain))), nil
}

// OpenString decrypts a stored secret.
func (s *Store) OpenString(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return "", err
	}
	pt, err := xcrypto.Open(s.key, raw)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// SetSecrets seals and stores the given secrets into cfg (in memory).
func (s *Store) SetSecrets(cfg *Config, cfToken, botToken string, psk []byte) error {
	var err error
	if cfg.CFTokenEnc, err = s.SealString(cfToken); err != nil {
		return err
	}
	if cfg.BotTokenEnc, err = s.SealString(botToken); err != nil {
		return err
	}
	if cfg.PSKEnc, err = s.SealString(string(psk)); err != nil {
		return err
	}
	return nil
}

// GetSecrets opens the stored secrets.
func (s *Store) GetSecrets(cfg *Config) (cfToken, botToken string, psk []byte, err error) {
	if cfToken, err = s.OpenString(cfg.CFTokenEnc); err != nil {
		return
	}
	if botToken, err = s.OpenString(cfg.BotTokenEnc); err != nil {
		return
	}
	var pskStr string
	if pskStr, err = s.OpenString(cfg.PSKEnc); err != nil {
		return
	}
	psk = []byte(pskStr)
	return
}
