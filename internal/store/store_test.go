package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Lang: "fa", WorkerURL: "https://azadnet.abcd.workers.dev", BotChatID: 42}
	if err := s.SetSecrets(cfg, "cf-token-secret", "bot-token-secret", []byte("psk-material")); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(cfg); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s2.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Lang != "fa" || got.WorkerURL != cfg.WorkerURL || got.BotChatID != 42 {
		t.Fatalf("cfg mismatch: %+v", got)
	}
	cf, bot, psk, err := s2.GetSecrets(got)
	if err != nil {
		t.Fatal(err)
	}
	if cf != "cf-token-secret" || bot != "bot-token-secret" || !bytes.Equal(psk, []byte("psk-material")) {
		t.Fatalf("secrets mismatch: %q %q %q", cf, bot, psk)
	}
}

func TestSecretsAreNotPlaintextOnDisk(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir)
	cfg := &Config{}
	_ = s.SetSecrets(cfg, "SUPER-SECRET-CF", "SUPER-SECRET-BOT", []byte("P"))
	_ = s.Save(cfg)
	raw, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("SUPER-SECRET")) {
		t.Fatal("plaintext secret found on disk")
	}
}

func TestKeyFilePermissions(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"secret.key", "config.json"} {
		p := filepath.Join(dir, name)
		fi, err := os.Stat(p)
		if os.IsNotExist(err) {
			continue // config.json not written yet
		}
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s perms %o, want 600", name, perm)
		}
	}
}

func TestLoadMissingGivesDefaults(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Lang != "en" {
		t.Fatalf("lang=%q, want en", cfg.Lang)
	}
}

func TestCorruptKeyRejected(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.key"), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("corrupt key accepted")
	}
}
