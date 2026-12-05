package server

import (
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func testRuntime(t *testing.T) *Runtime {
	t.Helper()
	logger := log.New(os.Stderr, "test ", 0)
	rt, err := NewRuntime(t.TempDir(), logger)
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

func TestIndexServed(t *testing.T) {
	rt := testRuntime(t)
	srv := httptest.NewServer(rt.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "<!doctype html") {
		t.Fatalf("body starts %q", buf[:n])
	}

	// static assets
	for _, path := range []string{"/styles.css", "/app.js", "/i18n.js"} {
		r2, err := http.Get(srv.URL + path)
		if err != nil || r2.StatusCode != 200 {
			t.Fatalf("%s -> %v %d", path, err, r2.StatusCode)
		}
		r2.Body.Close()
	}
}

func TestStateEndpoint(t *testing.T) {
	rt := testRuntime(t)
	srv := httptest.NewServer(rt.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["ok"] != true {
		t.Fatalf("body=%v", body)
	}
	if body["configured"] != false {
		t.Fatalf("fresh install must not be configured: %v", body)
	}
	if body["version"] != Version {
		t.Fatalf("version=%v", body["version"])
	}
}

func TestLocalOnlyGuard(t *testing.T) {
	rt := testRuntime(t)
	srv := httptest.NewServer(rt.Handler())
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/api/state", nil)
	req.Host = "evil.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
}

func TestCFTokenLink(t *testing.T) {
	rt := testRuntime(t)
	srv := httptest.NewServer(rt.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/setup/cf/token-link")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		OK  bool   `json:"ok"`
		URL string `json:"url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if !body.OK || !strings.Contains(body.URL, "dash.cloudflare.com/profile/api-tokens") {
		t.Fatalf("body=%+v", body)
	}
	if !strings.Contains(body.URL, "workers_scripts") {
		t.Fatalf("template url missing workers_scripts: %s", body.URL)
	}
}

func TestLangAndReset(t *testing.T) {
	rt := testRuntime(t)
	srv := httptest.NewServer(rt.Handler())
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/lang", "application/json", strings.NewReader(`{"lang":"fa"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("lang status %d", resp.StatusCode)
	}

	resp, err = http.Post(srv.URL+"/api/reset", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("reset status %d", resp.StatusCode)
	}
}
