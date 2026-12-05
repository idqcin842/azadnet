package cfapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestServer(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &Client{Token: "test-token", Base: srv.URL, HTTP: srv.Client()}, srv
}

func okEnvelope(result any) string {
	raw, _ := json.Marshal(result)
	env := map[string]any{"success": true, "errors": []any{}, "result": json.RawMessage(raw)}
	b, _ := json.Marshal(env)
	return string(b)
}

func TestVerifyAndAccounts(t *testing.T) {
	c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("missing bearer token")
		}
		switch r.URL.Path {
		case "/user/tokens/verify":
			w.Write([]byte(okEnvelope(map[string]string{"status": "active"})))
		case "/accounts":
			w.Write([]byte(okEnvelope([]map[string]string{{"id": "acct1", "name": "My Account"}})))
		default:
			http.NotFound(w, r)
		}
	})
	ctx := context.Background()
	if err := c.Verify(ctx); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	accts, err := c.Accounts(ctx)
	if err != nil {
		t.Fatalf("Accounts: %v", err)
	}
	if len(accts) != 1 || accts[0].ID != "acct1" {
		t.Fatalf("accounts: %+v", accts)
	}
}

func TestVerifyFailure(t *testing.T) {
	c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}],"result":null}`))
	})
	err := c.Verify(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Invalid access token") {
		t.Fatalf("err=%v", err)
	}
}

func TestDeployMultipart(t *testing.T) {
	var gotScript, gotMeta, gotSub string
	c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/workers/scripts/azadnet-test/subdomain") {
			body, _ := io.ReadAll(r.Body)
			gotSub = string(body)
			w.Write([]byte(okEnvelope(map[string]bool{"enabled": true})))
			return
		}
		if r.Method != http.MethodPut || !strings.HasSuffix(r.URL.Path, "/workers/scripts/azadnet-test") {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Errorf("parse: %v", err)
			w.WriteHeader(400)
			return
		}
		gotMeta = r.FormValue("metadata")
		file, _, err := r.FormFile("worker.js")
		if err != nil {
			t.Errorf("worker.js part: %v", err)
			w.WriteHeader(400)
			return
		}
		defer file.Close()
		buf := make([]byte, 1024)
		n, _ := file.Read(buf)
		gotScript = string(buf[:n])
		w.Write([]byte(okEnvelope(map[string]string{"script": "azadnet-test"})))
	})
	_, err := c.Deploy(context.Background(), "acct1", "azadnet-test", map[string]string{
		"worker.js": "export default {fetch(){}}",
		"core.mjs":  "export const x = 1;",
	})
	if err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if !strings.Contains(gotMeta, `"main_module":"worker.js"`) {
		t.Fatalf("metadata=%s", gotMeta)
	}
	if !strings.Contains(gotScript, "export default") {
		t.Fatalf("script=%s", gotScript)
	}
	if !strings.Contains(gotSub, `"enabled":true`) {
		t.Fatalf("subdomain enable body=%s", gotSub)
	}
}

func TestSubdomainEnsure(t *testing.T) {
	sets := 0
	c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/workers/subdomain"):
			if sets == 0 {
				w.Write([]byte(okEnvelope(map[string]string{"subdomain": ""})))
			} else {
				w.Write([]byte(okEnvelope(map[string]string{"subdomain": "azadfree"})))
			}
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/workers/subdomain"):
			sets++
			w.Write([]byte(okEnvelope(map[string]string{"subdomain": "azadfree"})))
		default:
			http.NotFound(w, r)
		}
	})
	got, err := c.EnsureSubdomain(context.Background(), "acct1", "azadfree")
	if err != nil {
		t.Fatal(err)
	}
	if got != "azadfree" || sets != 1 {
		t.Fatalf("got=%s sets=%d", got, sets)
	}
}

func TestTokenTemplateURL(t *testing.T) {
	u := TokenTemplateURL("AzadNet Relay", map[string]string{"workers_scripts": "edit"})
	for _, want := range []string{
		"https://dash.cloudflare.com/profile/api-tokens?",
		"workers_scripts",
		"edit",
		"name=AzadNet+Relay",
		"accountId=%2A",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("url %q missing %q", u, want)
		}
	}
	if got := WorkersURL("azadnet", "azadfree"); got != "https://azadnet.azadfree.workers.dev" {
		t.Errorf("WorkersURL=%s", got)
	}
}

func TestDelete(t *testing.T) {
	deleted := false
	c, _ := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted = true
		}
		w.Write([]byte(okEnvelope(map[string]any{})))
	})
	if err := c.Delete(context.Background(), "acct1", "x"); err != nil {
		t.Fatal(err)
	}
	if !deleted {
		t.Fatal("DELETE not issued")
	}
}
