// Package cfapi is a small Cloudflare API client covering exactly what AzadNet
// needs: verify a token, list accounts, manage the workers.dev subdomain, and
// deploy or delete a Worker script.
package cfapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"time"
)

const defaultBase = "https://api.cloudflare.com/client/v4"

// Client talks to the Cloudflare v4 API with a bearer token.
type Client struct {
	Token string
	Base  string
	HTTP  *http.Client
}

// New returns a client with sensible defaults.
func New(token string) *Client {
	return &Client{Token: token, Base: defaultBase, HTTP: &http.Client{Timeout: 60 * time.Second}}
}

// Account is a Cloudflare account.
type Account struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type envelope struct {
	Success    bool            `json:"success"`
	Errors     []apiError      `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo *struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e apiError) Error() string { return fmt.Sprintf("cfapi: %d %s", e.Code, e.Message) }

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body io.Reader, contentType string) (*envelope, error) {
	u := c.Base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("cfapi: bad response (HTTP %d)", resp.StatusCode)
	}
	if !env.Success {
		if len(env.Errors) > 0 {
			return nil, env.Errors[0]
		}
		return nil, fmt.Errorf("cfapi: request failed (HTTP %d)", resp.StatusCode)
	}
	return &env, nil
}

// Verify checks that the API token is valid and active.
func (c *Client) Verify(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodGet, "/user/tokens/verify", nil, nil, "")
	return err
}

// Accounts lists the accounts visible to the token.
func (c *Client) Accounts(ctx context.Context) ([]Account, error) {
	env, err := c.do(ctx, http.MethodGet, "/accounts", url.Values{"per_page": {"50"}}, nil, "")
	if err != nil {
		return nil, err
	}
	var out []Account
	if err := json.Unmarshal(env.Result, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Subdomain returns the account's workers.dev subdomain ("" when unset).
func (c *Client) Subdomain(ctx context.Context, accountID string) (string, error) {
	env, err := c.do(ctx, http.MethodGet, "/accounts/"+accountID+"/workers/subdomain", nil, nil, "")
	if err != nil {
		return "", err
	}
	var res struct {
		Subdomain string `json:"subdomain"`
	}
	if err := json.Unmarshal(env.Result, &res); err != nil {
		return "", err
	}
	return res.Subdomain, nil
}

// EnsureSubdomain sets the workers.dev subdomain when missing and returns it.
func (c *Client) EnsureSubdomain(ctx context.Context, accountID, want string) (string, error) {
	got, err := c.Subdomain(ctx, accountID)
	if err == nil && got != "" {
		return got, nil
	}
	body, _ := json.Marshal(map[string]string{"subdomain": want})
	env, err := c.do(ctx, http.MethodPut, "/accounts/"+accountID+"/workers/subdomain",
		nil, bytes.NewReader(body), "application/json")
	if err != nil {
		return "", err
	}
	var res struct {
		Subdomain string `json:"subdomain"`
	}
	if err := json.Unmarshal(env.Result, &res); err != nil {
		return "", err
	}
	return res.Subdomain, nil
}

// workerMetadata is the multipart metadata part for ES module uploads.
type workerMetadata struct {
	MainModule string   `json:"main_module"`
	Bindings   []string `json:"bindings,omitempty"`
	CompatDate string   `json:"compatibility_date"`
}

// Deploy uploads an ES module Worker script (main module "worker.js" plus any
// imported modules) and returns "" on success.
func (c *Client) Deploy(ctx context.Context, accountID, name string, modules map[string]string) (string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	meta, _ := json.Marshal(workerMetadata{
		MainModule: "worker.js",
		CompatDate: "2025-11-01",
	})
	mw, err := w.CreateFormField("metadata")
	if err != nil {
		return "", err
	}
	if _, err := mw.Write(meta); err != nil {
		return "", err
	}
	// Each module part must declare an ES-module content type or Cloudflare
	// rejects the upload ("Main module must be an ES module").
	for _, modName := range []string{"worker.js", "core.mjs"} {
		src, ok := modules[modName]
		if !ok {
			continue
		}
		partHeader := make(textproto.MIMEHeader)
		partHeader.Set("Content-Disposition", `form-data; name="`+modName+`"; filename="`+modName+`"`)
		partHeader.Set("Content-Type", "application/javascript+module")
		fw, err := w.CreatePart(partHeader)
		if err != nil {
			return "", err
		}
		if _, err := fw.Write([]byte(src)); err != nil {
			return "", err
		}
	}
	_ = w.Close()

	if _, err := c.do(ctx, http.MethodPut, "/accounts/"+accountID+"/workers/scripts/"+url.PathEscape(name),
		nil, &buf, w.FormDataContentType()); err != nil {
		return "", err
	}
	// Raw uploads do NOT register the {name}.{subdomain}.workers.dev route;
	// without it the script answers 404 "There is nothing here yet"
	// (wrangler/CLI do this in a separate call — we must too).
	if err := c.EnableWorkersDev(ctx, accountID, name); err != nil {
		return "", err
	}
	return "", nil
}

// EnableWorkersDev turns on the workers.dev route for the script.
func (c *Client) EnableWorkersDev(ctx context.Context, accountID, name string) error {
	body, _ := json.Marshal(map[string]bool{"enabled": true, "previews_enabled": false})
	_, err := c.do(ctx, http.MethodPost, "/accounts/"+accountID+"/workers/scripts/"+url.PathEscape(name)+"/subdomain",
		nil, bytes.NewReader(body), "application/json")
	return err
}

// Delete removes a Worker script.
func (c *Client) Delete(ctx context.Context, accountID, name string) error {
	_, err := c.do(ctx, http.MethodDelete, "/accounts/"+accountID+"/workers/scripts/"+url.PathEscape(name),
		nil, nil, "")
	return err
}

// PermissionGroup is a token permission group (used to build template URLs).
type PermissionGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// PermissionGroups lists the token permission groups for template URLs.
func (c *Client) PermissionGroups(ctx context.Context) ([]PermissionGroup, error) {
	env, err := c.do(ctx, http.MethodGet, "/user/tokens/permission_groups", nil, nil, "")
	if err != nil {
		return nil, err
	}
	var out []PermissionGroup
	if err := json.Unmarshal(env.Result, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ErrNotFound reports a missing resource.
var ErrNotFound = errors.New("cfapi: not found")

// WorkersURL builds the public workers.dev URL for a script.
func WorkersURL(name, subdomain string) string {
	return fmt.Sprintf("https://%s.%s.workers.dev", name, subdomain)
}

// TokenTemplateURL builds a Cloudflare dashboard URL that pre-fills the token
// creation form with the given permission keys (e.g. workers_scripts/edit).
func TokenTemplateURL(name string, perms map[string]string) string {
	type perm struct {
		Key  string `json:"key"`
		Type string `json:"type"`
	}
	list := make([]perm, 0, len(perms))
	// Stable order: workers_scripts first, then the rest alphabetically.
	if t, ok := perms["workers_scripts"]; ok {
		list = append(list, perm{Key: "workers_scripts", Type: t})
	}
	for k, t := range perms {
		if k == "workers_scripts" {
			continue
		}
		list = append(list, perm{Key: k, Type: t})
	}
	// Sort remaining keys for determinism.
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].Key < list[j-1].Key; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
	raw, _ := json.Marshal(list)
	q := url.Values{}
	q.Set("permissionGroupKeys", string(raw))
	q.Set("accountId", "*")
	q.Set("zoneId", "all")
	q.Set("name", name)
	return "https://dash.cloudflare.com/profile/api-tokens?" + q.Encode()
}
