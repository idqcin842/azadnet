// Package server wires the AzadNet app: local UI, setup wizard API, worker
// deployment, and the running tunnel.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/idqcin842/azadnet/internal/botapi"
	"github.com/idqcin842/azadnet/internal/cfapi"
	"github.com/idqcin842/azadnet/internal/socks5"
	"github.com/idqcin842/azadnet/internal/store"
	"github.com/idqcin842/azadnet/internal/tunnel"
	"github.com/idqcin842/azadnet/internal/xcrypto"
	"github.com/idqcin842/azadnet/internal/xws"
	"github.com/idqcin842/azadnet/web"
	"github.com/idqcin842/azadnet/worker"
)

// Version is stamped into the deployed worker.
const Version = "0.1.0"

// Runtime owns the mutable application state.
type Runtime struct {
	mu   sync.Mutex
	st   *store.Store
	cfg  *store.Config
	log  *log.Logger
	tun  *tunnel.Client
	ln   net.Listener
	up   int64
	down int64
	sess int32
}

// NewRuntime loads config and prepares the runtime.
func NewRuntime(dataDir string, logger *log.Logger) (*Runtime, error) {
	st, err := store.Open(dataDir)
	if err != nil {
		return nil, err
	}
	cfg, err := st.Load()
	if err != nil {
		return nil, err
	}
	return &Runtime{st: st, cfg: cfg, log: logger}, nil
}

// Handler builds the HTTP handler (static UI + JSON API).
func (r *Runtime) Handler() http.Handler {
	mux := http.NewServeMux()

	// static UI
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/" {
			if strings.HasPrefix(req.URL.Path, "/api/") {
				writeJSON(w, 404, map[string]any{"ok": false, "error": "not found"})
				return
			}
			// static asset
			name := strings.TrimPrefix(req.URL.Path, "/")
			f, err := web.Files.Open(name)
			if err != nil {
				http.NotFound(w, req)
				return
			}
			defer f.Close()
			st, _ := f.Stat()
			data, _ := io.ReadAll(f)
			if strings.HasSuffix(name, ".css") {
				w.Header().Set("Content-Type", "text/css; charset=utf-8")
			} else if strings.HasSuffix(name, ".js") {
				w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			} else {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
			}
			http.ServeContent(w, req, name, st.ModTime(), bytes.NewReader(data))
			return
		}
		data, _ := web.Files.ReadFile("index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(data)
	})

	// setup wizard API
	mux.HandleFunc("POST /api/setup/cf", r.apiSetupCF)
	mux.HandleFunc("GET /api/setup/cf/token-link", r.apiCFTokenLink)
	mux.HandleFunc("POST /api/setup/bot", r.apiSetupBot)
	mux.HandleFunc("POST /api/setup/deploy", r.apiDeploy)
	mux.HandleFunc("POST /api/bot/link", r.apiBotLink)

	// runtime API
	mux.HandleFunc("GET /api/state", r.apiState)
	mux.HandleFunc("POST /api/connect", r.apiConnect)
	mux.HandleFunc("POST /api/disconnect", r.apiDisconnect)
	mux.HandleFunc("POST /api/lang", r.apiLang)
	mux.HandleFunc("POST /api/settings", r.apiSettings)
	mux.HandleFunc("POST /api/reset", r.apiReset)

	return localOnly(mux)
}

// localOnly rejects requests that do not target loopback (DNS rebinding guard).
func localOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		host := req.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "localhost" && host != "127.0.0.1" && host != "::1" && host != "[::1]" {
			writeJSON(w, 403, map[string]any{"ok": false, "error": "local access only"})
			return
		}
		next.ServeHTTP(w, req)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func readBody(req *http.Request, v any) error {
	defer req.Body.Close()
	return json.NewDecoder(io.LimitReader(req.Body, 1<<20)).Decode(v)
}

// ------------------------------------------------------------------ state

func (r *Runtime) apiState(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	cfg := *r.cfg
	connected := r.tun != nil
	up := atomic.LoadInt64(&r.up)
	down := atomic.LoadInt64(&r.down)
	sessions := atomic.LoadInt32(&r.sess)
	socksAddr := cfg.SocksAddr
	if r.ln != nil {
		socksAddr = r.ln.Addr().String()
	}
	r.mu.Unlock()

	if socksAddr == "" {
		socksAddr = "127.0.0.1:1080"
	}
	writeJSON(w, 200, map[string]any{
		"ok":           true,
		"configured":   cfg.WorkerURL != "",
		"worker_url":   cfg.WorkerURL,
		"worker_name":  cfg.WorkerName,
		"account_name": cfg.AccountName,
		"bot_username": cfg.BotUsername,
		"bot_chat_id":  cfg.BotChatID,
		"lang":         cfg.Lang,
		"connected":    connected,
		"socks_addr":   socksAddr,
		"has_cf":       cfg.CFTokenEnc != "",
		"has_bot":      cfg.BotTokenEnc != "",
		"version":      Version,
		"stats": map[string]any{
			"up": up, "down": down, "sessions": sessions,
		},
	})
}

func (r *Runtime) apiLang(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Lang string `json:"lang"`
	}
	if err := readBody(req, &body); err != nil || (body.Lang != "en" && body.Lang != "fa") {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "bad lang"})
		return
	}
	r.mu.Lock()
	r.cfg.Lang = body.Lang
	err := r.st.Save(r.cfg)
	r.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (r *Runtime) apiSettings(w http.ResponseWriter, req *http.Request) {
	var body struct {
		SocksAddr string `json:"socks_addr"`
	}
	if err := readBody(req, &body); err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "bad body"})
		return
	}
	if body.SocksAddr != "" {
		if _, _, err := net.SplitHostPort(body.SocksAddr); err != nil {
			writeJSON(w, 400, map[string]any{"ok": false, "error": "bad socks address"})
			return
		}
		r.mu.Lock()
		r.cfg.SocksAddr = body.SocksAddr
		err := r.st.Save(r.cfg)
		r.mu.Unlock()
		if err != nil {
			writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (r *Runtime) apiReset(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	if r.tun != nil {
		r.tun.Close()
		r.tun = nil
	}
	if r.ln != nil {
		r.ln.Close()
		r.ln = nil
	}
	r.cfg = &store.Config{Lang: "en"}
	_ = r.st.Save(r.cfg)
	r.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ------------------------------------------------------------------ cloudflare

func (r *Runtime) apiCFTokenLink(w http.ResponseWriter, req *http.Request) {
	url := cfapi.TokenTemplateURL("AzadNet Relay", map[string]string{
		"workers_scripts": "edit",
	})
	writeJSON(w, 200, map[string]any{"ok": true, "url": url})
}

func (r *Runtime) apiSetupCF(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := readBody(req, &body); err != nil || strings.TrimSpace(body.Token) == "" {
		writeJSON(w, 400, map[string]any{"ok": false, "code": "bad_body", "error": "token required"})
		return
	}
	token := strings.TrimSpace(body.Token)
	client := cfapi.New(token)
	ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)
	defer cancel()

	if err := client.Verify(ctx); err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "code": "cf_invalid", "error": err.Error()})
		return
	}
	accts, err := client.Accounts(ctx)
	if err != nil || len(accts) == 0 {
		writeJSON(w, 400, map[string]any{"ok": false, "code": "cf_invalid", "error": "no accounts visible to this token"})
		return
	}

	r.mu.Lock()
	sealed, err := r.st.SealString(token)
	if err == nil {
		r.cfg.CFTokenEnc = sealed
		r.cfg.AccountID = accts[0].ID
		r.cfg.AccountName = accts[0].Name
		err = r.st.Save(r.cfg)
	}
	r.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "account_id": accts[0].ID, "account_name": accts[0].Name,
	})
}

// ------------------------------------------------------------------ bot

func (r *Runtime) apiSetupBot(w http.ResponseWriter, req *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := readBody(req, &body); err != nil || strings.TrimSpace(body.Token) == "" {
		writeJSON(w, 400, map[string]any{"ok": false, "code": "bad_body", "error": "token required"})
		return
	}
	token := strings.TrimSpace(body.Token)

	// Best-effort direct validation (works when Telegram is reachable).
	validated := false
	username := ""
	ctx, cancel := context.WithTimeout(req.Context(), 8*time.Second)
	defer cancel()
	direct := &botapi.Client{Token: token, Transport: botapi.Direct("", nil)}
	if u, err := direct.GetMe(ctx); err == nil {
		validated = true
		username = u.Username
	}

	r.mu.Lock()
	sealed, err := r.st.SealString(token)
	if err == nil {
		r.cfg.BotTokenEnc = sealed
		if username != "" {
			r.cfg.BotUsername = username
		}
		err = r.st.Save(r.cfg)
	}
	r.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "validated": validated, "username": username})
}

// ------------------------------------------------------------------ deploy

func (r *Runtime) apiDeploy(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	cfg := *r.cfg
	r.mu.Unlock()

	cfToken, botToken, _, err := r.st.GetSecrets(&cfg)
	if err != nil || cfToken == "" {
		writeJSON(w, 400, map[string]any{"ok": false, "code": "not_ready", "error": "cloudflare token missing"})
		return
	}
	if botToken == "" {
		writeJSON(w, 400, map[string]any{"ok": false, "code": "not_ready", "error": "bot token missing"})
		return
	}

	// Generate the install PSK: random material mixed with the bot token hash.
	rnd := make([]byte, 32)
	if _, err := rand.Read(rnd); err != nil {
		writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	psk := xcrypto.DeriveInstallPSK(base64.StdEncoding.EncodeToString(rnd), botToken)
	pskB64 := base64.StdEncoding.EncodeToString(psk)

	name := cfg.WorkerName
	if name == "" {
		name = "azadnet-relay"
	}
	client := cfapi.New(cfToken)
	ctx, cancel := context.WithTimeout(req.Context(), 120*time.Second)
	defer cancel()

	sub, err := client.EnsureSubdomain(ctx, cfg.AccountID, "azadfree")
	if err != nil {
		writeJSON(w, 502, map[string]any{"ok": false, "code": "cf_deploy", "error": "workers subdomain: " + err.Error()})
		return
	}
	if _, err := client.Deploy(ctx, cfg.AccountID, name, worker.Modules(pskB64, Version)); err != nil {
		writeJSON(w, 502, map[string]any{"ok": false, "code": "cf_deploy", "error": "deploy: " + err.Error()})
		return
	}
	workerURL := cfapi.WorkersURL(name, sub)

	// Verify liveness (best effort: workers.dev DNS can lag right after deploy).
	hc := &http.Client{Timeout: 20 * time.Second}
	warning := ""
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(2 * time.Second)
		}
		resp, err := hc.Get(workerURL + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				warning = ""
				break
			}
			warning = fmt.Sprintf("worker healthz status %d", resp.StatusCode)
		} else {
			warning = "worker did not answer yet: " + err.Error()
		}
	}

	// Validate the bot through the relay (works even when Telegram is blocked).
	// A bad bot token must not lose the deployment — it is reported instead.
	keys := xcrypto.DeriveKeys(psk)
	botClient := &botapi.Client{
		Token:     botToken,
		Transport: relayTransport(workerURL, keys.Seal, keys.Auth, hc),
	}
	vctx, vcancel := context.WithTimeout(req.Context(), 30*time.Second)
	defer vcancel()
	username := cfg.BotUsername
	validated := false
	if u, err := botClient.GetMe(vctx); err == nil {
		username = u.Username
		validated = true
	}

	// Persist.
	r.mu.Lock()
	r.cfg.WorkerURL = workerURL
	r.cfg.WorkerName = name
	r.cfg.BotUsername = username
	if err := r.st.SetSecrets(r.cfg, cfToken, botToken, psk); err == nil {
		err = r.st.Save(r.cfg)
	}
	r.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	r.log.Printf("worker deployed: %s (bot validated: %v)", workerURL, validated)
	writeJSON(w, 200, map[string]any{
		"ok": true, "worker_url": workerURL, "bot_username": username,
		"bot_validated": validated, "warning": warning,
	})
}

// ------------------------------------------------------------------ bot link

func (r *Runtime) apiBotLink(w http.ResponseWriter, req *http.Request) {
	bc, err := r.botClient()
	if err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "code": "not_ready", "error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), 40*time.Second)
	defer cancel()

	ups, err := bc.GetUpdates(ctx, 0, 0)
	if err != nil {
		writeJSON(w, 502, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	var chatID int64
	var lastID int64
	for _, u := range ups {
		if u.UpdateID > lastID {
			lastID = u.UpdateID
		}
		if u.Message != nil && u.Message.Chat.ID != 0 {
			chatID = u.Message.Chat.ID
		}
	}
	if chatID == 0 {
		writeJSON(w, 404, map[string]any{
			"ok":    false,
			"code":  "no_start",
			"error": "no /start found — open your bot in Telegram and press Start, then try again",
		})
		return
	}
	// Acknowledge updates and greet.
	_, _ = bc.GetUpdates(ctx, lastID+1, 0)
	msg := "✅ AzadNet is linked to this device.\nYou will get an alert here whenever the VPN connects."
	if r.cfg.Lang == "fa" {
		msg = "✅ آزادنت به این دستگاه متصل شد.\nهر بار که فیلترشکن وصل شود، اینجا به شما اطلاع داده می‌شود."
	}
	_ = bc.SendMessage(ctx, chatID, msg)

	r.mu.Lock()
	r.cfg.BotChatID = chatID
	username := r.cfg.BotUsername
	err = r.st.Save(r.cfg)
	r.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "chat_id": chatID, "username": username})
}

// ------------------------------------------------------------------ connect

func (r *Runtime) apiConnect(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.tun != nil {
		writeJSON(w, 200, map[string]any{"ok": true, "socks_addr": r.ln.Addr().String()})
		return
	}
	_, _, psk, err := r.st.GetSecrets(r.cfg)
	if err != nil || len(psk) == 0 || r.cfg.WorkerURL == "" {
		writeJSON(w, 400, map[string]any{"ok": false, "code": "not_ready", "error": "setup is incomplete"})
		return
	}

	wsURL := r.cfg.WorkerURL + "/x/ws"
	keys := xcrypto.DeriveKeys(psk)
	ts, mac := xcrypto.AuthHeaders(keys.Auth, nil, time.Now())
	wsURL += "?ts=" + ts + "&mac=" + mac

	conn, err := xws.Dial(wsURL)
	if err != nil {
		writeJSON(w, 502, map[string]any{"ok": false, "code": "relay_down", "error": err.Error()})
		return
	}
	tc := tunnel.New(conn, psk)
	tc.KeepAlive(20 * time.Second)

	dial := func(target string) (net.Conn, error) {
		c, err := tc.Open(target)
		if err != nil {
			return nil, err
		}
		cc := &countConn{Conn: c, up: &r.up, down: &r.down, rt: r}
		atomic.AddInt32(&r.sess, 1)
		return cc, nil
	}

	socksAddr := r.cfg.SocksAddr
	if socksAddr == "" {
		socksAddr = "127.0.0.1:1080"
	}
	ln, err := net.Listen("tcp", socksAddr)
	if err != nil {
		tc.Close()
		writeJSON(w, 500, map[string]any{"ok": false, "error": "socks listen: " + err.Error()})
		return
	}
	srv := &socks5.Server{Dial: dial, Log: r.log.Printf}
	go srv.Serve(ln)

	r.tun = tc
	r.ln = ln

	// Best-effort notification through the bot.
	if r.cfg.BotChatID != 0 {
		if bc, err := r.botClient(); err == nil {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				_ = bc.SendMessage(ctx, r.cfg.BotChatID, "🔓 AzadNet connected from this device.")
			}()
		}
	}

	r.log.Printf("connected; socks5 on %s", ln.Addr())
	writeJSON(w, 200, map[string]any{"ok": true, "socks_addr": ln.Addr().String()})
}

func (r *Runtime) apiDisconnect(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	if r.tun != nil {
		r.tun.Close()
		r.tun = nil
	}
	if r.ln != nil {
		r.ln.Close()
		r.ln = nil
	}
	atomic.StoreInt32(&r.sess, 0)
	r.mu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ------------------------------------------------------------------ helpers

func (r *Runtime) botClient() (*botapi.Client, error) {
	_, botToken, psk, err := r.st.GetSecrets(r.cfg)
	if err != nil || botToken == "" {
		return nil, errors.New("bot token missing")
	}
	if r.cfg.WorkerURL == "" {
		return nil, errors.New("worker not deployed")
	}
	keys := xcrypto.DeriveKeys(psk)
	hc := &http.Client{Timeout: 60 * time.Second}
	return &botapi.Client{
		Token:     botToken,
		Transport: relayTransport(r.cfg.WorkerURL, keys.Seal, keys.Auth, hc),
	}, nil
}

// relayTransport sends sealed Bot API calls through the deployed worker.
func relayTransport(workerURL string, sealKey, authKey []byte, hc *http.Client) botapi.Transport {
	return func(ctx context.Context, token, method string, params map[string]any) (json.RawMessage, error) {
		payload, err := json.Marshal(map[string]any{"token": token, "method": method, "params": params})
		if err != nil {
			return nil, err
		}
		sealed := xcrypto.Seal(sealKey, payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, workerURL+"/api/tg", bytes.NewReader(sealed))
		if err != nil {
			return nil, err
		}
		ts, mac := xcrypto.AuthHeaders(authKey, sealed, time.Now())
		req.Header.Set("X-Azad-TS", ts)
		req.Header.Set("X-Azad-MAC", mac)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("relay: HTTP %d", resp.StatusCode)
		}
		plain, err := xcrypto.Open(sealKey, body)
		if err != nil {
			return nil, fmt.Errorf("relay: bad response seal")
		}
		var envelope struct {
			OK          bool            `json:"ok"`
			Result      json.RawMessage `json:"result"`
			Description string          `json:"description"`
			ErrorCode   int             `json:"error_code"`
		}
		if err := json.Unmarshal(plain, &envelope); err != nil {
			return nil, fmt.Errorf("relay: bad payload")
		}
		if !envelope.OK {
			return nil, fmt.Errorf("botapi: %d %s", envelope.ErrorCode, envelope.Description)
		}
		return envelope.Result, nil
	}
}

// countConn counts bytes and active sessions.
type countConn struct {
	net.Conn
	up, down *int64
	rt       *Runtime
	once     sync.Once
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	atomic.AddInt64(c.down, int64(n))
	return n, err
}

func (c *countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	atomic.AddInt64(c.up, int64(n))
	return n, err
}

func (c *countConn) Close() error {
	c.once.Do(func() { atomic.AddInt32(&c.rt.sess, -1) })
	return c.Conn.Close()
}

// DataDir returns the default data directory.
func DataDir() string {
	if d := os.Getenv("AZADNET_DATA"); d != "" {
		return d
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".azadnet")
	}
	return ".azadnet"
}
