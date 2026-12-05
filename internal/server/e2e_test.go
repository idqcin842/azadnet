package server

// Full-chain integration test: setup config -> POST /api/connect -> the app
// dials a mock Worker over the real WebSocket handshake -> SOCKS5 -> tunnel
// frames -> the mock opens the real TCP target and echoes bytes back.
//
// The mock Worker implements the same protocol as worker/worker.js using the
// shared xrf/xcrypto primitives, so this proves the app plumbing end to end.

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/idqcin842/azadnet/internal/socks5"
	"github.com/idqcin842/azadnet/internal/xcrypto"
	"github.com/idqcin842/azadnet/internal/xrf"
	"github.com/idqcin842/azadnet/internal/xws"
)

// ---- mock worker ---------------------------------------------------------

type mockWorker struct {
	ln  net.Listener
	psk []byte
}

func startMockWorker(t *testing.T, psk []byte) *mockWorker {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mw := &mockWorker{ln: ln, psk: psk}
	srv := &http.Server{Handler: http.HandlerFunc(mw.handler), ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() {
		srv.Close()
		ln.Close()
	})
	return mw
}

func (m *mockWorker) handler(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/healthz":
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true,"app":"azadnet-mock"}`))
	case r.URL.Path == "/x/ws":
		keys := xcrypto.DeriveKeys(m.psk)
		q := r.URL.Query()
		if err := xcrypto.CheckAuth(keys.Auth, q.Get("ts"), q.Get("mac"), nil, time.Now()); err != nil {
			w.WriteHeader(401)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(500)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		ws, err := xws.AcceptServerFromRequest(conn, brw.Reader, r)
		if err != nil {
			conn.Close()
			return
		}
		go m.serveTunnel(ws)
	default:
		w.WriteHeader(404)
	}
}

func (m *mockWorker) serveTunnel(ws *xws.Conn) {
	keys := xcrypto.DeriveKeys(m.psk)
	sessions := map[uint32]net.Conn{}
	var mu sync.Mutex
	defer func() {
		mu.Lock()
		for _, c := range sessions {
			c.Close()
		}
		mu.Unlock()
		ws.Close()
	}()

	for {
		msg, err := ws.ReadMessage()
		if err != nil {
			return
		}
		plain, err := xcrypto.Open(keys.Seal, msg)
		if err != nil {
			continue
		}
		frames, err := xrf.DecodeAll(plain)
		if err != nil {
			continue
		}
		var out []xrf.Frame
		for _, f := range frames {
			switch f.Type {
			case xrf.Open:
				c, err := net.DialTimeout("tcp", string(f.Payload), 5*time.Second)
				if err != nil {
					out = append(out, xrf.Frame{Type: xrf.Err, SID: f.SID, Payload: []byte(err.Error())})
					continue
				}
				mu.Lock()
				sessions[f.SID] = c
				mu.Unlock()
				out = append(out, xrf.Frame{Type: xrf.Ok, SID: f.SID})
				go func(sid uint32, c net.Conn) {
					buf := make([]byte, 32<<10)
					for {
						n, err := c.Read(buf)
						if n > 0 {
							p := make([]byte, n)
							copy(p, buf[:n])
							ws.WriteMessage(xcrypto.Seal(keys.Seal, xrf.Encode(nil, xrf.Frame{Type: xrf.Data, SID: sid, Payload: p})))
						}
						if err != nil {
							ws.WriteMessage(xcrypto.Seal(keys.Seal, xrf.Encode(nil, xrf.Frame{Type: xrf.Close, SID: sid})))
							mu.Lock()
							delete(sessions, sid)
							mu.Unlock()
							c.Close()
							return
						}
					}
				}(f.SID, c)
			case xrf.Data:
				mu.Lock()
				c := sessions[f.SID]
				mu.Unlock()
				if c != nil {
					c.Write(f.Payload)
				}
			case xrf.Close:
				mu.Lock()
				if c := sessions[f.SID]; c != nil {
					c.Close()
					delete(sessions, f.SID)
				}
				mu.Unlock()
			case xrf.Ping:
				out = append(out, xrf.Frame{Type: xrf.Pong, SID: f.SID})
			}
		}
		if len(out) > 0 {
			ws.WriteMessage(xcrypto.Seal(keys.Seal, xrf.Append(nil, out...)))
		}
	}
}

// ---- full chain test -----------------------------------------------------

func TestFullChainTunnel(t *testing.T) {
	// 1. Real TCP echo target.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	echoHost, echoPort, _ := net.SplitHostPort(echoLn.Addr().String())

	// 2. Mock worker with a known PSK.
	psk := []byte("integration-test-psk-0123456789abc")
	mw := startMockWorker(t, psk)

	// 3. Runtime configured against the mock (skip the Cloudflare wizard).
	rt := testRuntime(t)
	cfg, err := rt.st.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg.WorkerURL = "http://" + mw.ln.Addr().String()
	cfg.WorkerName = "mock"
	cfg.SocksAddr = "127.0.0.1:0"
	if err := rt.st.SetSecrets(cfg, "cf-test", "bot-test", psk); err != nil {
		t.Fatal(err)
	}
	if err := rt.st.Save(cfg); err != nil {
		t.Fatal(err)
	}
	rt.cfg = cfg

	srv := httptest.NewServer(rt.Handler())
	defer srv.Close()

	// 4. Connect through the public API.
	resp, err := http.Post(srv.URL+"/api/connect", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var connResp struct {
		OK        bool   `json:"ok"`
		SocksAddr string `json:"socks_addr"`
		Error     string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&connResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !connResp.OK {
		t.Fatalf("connect failed: %s", connResp.Error)
	}

	// 5. Speak SOCKS5 and push bytes through the whole chain.
	proxy, err := net.Dial("tcp", connResp.SocksAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	_ = proxy.SetDeadline(time.Now().Add(15 * time.Second))
	if err := socks5.Handshake(proxy, echoHost, mustAtoi(echoPort)); err != nil {
		t.Fatalf("socks5 handshake: %v", err)
	}
	payload := []byte("salam az zendegi — through worker, tunnel, socks5!")
	if _, err := proxy.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(proxy, got); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("echo mismatch: %q", got)
	}

	// 6. State should report the connection; disconnect cleanly.
	resp, err = http.Get(srv.URL + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Connected bool `json:"connected"`
		Stats     struct {
			Up       int64 `json:"up"`
			Down     int64 `json:"down"`
			Sessions int32 `json:"sessions"`
		} `json:"stats"`
	}
	json.NewDecoder(resp.Body).Decode(&st)
	resp.Body.Close()
	if !st.Connected {
		t.Fatal("state must report connected")
	}
	if st.Stats.Up == 0 || st.Stats.Down == 0 {
		t.Fatalf("traffic counters must move: %+v", st.Stats)
	}

	resp, err = http.Post(srv.URL+"/api/disconnect", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func mustAtoi(s string) int {
	n := 0
	for _, ch := range s {
		n = n*10 + int(ch-'0')
	}
	return n
}
