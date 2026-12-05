// worker.js — AzadNet Cloudflare Worker relay. Deployed automatically by the
// AzadNet app. Three roles:
//
//   1. /x/ws   — the encrypted tunnel: TCP sessions relayed via cloudflare:sockets
//   2. /api/tg — authenticated Telegram Bot API relay (for users behind blocks)
//   3. /healthz — liveness probe
//
// Security model:
//   - Every request is authenticated with HMAC-SHA256 over ts + body digest.
//   - Tunnel payloads are end-to-end sealed with AES-256-GCM; the worker only
//     moves ciphertext it can open itself (it holds the deploy-time PSK so it
//     can relay TCP — the operator's Cloudflare account is the trust boundary).
//   - Outbound TCP is limited to Cloudflare's allowed port list.
//   - The Telegram bot token is never stored here; it transits sealed and is
//     used per-call.

import { connect } from "cloudflare:sockets";
import {
  FRAME,
  ALLOWED_PORTS,
  deriveKeys,
  seal,
  open,
  checkAuth,
  decodeFrames,
  encodeFrames,
  parseOpen,
} from "./core.mjs";

const PSK_B64 = "__AZADNET_PSK_B64__";
const VERSION = "__AZADNET_VERSION__";

const enc = new TextEncoder();
const dec = new TextDecoder();

let keysPromise = null;
function keys() {
  if (!keysPromise) keysPromise = deriveKeys(PSK_B64);
  return keysPromise;
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function sealedResponse(bytes) {
  return new Response(bytes, {
    status: 200,
    headers: { "content-type": "application/octet-stream" },
  });
}

async function authenticate(req, body) {
  const k = await keys();
  const url = new URL(req.url);
  // Headers for regular requests; query fallback for the WebSocket handshake.
  const ts = req.headers.get("x-azad-ts") || url.searchParams.get("ts") || "";
  const mac = req.headers.get("x-azad-mac") || url.searchParams.get("mac") || "";
  const ok = await checkAuth(k.authKey, ts, mac, body);
  return { k, ok };
}

export default {
  async fetch(req) {
    const url = new URL(req.url);
    try {
      if (url.pathname === "/healthz") {
        return json({ ok: true, app: "azadnet", version: VERSION });
      }
      if (url.pathname === "/api/getme" && req.method === "POST") {
        return telegramCall(req, true);
      }
      if (url.pathname === "/api/tg" && req.method === "POST") {
        return telegramCall(req, false);
      }
      if (url.pathname === "/x/ws") {
        return tunnel(req);
      }
      return json({ ok: false, error: "not found" }, 404);
    } catch (e) {
      return json({ ok: false, error: String((e && e.message) || e) }, 500);
    }
  },
};

// ------------------------------------------------------------- telegram

async function telegramCall(req, isGetMe) {
  const body = new Uint8Array(await req.arrayBuffer());
  const { k, ok } = await authenticate(req, body);
  if (!ok) return json({ ok: false, error: "unauthorized" }, 401);

  const plain = await open(k.sealKey, body);
  const call = JSON.parse(dec.decode(plain));
  if (!call || typeof call.token !== "string" || !/^\d+:[A-Za-z0-9_-]+$/.test(call.token)) {
    return json({ ok: false, error: "bad bot token" }, 400);
  }

  let tgURL;
  let init;
  if (isGetMe) {
    tgURL = `https://api.telegram.org/bot${call.token}/getMe`;
    init = { method: "GET" };
  } else {
    const method = String(call.method || "").replace(/[^a-zA-Z]/g, "");
    if (!method) return json({ ok: false, error: "bad method" }, 400);
    tgURL = `https://api.telegram.org/bot${call.token}/${method}`;
    init = {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(call.params || {}),
    };
  }

  const resp = await fetch(tgURL, init);
  const raw = await resp.text();
  return sealedResponse(await seal(k.sealKey, enc.encode(raw)));
}

// ------------------------------------------------------------- tunnel

async function tunnel(req) {
  const body = new Uint8Array(0); // handshake is a GET: MAC covers an empty body
  const { k, ok } = await authenticate(req, body);
  if (!ok) return json({ ok: false, error: "unauthorized" }, 401);

  const upgrade = req.headers.get("Upgrade") || "";
  if (upgrade.toLowerCase() !== "websocket") {
    return json({ ok: false, error: "websocket upgrade required" }, 426);
  }

  const pair = new WebSocketPair();
  const [client, server] = [pair[0], pair[1]];
  server.accept();
  runSession(server, k).catch(() => {});
  return new Response(null, { status: 101, webSocket: client });
}

async function runSession(ws, k) {
  const sessions = new Map(); // sid -> { socket, writer }
  const pending = []; // frames waiting to be flushed
  let flushTimer = null;

  function queue(frames) {
    for (const f of frames) pending.push(f);
    if (flushTimer === null) {
      flushTimer = setTimeout(flush, 5);
    }
  }

  async function flush() {
    flushTimer = null;
    if (pending.length === 0) return;
    const batch = pending.splice(0, pending.length);
    try {
      ws.send(await seal(k.sealKey, encodeFrames(batch)));
    } catch {
      /* peer gone */
    }
  }

  async function pump(sid, socket) {
    const reader = socket.readable.getReader();
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        queue([{ type: FRAME.DATA, sid, payload: value }]);
      }
      queue([{ type: FRAME.CLOSE, sid }]);
    } catch (e) {
      queue([
        {
          type: FRAME.ERR,
          sid,
          payload: enc.encode(String((e && e.message) || e)),
        },
      ]);
    } finally {
      const s = sessions.get(sid);
      if (s) {
        sessions.delete(sid);
        try {
          s.writer.close();
        } catch {
          /* already closed */
        }
      }
    }
  }

  async function handleFrame(f) {
    switch (f.type) {
      case FRAME.OPEN: {
        let target;
        try {
          target = parseOpen(f.payload);
        } catch {
          queue([{ type: FRAME.ERR, sid: f.sid, payload: enc.encode("bad target") }]);
          return;
        }
        if (!ALLOWED_PORTS.has(target.port)) {
          queue([
            {
              type: FRAME.ERR,
              sid: f.sid,
              payload: enc.encode(`port ${target.port} not allowed on Cloudflare Workers`),
            },
          ]);
          return;
        }
        if (sessions.has(f.sid)) {
          queue([{ type: FRAME.ERR, sid: f.sid, payload: enc.encode("sid in use") }]);
          return;
        }
        let socket = null;
        try {
          const socket = connect({ hostname: target.host, port: target.port });
          const writer = socket.writable.getWriter();
          sessions.set(f.sid, { socket, writer });
          // Surface connect failures as ERR instead of hanging the client:
          // only confirm OPEN once the TCP connection is actually established.
          // A filtered destination can leave `opened` pending forever — cap it.
          await Promise.race([
            socket.opened,
            new Promise((_, reject) =>
              setTimeout(() => reject(new Error("connect timeout")), 15000)
            ),
          ]);
          queue([{ type: FRAME.OK, sid: f.sid }]);
          pump(f.sid, socket);
        } catch (e) {
          sessions.delete(f.sid);
          if (socket) {
            try {
              socket.close();
            } catch {
              /* already closed */
            }
          }
          queue([
            {
              type: FRAME.ERR,
              sid: f.sid,
              payload: enc.encode(String((e && e.message) || e)),
            },
          ]);
        }
        return;
      }
      case FRAME.DATA: {
        const s = sessions.get(f.sid);
        if (!s) return;
        try {
          await s.writer.write(f.payload.slice());
        } catch (e) {
          // Don't swallow write errors silently: tell the peer the stream died.
          queue([
            {
              type: FRAME.ERR,
              sid: f.sid,
              payload: enc.encode(String((e && e.message) || e)),
            },
          ]);
        }
        return;
      }
      case FRAME.CLOSE: {
        const s = sessions.get(f.sid);
        if (s) {
          sessions.delete(f.sid);
          try {
            s.writer.close();
          } catch {
            /* noop */
          }
          try {
            s.socket.close();
          } catch {
            /* noop */
          }
        }
        return;
      }
      case FRAME.PING:
        queue([{ type: FRAME.PONG, sid: f.sid }]);
        return;
      default:
        return;
    }
  }

  ws.addEventListener("message", (ev) => {
    // Handle frames without head-of-line blocking: one slow connect() must
    // not stall other sessions' data on the same socket.
    (async () => {
      const data = new Uint8Array(ev.data);
      const plain = await open(k.sealKey, data);
      for (const f of decodeFrames(plain)) {
        handleFrame(f).catch(() => {});
      }
    })().catch(() => {});
  });

  const teardown = () => {
    for (const [, s] of sessions) {
      try {
        s.socket.close();
      } catch {
        /* noop */
      }
    }
    sessions.clear();
    if (flushTimer !== null) clearTimeout(flushTimer);
  };
  ws.addEventListener("close", teardown);
  ws.addEventListener("error", teardown);
}
