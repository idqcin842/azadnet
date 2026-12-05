// core.mjs — pure AzadNet protocol logic shared by the Cloudflare Worker and
// the Node test suite. Keep this file free of runtime-specific imports so it
// runs both under `node --test` and inside a Worker isolate.
//
// Mirrors Go packages internal/xrf and internal/xcrypto exactly:
//   frames:  type(1) sid(4) len(4) payload(len)
//   seal:    nonce(12) || AES-256-GCM(ciphertext||tag)
//   keys:    HKDF-SHA256(psk, salt="azadnet-v1", info=LABEL, 32)
//   auth:    HMAC-SHA256(authKey, ts + "." + hex(sha256(body)))

export const FRAME = {
  OPEN: 1,
  DATA: 2,
  CLOSE: 3,
  PING: 4,
  PONG: 5,
  OK: 6,
  ERR: 7,
};

export const HEADER_SIZE = 9;
export const MAX_PAYLOAD = 64 * 1024;
export const MAX_MESSAGE = 1 << 20;
export const EMPTY_DIGEST =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
export const AUTH_WINDOW_SEC = 300;

// Ports Cloudflare Workers TCP sockets may connect to. Everything else is
// rejected up front with a clear error frame.
export const ALLOWED_PORTS = new Set([
  22, 53, 80, 443, 465, 587, 853, 1433, 2052, 2053, 2083, 2087, 2096, 2408,
  3000, 3221, 3478, 3480, 3782, 4200, 4233, 4244, 4443, 4444, 4500, 5000,
  5353, 6379, 6380, 6666, 6667, 8000, 8001, 8008, 8085, 8088, 8090, 8443,
  8880, 8888, 8983, 9000, 9001, 9090, 9200, 9339, 9443, 9980, 10000, 10001,
  12443, 18080, 32400,
]);

const SALT = "azadnet-v1";
const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------------------------------------------------------------- frames

export function encodeFrame(f) {
  const payload = f.payload instanceof Uint8Array ? f.payload : enc.encode(f.payload ?? "");
  const out = new Uint8Array(HEADER_SIZE + payload.length);
  out[0] = f.type;
  const dv = new DataView(out.buffer);
  dv.setUint32(1, f.sid >>> 0);
  dv.setUint32(5, payload.length);
  out.set(payload, HEADER_SIZE);
  return out;
}

export function encodeFrames(frames) {
  const parts = frames.map(encodeFrame);
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function decodeFrames(buf) {
  const frames = [];
  let off = 0;
  while (off < buf.length) {
    if (off + HEADER_SIZE > buf.length) throw new Error("xrf: truncated frame");
    const dv = new DataView(buf.buffer, buf.byteOffset + off, HEADER_SIZE);
    const type = buf[off];
    const sid = dv.getUint32(1);
    const len = dv.getUint32(5);
    if (len > MAX_PAYLOAD) throw new Error("xrf: payload too large");
    if (off + HEADER_SIZE + len > buf.length) throw new Error("xrf: truncated frame");
    frames.push({
      type,
      sid,
      payload: buf.slice(off + HEADER_SIZE, off + HEADER_SIZE + len),
    });
    off += HEADER_SIZE + len;
  }
  return frames;
}

// ---------------------------------------------------------------- crypto

export function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

async function deriveBits(psk, info) {
  const base = await crypto.subtle.importKey("raw", psk, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: enc.encode(SALT), info: enc.encode(info) },
    base,
    256,
  );
  return new Uint8Array(bits);
}

export async function deriveKeys(pskB64) {
  const psk = typeof pskB64 === "string" ? b64ToBytes(pskB64) : pskB64;
  return {
    sealKey: await deriveBits(psk, "frame-v1"),
    authKey: await deriveBits(psk, "auth-v1"),
  };
}

async function importAes(key) {
  return crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function seal(key, plaintext) {
  const k = await importAes(key);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, k, plaintext),
  );
  const out = new Uint8Array(nonce.length + ct.length);
  out.set(nonce, 0);
  out.set(ct, nonce.length);
  return out;
}

export async function open(key, msg) {
  if (msg.length < 12) throw new Error("xcrypto: message authentication failed");
  const k = await importAes(key);
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: msg.subarray(0, 12) },
      k,
      msg.subarray(12),
    );
    return new Uint8Array(pt);
  } catch {
    throw new Error("xcrypto: message authentication failed");
  }
}

export async function sha256Hex(bytes) {
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

export async function computeMAC(authKey, ts, body) {
  const digest = body.length === 0 ? EMPTY_DIGEST : await sha256Hex(body);
  const key = await crypto.subtle.importKey(
    "raw",
    authKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(`${ts}.${digest}`));
  return bytesToHex(new Uint8Array(sig));
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function checkAuth(authKey, tsStr, macHex, body, nowSec) {
  const ts = Number(tsStr);
  if (!Number.isFinite(ts)) return false;
  const now = nowSec ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - ts) > AUTH_WINDOW_SEC) return false;
  const want = await computeMAC(authKey, tsStr, body);
  return timingSafeEqualHex(want, macHex);
}

// ---------------------------------------------------------------- targets

export function parseOpen(payload) {
  const s = dec.decode(payload);
  const idx = s.lastIndexOf(":");
  if (idx <= 0 || idx === s.length - 1) throw new Error("bad target");
  let host = s.slice(0, idx);
  const port = Number(s.slice(idx + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("bad port");
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host.length === 0) throw new Error("bad host");
  return { host, port };
}
