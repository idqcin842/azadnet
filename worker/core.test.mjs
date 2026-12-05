// core.test.mjs — Node tests for the worker protocol logic.
// Run with: node --test worker/
import test from "node:test";
import assert from "node:assert/strict";
import {
  FRAME,
  encodeFrame,
  encodeFrames,
  decodeFrames,
  deriveKeys,
  seal,
  open,
  checkAuth,
  computeMAC,
  parseOpen,
  sha256Hex,
  bytesToHex,
  b64ToBytes,
  EMPTY_DIGEST,
  ALLOWED_PORTS,
} from "./core.mjs";

const enc = new TextEncoder();

test("frame encode/decode round trip", () => {
  const frames = [
    { type: FRAME.OPEN, sid: 1, payload: enc.encode("example.com:443") },
    { type: FRAME.DATA, sid: 42, payload: new Uint8Array(1000).fill(0xab) },
    { type: FRAME.CLOSE, sid: 7, payload: new Uint8Array(0) },
  ];
  const buf = encodeFrames(frames);
  const got = decodeFrames(buf);
  assert.equal(got.length, 3);
  for (let i = 0; i < frames.length; i++) {
    assert.equal(got[i].type, frames[i].type);
    assert.equal(got[i].sid, frames[i].sid);
    assert.deepEqual(got[i].payload, frames[i].payload);
  }
});

test("decode rejects truncated buffers", () => {
  const buf = encodeFrame({ type: FRAME.DATA, sid: 3, payload: enc.encode("hello") });
  for (let cut = 1; cut < buf.length; cut++) {
    assert.throws(() => decodeFrames(buf.slice(0, cut)));
  }
});

test("decode rejects oversized payloads", () => {
  const bad = new Uint8Array([2, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]);
  assert.throws(() => decodeFrames(bad));
});

test("seal/open round trip with random keys", async () => {
  const psk = crypto.getRandomValues(new Uint8Array(32));
  const { sealKey } = await deriveKeys(psk);
  const msg = enc.encode("salam donya — hello, این یک تست است");
  const sealed = await seal(sealKey, msg);
  assert.notDeepEqual(sealed, msg);
  const got = await open(sealKey, sealed);
  assert.deepEqual(got, msg);
});

test("open rejects tampering and wrong keys", async () => {
  const a = (await deriveKeys(crypto.getRandomValues(new Uint8Array(32)))).sealKey;
  const b = (await deriveKeys(crypto.getRandomValues(new Uint8Array(32)))).sealKey;
  const sealed = await seal(a, enc.encode("payload"));
  await assert.rejects(() => open(b, sealed));
  const tampered = sealed.slice();
  tampered[tampered.length - 1] ^= 0xff;
  await assert.rejects(() => open(a, tampered));
});

// Vector shared with Go test TestHKDFVector in internal/xcrypto.
test("HKDF vector matches Go implementation", async () => {
  const ikm = enc.encode("azadnet-vector-ikm");
  const { sealKey, authKey } = await deriveKeys(ikm);
  assert.equal(
    bytesToHex(sealKey),
    "eb7e2efdbc6563c33ab31e20a57feba991a31503b0c73f19a4e5dbdb59d0c19c",
  );
  assert.equal(
    bytesToHex(authKey),
    "05c62515bfc8e64019044b5c436f30a51f314517760937a7a41c5dda2e768f4d",
  );
});

test("auth headers validate and expire", async () => {
  const { authKey } = await deriveKeys(crypto.getRandomValues(new Uint8Array(32)));
  const body = enc.encode("request-body");
  const ts = "1700000000";
  const mac = await computeMAC(authKey, ts, body);
  assert.equal(await checkAuth(authKey, ts, mac, body, 1700000000), true);
  assert.equal(await checkAuth(authKey, ts, mac, enc.encode("other"), 1700000000), false);
  assert.equal(await checkAuth(authKey, ts, mac, body, 1700000000 + 600), false);
  assert.equal(await checkAuth(authKey, ts, mac, body, 1700000000 - 600), false);
  assert.equal(await checkAuth(authKey, "nan", mac, body, 1700000000), false);
});

test("empty body digest is pinned", async () => {
  assert.equal(await sha256Hex(new Uint8Array(0)), EMPTY_DIGEST);
  const { authKey } = await deriveKeys(crypto.getRandomValues(new Uint8Array(32)));
  const ts = "1700000000";
  const mac = await computeMAC(authKey, ts, new Uint8Array(0));
  assert.equal(await checkAuth(authKey, ts, mac, new Uint8Array(0), 1700000000), true);
});

test("parseOpen handles hosts and brackets", () => {
  assert.deepEqual(parseOpen(enc.encode("example.com:443")), {
    host: "example.com",
    port: 443,
  });
  assert.deepEqual(parseOpen(enc.encode("[::1]:80")), { host: "::1", port: 80 });
  assert.throws(() => parseOpen(enc.encode("no-port")));
  assert.throws(() => parseOpen(enc.encode("host:0")));
  assert.throws(() => parseOpen(enc.encode("host:99999")));
});

test("allowed ports cover web and dns", () => {
  for (const p of [80, 443, 53, 8085, 8443]) {
    assert.ok(ALLOWED_PORTS.has(p), `port ${p} must be allowed`);
  }
  assert.ok(!ALLOWED_PORTS.has(25), "smtp must stay blocked");
  assert.ok(!ALLOWED_PORTS.has(8080), "8080 is not on Cloudflare's TCP list");
});

test("b64ToBytes round trip", async () => {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const b64 = btoa(String.fromCharCode(...raw));
  assert.deepEqual(b64ToBytes(b64), raw);
});
