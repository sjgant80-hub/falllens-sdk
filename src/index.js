// @ai-native-solutions/falllens-sdk
// Peer-relay URL viewer primitives — content-addressed cache, Ed25519 signing,
// CID verification, blocklist + size + rate policy, response bundles.
// Extracted verbatim from the FallLens single-file tool.

import { webcrypto as _wc } from 'node:crypto';
const subtle = (globalThis.crypto?.subtle) || _wc.subtle;
const getRandomValues = (buf) => (globalThis.crypto?.getRandomValues?.(buf)) || _wc.getRandomValues(buf);

// ---- base64 helpers ----
export function b64e(buf) {
  const b = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return Buffer.from(s, 'binary').toString('base64');
}
export function b64d(str) {
  const s = Buffer.from(str, 'base64').toString('binary');
  const b = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
  return b.buffer;
}

// ---- SHA-256 CID ----
export async function sha256(bytes) {
  const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const h = await subtle.digest('SHA-256', src);
  const b = new Uint8Array(h);
  return Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');
}

// ---- Ed25519 identity ----
export async function generateKeypair() {
  try {
    const kp = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    const pkRaw = await subtle.exportKey('spki', kp.publicKey);
    const skRaw = await subtle.exportKey('pkcs8', kp.privateKey);
    const pkB64 = b64e(pkRaw);
    const skB64 = b64e(skRaw);
    return { pk: kp.publicKey, sk: kp.privateKey, pkB64, skB64, did: 'did:key:' + pkB64.slice(0, 32) };
  } catch (e) {
    const rnd = new Uint8Array(32);
    getRandomValues(rnd);
    const pkB64 = b64e(rnd.buffer);
    return { pk: null, sk: null, pkB64, skB64: null, did: 'did:key:' + pkB64.slice(0, 32) };
  }
}

export async function importKeypair(pkB64, skB64) {
  const pk = await subtle.importKey('spki', b64d(pkB64), { name: 'Ed25519' }, true, ['verify']);
  const sk = skB64 ? await subtle.importKey('pkcs8', b64d(skB64), { name: 'Ed25519' }, true, ['sign']) : null;
  return { pk, sk, pkB64, skB64, did: 'did:key:' + pkB64.slice(0, 32) };
}

export async function signBytes(sk, bytes) {
  if (!sk) return null;
  const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const sig = await subtle.sign({ name: 'Ed25519' }, sk, src);
  return b64e(sig);
}

export async function verifyBytes(pkB64, sigB64, bytes) {
  try {
    const pk = await subtle.importKey('spki', b64d(pkB64), { name: 'Ed25519' }, true, ['verify']);
    const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    return await subtle.verify({ name: 'Ed25519' }, pk, b64d(sigB64), src);
  } catch (e) { return false; }
}

// ---- URL normalization ----
export function normalizeUrl(u) {
  if (!/^https?:\/\//i.test(u)) return 'https://' + u;
  return u;
}

// ---- Blocklist policy ----
export function parseBlocklist(text) {
  return String(text || '')
    .split('\n')
    .map(s => s.trim())
    .filter(Boolean);
}

export function isBlocked(url, blocklist) {
  const bl = Array.isArray(blocklist) ? blocklist : parseBlocklist(blocklist);
  try {
    const u = new URL(url);
    return bl.some(d => u.hostname.includes(d));
  } catch (e) {
    return false;
  }
}

// ---- Default relay config ----
export const DEFAULT_CONFIG = Object.freeze({
  relayOn: false,
  rateLimit: 10,     // req/min per peer
  sizeLimit: 5,      // MB
  timeoutMs: 15000,
  blocklist: '',
  lanFirst: true,
  raceN: 3
});

export function loadConfig(overrides = {}) {
  return { ...DEFAULT_CONFIG, ...overrides };
}

// ---- Fetch through relay (bundle producer) ----
// Returns a signed content-addressed response bundle.
export async function relayFetch(url, cfg = {}, signerDid = null) {
  const merged = loadConfig(cfg);
  if (isBlocked(url, merged.blocklist)) throw new Error('blocked by relay policy');

  const ctrl = new AbortController();
  const to = setTimeout(() => ctrl.abort(), merged.timeoutMs);
  try {
    const r = await fetch(url, { signal: ctrl.signal, redirect: 'follow' });
    clearTimeout(to);
    const ct = r.headers.get('content-type') || 'text/html';
    const buf = await r.arrayBuffer();
    const maxBytes = merged.sizeLimit * 1024 * 1024;
    if (buf.byteLength > maxBytes) {
      throw new Error('response too large (' + (buf.byteLength / 1024 / 1024).toFixed(2) + ' MB)');
    }
    const bytes = new Uint8Array(buf);
    const cid = await sha256(bytes);
    return {
      url,
      cid,
      contentType: ct,
      bytes,
      ts: Date.now(),
      status: r.status,
      relay: signerDid || null
    };
  } catch (e) {
    clearTimeout(to);
    throw e;
  }
}

// ---- Verify a response bundle by CID ----
export async function verifyBundle(bundle) {
  const got = await sha256(bundle.bytes);
  return got === bundle.cid;
}

// ---- Pack a bundle for transport (signed) ----
export async function packBundle(bundle, keypair) {
  const sig = keypair?.sk ? await signBytes(keypair.sk, bundle.bytes) : null;
  return {
    type: 'fetch.res',
    url: bundle.url,
    cid: bundle.cid,
    contentType: bundle.contentType,
    bytes: b64e(bundle.bytes.buffer.slice(bundle.bytes.byteOffset, bundle.bytes.byteOffset + bundle.bytes.byteLength)),
    sig,
    signer: keypair?.pkB64 || null,
    ts: bundle.ts
  };
}

// ---- Unpack + verify a wire bundle ----
export async function unpackBundle(wire) {
  const bytes = new Uint8Array(b64d(wire.bytes));
  const cid = await sha256(bytes);
  if (cid !== wire.cid) throw new Error('CID mismatch — relayer returned tampered bytes');
  let sigOk = null;
  if (wire.sig && wire.signer) {
    sigOk = await verifyBytes(wire.signer, wire.sig, bytes);
  }
  return {
    url: wire.url,
    cid: wire.cid,
    contentType: wire.contentType,
    bytes,
    relay: wire.signer,
    signatureValid: sigOk,
    ts: wire.ts
  };
}

// ---- Rate limiter (per-peer, 60s window) ----
export class RateLimiter {
  constructor(perMinute = 10) { this.perMinute = perMinute; this.buckets = new Map(); }
  check(peerId) {
    const now = Date.now();
    const arr = (this.buckets.get(peerId) || []).filter(t => now - t < 60000);
    if (arr.length >= this.perMinute) return false;
    arr.push(now);
    this.buckets.set(peerId, arr);
    return true;
  }
  reset(peerId) { this.buckets.delete(peerId); }
}

// ---- In-memory content-addressed cache (FallStore-style) ----
export class MemoryCache {
  constructor() { this.map = new Map(); }
  async put(cid, entry) { this.map.set(cid, entry); }
  async get(cid) { return this.map.get(cid) || null; }
  async has(cid) { return this.map.has(cid); }
  async count() { return this.map.size; }
  async all() { return Array.from(this.map.values()); }
  async clear() { this.map.clear(); }
  async size() {
    let n = 0;
    for (const e of this.map.values()) n += (e?.bytes?.length || e?.bytes?.byteLength || 0);
    return n;
  }
}

// ---- Log entry helpers ----
export function makeLogEntry({ dir, url, cid, bytes, latency, ts, relay, err, cached }) {
  return {
    dir,
    url,
    cid: cid || null,
    bytes: bytes || 0,
    latency: latency || 0,
    ts: ts || Date.now(),
    relay: relay || null,
    err: err || null,
    cached: !!cached
  };
}

export function formatBytes(n) {
  if (!n) return '0 B';
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1024 / 1024).toFixed(2) + ' MB';
}

// ---- Peer registry ----
export class PeerRegistry {
  constructor(selfDid) { this.self = selfDid; this.peers = new Map(); }
  add(did, meta = {}) {
    if (did === this.self) return false;
    this.peers.set(did, { did, ts: Date.now(), ...meta });
    return true;
  }
  remove(did) { return this.peers.delete(did); }
  list() { return Array.from(this.peers.values()); }
  count() { return this.peers.size; }
  has(did) { return this.peers.has(did); }
}

// ---- Signal offer builder ----
export function makeOffer(did, endpoint = null) {
  return {
    type: 'falllens.offer',
    did,
    ts: Date.now(),
    endpoint: endpoint || null
  };
}

// ---- High-level client ----
export class FallLensClient {
  constructor(opts = {}) {
    this.cfg = loadConfig(opts.config);
    this.cache = opts.cache || new MemoryCache();
    this.rateLimiter = new RateLimiter(this.cfg.rateLimit);
    this.keypair = null;
    this.peers = null;
  }
  async init(keypair = null) {
    this.keypair = keypair || await generateKeypair();
    this.peers = new PeerRegistry(this.keypair.did);
    return this.keypair;
  }
  async fetch(url) {
    const u = normalizeUrl(url);
    const urlKey = await sha256(new TextEncoder().encode(u));
    const cached = await this.cache.get(urlKey);
    if (cached && await verifyBundle(cached)) {
      return { ...cached, cached: true };
    }
    const bundle = await relayFetch(u, this.cfg, this.keypair?.did);
    if (!(await verifyBundle(bundle))) throw new Error('CID mismatch — relayer returned tampered bytes');
    await this.cache.put(urlKey, bundle);
    return { ...bundle, cached: false };
  }
  async serve(peerId, url) {
    if (!this.cfg.relayOn) throw new Error('relay off');
    if (!this.rateLimiter.check(peerId)) throw new Error('rate limited');
    const bundle = await relayFetch(url, this.cfg, this.keypair?.did);
    return await packBundle(bundle, this.keypair);
  }
  updateConfig(patch) {
    this.cfg = { ...this.cfg, ...patch };
    if (patch.rateLimit) this.rateLimiter = new RateLimiter(this.cfg.rateLimit);
    return this.cfg;
  }
  offer(endpoint = null) { return makeOffer(this.keypair.did, endpoint); }
}

export const VERSION = '1.0.0';
