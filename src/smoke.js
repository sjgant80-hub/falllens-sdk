// Smoke test — no network. Verifies CID, sign/verify, cache, blocklist, rate limiter.
import assert from 'node:assert/strict';
import {
  sha256, generateKeypair, signBytes, verifyBytes,
  normalizeUrl, parseBlocklist, isBlocked,
  RateLimiter, MemoryCache, packBundle, unpackBundle,
  DEFAULT_CONFIG, loadConfig, makeOffer, PeerRegistry,
  formatBytes, VERSION, FallLensClient
} from './index.js';

(async () => {
  // sha256
  const bytes = new TextEncoder().encode('hello');
  const cid = await sha256(bytes);
  assert.equal(cid, '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');

  // keypair + sign/verify
  const kp = await generateKeypair();
  assert.ok(kp.did.startsWith('did:key:'));
  const sig = await signBytes(kp.sk, bytes);
  assert.ok(sig);
  assert.equal(await verifyBytes(kp.pkB64, sig, bytes), true);

  // normalize + blocklist
  assert.equal(normalizeUrl('example.com'), 'https://example.com');
  assert.equal(isBlocked('https://bad.com/x', 'bad.com'), true);
  assert.equal(isBlocked('https://good.com/x', 'bad.com'), false);
  assert.deepEqual(parseBlocklist('a\nb\n\n c '), ['a', 'b', 'c']);

  // rate limiter
  const rl = new RateLimiter(2);
  assert.equal(rl.check('p1'), true);
  assert.equal(rl.check('p1'), true);
  assert.equal(rl.check('p1'), false);
  assert.equal(rl.check('p2'), true);

  // cache
  const cache = new MemoryCache();
  await cache.put(cid, { url: 'x', cid, bytes });
  assert.equal(await cache.count(), 1);
  assert.equal((await cache.get(cid)).cid, cid);

  // pack + unpack round-trip (CID verify + sig verify)
  const bundle = { url: 'https://x', cid, contentType: 'text/plain', bytes, ts: 1 };
  const wire = await packBundle(bundle, kp);
  const back = await unpackBundle(wire);
  assert.equal(back.cid, cid);
  assert.equal(back.signatureValid, true);

  // tamper detection
  const badWire = { ...wire, bytes: Buffer.from('tampered').toString('base64') };
  await assert.rejects(() => unpackBundle(badWire), /CID mismatch/);

  // config + peers + helpers
  assert.equal(loadConfig().sizeLimit, DEFAULT_CONFIG.sizeLimit);
  const pr = new PeerRegistry(kp.did);
  assert.equal(pr.add(kp.did), false);
  assert.equal(pr.add('did:key:peer1'), true);
  assert.equal(pr.count(), 1);
  const offer = makeOffer(kp.did, 'wss://example');
  assert.equal(offer.type, 'falllens.offer');
  assert.equal(formatBytes(2048), '2.0 KB');

  // Client boot (no network)
  const c = new FallLensClient();
  await c.init();
  assert.ok(c.keypair.did);
  assert.equal(c.cfg.raceN, 3);

  console.log('falllens-sdk v' + VERSION + ' smoke ok');
})().catch(e => { console.error('FAIL', e); process.exit(1); });
