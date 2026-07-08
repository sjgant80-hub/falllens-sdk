# @ai-native-solutions/falllens-sdk

FallLens peer-relay URL viewer primitives, packaged for Node and the browser.

A lens, not a browser. Peer-assisted browsing where a trusted peer fetches a URL, signs the bytes, and returns a content-addressed bundle. Your side verifies the CID before rendering.

## Install

```bash
npm install @ai-native-solutions/falllens-sdk
```

## Quick start

```js
import { FallLensClient } from '@ai-native-solutions/falllens-sdk';

const client = new FallLensClient({ config: { sizeLimit: 5, timeoutMs: 15000 } });
await client.init();

const bundle = await client.fetch('https://example.com');
console.log(bundle.cid);          // sha-256 of the bytes
console.log(bundle.contentType);  // text/html; charset=utf-8
console.log(bundle.bytes.length); // byte length
```

## Primitives

- `generateKeypair()` / `importKeypair(pk, sk)` — Ed25519 identity, DID derived from public key
- `signBytes(sk, bytes)` / `verifyBytes(pk, sig, bytes)` — Ed25519 sign + verify
- `sha256(bytes)` — hex CID
- `relayFetch(url, cfg, signerDid)` — fetch under blocklist/size/timeout policy
- `packBundle(bundle, keypair)` / `unpackBundle(wire)` — signed wire format + CID verify
- `MemoryCache` — content-addressed cache
- `RateLimiter(perMinute)` — per-peer 60s bucket
- `PeerRegistry(selfDid)` — in-memory peer graph
- `normalizeUrl`, `parseBlocklist`, `isBlocked`, `formatBytes`, `makeOffer`, `makeLogEntry`

## Config defaults

```js
{
  relayOn: false,
  rateLimit: 10,     // req/min per peer
  sizeLimit: 5,      // MB
  timeoutMs: 15000,
  blocklist: '',
  lanFirst: true,
  raceN: 3
}
```

## Playground

See `docs/index.html` for an in-browser demo of the client, cache and CID verification.

## Companion packages

- `@ai-native-solutions/falllens-mcp` — MCP stdio server
- `@ai-native-solutions/falllens-api` — HTTP wrapper (Express)

## License

MIT. AI-Native Solutions.
