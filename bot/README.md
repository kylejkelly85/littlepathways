# Web Bot Auth — signing keys and request signing

This directory gives the site's bot/agent a verifiable identity when it sends
requests to other sites, using **Web Bot Auth** from the
[IETF WebBotAuth WG](https://datatracker.ietf.org/wg/webbotauth/about/):

- `draft-ietf-webbotauth-httpsig-protocol-01` — protocol, key directory format,
  signed directory response (possession proof)
- `draft-meunier-http-message-signatures-directory-03` — `Signature-Agent`
- `RFC 9421` — HTTP Message Signatures
- `RFC 7638` / `RFC 8037` — JWK SHA-256 Thumbprint (Ed25519)
- `RFC 9530` — `Content-Digest`

## What is published on the site

| URL / header | Purpose |
| --- | --- |
| `/.well-known/http-message-signatures-directory` | JWKS key directory (public key only) |
| `Content-Type: application/http-message-signatures-directory+json` | required media type |
| `Content-Digest`, `Signature`, `Signature-Input` | possession proof over the directory response (`tag="http-message-signatures-directory"`, covered components `"@authority";req` and `content-digest`) |

The directory body lives in `static/.well-known/http-message-signatures-directory`
and its response headers are generated into `static/_headers` by
`publish-directory.mjs`, so the digest and signature can never drift from the
body. The signature carries a far-future `expires` (as in the WG test vectors)
because a static response must not be "expired while your directory is served".

## Key custody

The private signing key is generated locally and stored at
`bot/keys/signing-key.jwk.json` (git-ignored, mode 0600). It must never be
committed, embedded in client-side code, or shipped to user devices. Only the
public JWK is published. The key can also be supplied at runtime via
`BOT_SIGNING_KEY_JWK` (JSON) or `BOT_SIGNING_KEY_FILE`.

## Commands

```sh
# Generate a new Ed25519 signing key (writes bot/keys/signing-key.jwk.json)
node bot/generate-key.mjs

# (Re)publish the key directory + signed response headers after a key change
node bot/publish-directory.mjs

# Sign a request (prints Signature-Agent, Signature-Input, Signature)
node bot/send.mjs https://example.com/some/path

# Sign and send; --show-base prints the RFC 9421 signature base
node bot/send.mjs --send --show-base https://example.com/some/path

# Run the test suite (byte-exact against published RFC/WG test vectors)
node bot/test.mjs
```

## Signing requests from code

```js
import { signedFetch, signRequest } from "./bot/lib/web-bot-auth.mjs";
import { loadSigningKey } from "./bot/lib/web-bot-auth.mjs";

const key = await loadSigningKey();

// Every signed request carries three headers:
//   Signature-Agent  — points at our key directory
//   Signature-Input  — covered components + params (tag="web-bot-auth")
//   Signature        — Ed25519 signature over the signature base
await signedFetch("https://example.com/api", { method: "POST" }, { key });
```

Covered components are `"@authority"` and `"signature-agent"`; parameters are
`created`, `expires`, `keyid` (the JWK thumbprint), `alg="ed25519"`, `nonce`,
and `tag="web-bot-auth"` as required by the WG protocol draft.

### `Signature-Agent` forms

- `dictionary` (default) — the WG standard:
  `Signature-Agent: sig1="https://littlepathways.org/.well-known/http-message-signatures-directory"`
- `legacy` — bare sf-string from
  `draft-meunier-http-message-signatures-directory-03`, still accepted by
  Cloudflare's verification:
  `Signature-Agent: "https://littlepathways.org/.well-known/http-message-signatures-directory"`

Pass `--form legacy` to `send.mjs`, or `form: "legacy"` to `signRequest()` /
`signedFetch()`, when a receiver only understands the legacy form.

## Key rotation

1. `node bot/generate-key.mjs` (keep a copy of the old key until rotation ends)
2. Publish both keys: add the new public JWK to the directory body, then re-run
   `node bot/publish-directory.mjs` (re-signs with the new key) — or stage the
   new key alongside the old one first per §5.5.2 of the protocol draft
3. Commit `static/.well-known/http-message-signatures-directory` and
   `static/_headers` together and deploy
4. Remove the old key from the directory once verifiers have refreshed

## Verification

- `node bot/test.mjs` reproduces the published test vectors byte-for-byte:
  RFC 9421 Appendix B.2.6 and protocol-draft Appendices E.2.1, E.2.2, E.2.3
- Live format check: signed requests to
  `https://crawltest.com/cdn-cgi/web-bot-auth` return `401` when the message is
  well-formed and the key is not yet in Cloudflare's verified-bot registry
  (`200` once the bot is registered and verified)
- Site readiness scan:

  ```sh
  curl -s -X POST https://isitagentready.com/api/scan \
    -H 'Content-Type: application/json' \
    -d '{"url": "https://littlepathways.org"}' \
    | jq '.checks.botAccessControl.webBotAuth.status'
  ```

## References

- [Web Bot Auth on Cloudflare](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/)
- [draft-ietf-webbotauth-httpsig-protocol](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)
- [draft-meunier-http-message-signatures-directory](https://datatracker.ietf.org/doc/draft-meunier-http-message-signatures-directory/)
- [RFC 9421 — HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421)
- [Cloudflare's `web-bot-auth` library](https://www.npmjs.com/package/web-bot-auth)