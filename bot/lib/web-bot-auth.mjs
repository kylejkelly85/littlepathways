// Web Bot Auth — signing outbound bot/agent requests and publishing the
// key directory, per the IETF WebBotAuth WG:
//   - draft-ietf-webbotauth-httpsig-protocol-01 (protocol + directory format)
//   - draft-meunier-http-message-signatures-directory-03 (Signature-Agent)
//   - RFC 9421 (HTTP Message Signatures)
//
// A request signed by signRequest()/signedFetch() carries three headers:
//   Signature-Agent  — where verifiers fetch our JWKS key directory
//   Signature-Input  — covered components + parameters (tag="web-bot-auth")
//   Signature        — Ed25519 signature over the signature base

import { randomBytes } from "node:crypto";
import {
  contentDigest,
  jwkThumbprint,
  signMessage,
} from "./httpsig.mjs";

export const AGENT_ORIGIN = "https://littlepathways.org";
export const DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";
export const DIRECTORY_URL = `${AGENT_ORIGIN}${DIRECTORY_PATH}`;
export const DIRECTORY_MEDIA_TYPE = "application/http-message-signatures-directory+json";
export const REQUEST_TAG = "web-bot-auth";
export const DIRECTORY_TAG = "http-message-signatures-directory";

const DEFAULT_REQUEST_TTL_SECONDS = 300;
// Directory proofs are static (baked into static/_headers), so they carry a
// far-future expiry: "The signature must not be expired while your directory
// is served" (Cloudflare Web Bot Auth docs). 4889289600 = 2125-01-01, the same
// value used by the WG test vectors "far enough out that they do not age".
const DIRECTORY_EXPIRES = 4889289600;
const NONCE_LENGTH_IN_BYTES = 64;

export function generateNonce() {
  return randomBytes(NONCE_LENGTH_IN_BYTES).toString("base64url");
}

// Public JWK for the key directory: kty/crv/x plus kid (= RFC 7638 thumbprint)
// and use. Never include the private `d` member.
export function publicJwk(privateJwk) {
  const pub = { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x };
  return { ...pub, kid: jwkThumbprint(pub), use: "sig" };
}

export function keyId(privateJwk) {
  return jwkThumbprint(publicJwk(privateJwk));
}

// Load the signing key from env BOT_SIGNING_KEY_JWK (JSON) or a file
// (BOT_SIGNING_KEY_FILE, default bot/keys/signing-key.jwk.json).
export async function loadSigningKey({ env = process.env, file } = {}) {
  const raw = env.BOT_SIGNING_KEY_JWK;
  if (raw) {
    return JSON.parse(raw);
  }
  const path = file ?? env.BOT_SIGNING_KEY_FILE ?? new URL("../keys/signing-key.jwk.json", import.meta.url).pathname;
  const { readFile } = await import("node:fs/promises");
  return JSON.parse(await readFile(path, "utf8"));
}

// ---------------------------------------------------------------------------
// Signing outbound requests
//
// Covered components ("@authority" bare + "signature-agent", per
// draft-ietf-webbotauth-httpsig-protocol-01 §5.2/§5.2.1) and required
// signature parameters: created, expires, keyid, tag="web-bot-auth".
//
// form:
//   "dictionary" — WG standard: Signature-Agent is a Dictionary keyed by the
//                  signature label ("Signers MUST send the dictionary form")
//   "legacy"     — bare sf-string form still accepted by current Cloudflare
//                  verification (draft-meunier-http-message-signatures-directory-03)
// ---------------------------------------------------------------------------

export function signRequest({
  url,
  method = "GET",
  key: privateJwk,
  label = "sig1",
  signatureAgent = DIRECTORY_URL,
  form = "dictionary",
  created = Math.floor(Date.now() / 1000),
  expires = created + DEFAULT_REQUEST_TTL_SECONDS,
  nonce = generateNonce(),
} = {}) {
  const target = new URL(url);
  const authority = target.host;

  const signatureAgentHeader =
    form === "dictionary"
      ? `${label}=${JSON.stringify(signatureAgent)}`
      : JSON.stringify(signatureAgent);

  const agentComponent =
    form === "dictionary"
      ? { name: "signature-agent", params: [["key", label]], value: JSON.stringify(signatureAgent) }
      : { name: "signature-agent", params: [], value: JSON.stringify(signatureAgent) };

  const components = [
    { name: "@authority", params: [], value: authority },
    agentComponent,
  ];

  const params = [
    ["created", created],
    ["keyid", keyId(privateJwk)],
    ["alg", "ed25519"],
    ["expires", expires],
    ["nonce", nonce],
    ["tag", REQUEST_TAG],
  ];

  const { signatureBase, signatureInput, signature } = signMessage({
    key: privateJwk,
    label,
    components,
    params,
  });

  return {
    method,
    url: target,
    headers: {
      "Signature-Agent": signatureAgentHeader,
      "Signature-Input": signatureInput,
      Signature: signature,
    },
    signatureBase,
  };
}

// signedFetch: fetch wrapper for the site's bot/agent automation. Every
// outgoing request is signed so receiving sites can verify it (headers
// Signature-Agent + Signature-Input + Signature).
export async function signedFetch(url, init = {}, options = {}) {
  const method = (init.method ?? "GET").toUpperCase();
  const signed = signRequest({ url, method, ...options });
  const headers = new Headers(init.headers);
  for (const [name, value] of Object.entries(signed.headers)) {
    headers.set(name, value);
  }
  return fetch(url, { ...init, method, headers });
}

// ---------------------------------------------------------------------------
// Key-directory response proof (Appendix B of the WG protocol draft).
//
// Signs the JWKS response with the published key itself so no one can mirror
// the directory. Covered components: "@authority";req and content-digest.
// Parameters: created, expires, keyid, tag="http-message-signatures-directory".
// These headers are baked into static/_headers next to the static JWKS.
// ---------------------------------------------------------------------------

export function directoryResponseHeaders({
  authority,
  body,
  key: privateJwk,
  label = "sig1",
  created = Math.floor(Date.now() / 1000),
  expires = DIRECTORY_EXPIRES,
  nonce = generateNonce(),
} = {}) {
  const digest = contentDigest(body);

  const components = [
    { name: "@authority", params: [["req", true]], value: authority },
    { name: "content-digest", params: [], value: digest },
  ];

  const params = [
    ["created", created],
    ["expires", expires],
    ["keyid", keyId(privateJwk)],
    ["alg", "ed25519"],
    ["nonce", nonce],
    ["tag", DIRECTORY_TAG],
  ];

  const { signatureBase, signatureInput, signature } = signMessage({
    key: privateJwk,
    label,
    components,
    params,
  });

  return {
    "Content-Digest": digest,
    "Signature-Input": signatureInput,
    Signature: signature,
    signatureBase,
  };
}
