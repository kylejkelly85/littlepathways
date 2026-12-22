// HTTP Message Signatures (RFC 9421) primitives — dependency-free.
//
// Implements the pieces Web Bot Auth needs:
//   - Structured Field serialization (RFC 8941) for component identifiers
//     and the @signature-params inner list
//   - Signature base construction (RFC 9421 Section 2.5)
//   - Ed25519 signing/verification (RFC 8037) via node:crypto
//   - JWK SHA-256 Thumbprint (RFC 7638, OKP rules from RFC 8037 A.3)
//   - Content-Digest (RFC 9530, sha-256)

import crypto from "node:crypto";

// ---------------------------------------------------------------------------
// Base64 helpers. RFC 9421 Byte Sequences are standard base64 (with padding)
// inside ":" ":" delimiters. Thumbprints and nonces use base64url (no padding).
// ---------------------------------------------------------------------------

export function b64(buf) {
  return Buffer.from(buf).toString("base64");
}

export function b64u(buf) {
  return Buffer.from(buf).toString("base64url");
}

// ---------------------------------------------------------------------------
// Structured Field serialization (RFC 8941). Only what the specs need:
// Strings, Integers, Byte Sequences, Tokens, bare Booleans, Items with
// parameters, and Inner Lists with parameters.
// ---------------------------------------------------------------------------

export function serializeString(value) {
  if (/["\\]/.test(value)) {
    return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  }
  return `"${value}"`;
}

function serializeKey(key) {
  // Bare-key ABNF: lowercase letters, digits, "_", "-", ".", ":" / "*"
  if (/^[a-z0-9_.:*-]+$/.test(key)) {
    return key;
  }
  return `:${Buffer.from(key).toString("base64url")}:`;
}

function serializeParamValue(value) {
  if (value === true) {
    return ""; // bare boolean parameter
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value)) {
      throw new Error(`sf integer parameter must be an integer: ${value}`);
    }
    return String(value);
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return `:${b64(value)}:`;
  }
  if (typeof value === "string") {
    return serializeString(value);
  }
  throw new Error(`unsupported sf parameter value: ${typeof value}`);
}

// params: ordered [key, value] pairs. Order is significant (RFC 9421 §2.3):
// once chosen for a signature it cannot change.
export function serializeParams(params = []) {
  return params
    .map(([key, value]) => {
      const rendered = serializeParamValue(value);
      return rendered === "" ? `;${serializeKey(key)}` : `;${serializeKey(key)}=${rendered}`;
    })
    .join("");
}

// A component identifier: a String Item (the component name) with optional
// parameters, e.g. "signature-agent";key="sig2" or "@authority";req
export function serializeComponentIdentifier({ name, params = [] }) {
  return `${serializeString(name)}${serializeParams(params)}`;
}

// The @signature-params value: a parameterized Inner List.
export function serializeSignatureParams({ components, params = [] }) {
  const items = components.map(serializeComponentIdentifier).join(" ");
  return `(${items})${serializeParams(params)}`;
}

// ---------------------------------------------------------------------------
// Signature base (RFC 9421 Section 2.5). Lines are joined with LF; the final
// @signature-params line has no trailing newline.
// ---------------------------------------------------------------------------

// components: ordered [{ name, params, value }] where `value` is the exact
// component value string (raw header field value as sent, derived component
// value, or serialized dictionary member).
export function buildSignatureBase({ components, params = [] }) {
  const seen = new Set();
  const lines = [];
  for (const component of components) {
    const identifier = serializeComponentIdentifier(component);
    if (seen.has(identifier)) {
      throw new Error(`duplicate covered component: ${identifier}`);
    }
    seen.add(identifier);
    if (!/^[\x20-\x7e]*$/.test(component.value)) {
      throw new Error(`component value is not ASCII: ${identifier}`);
    }
    lines.push(`${identifier}: ${component.value}`);
  }
  const signatureParams = serializeSignatureParams({ components, params });
  lines.push(`"@signature-params": ${signatureParams}`);
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Ed25519 (RFC 8037) over the signature base string.
// ---------------------------------------------------------------------------

export function signEd25519(privateJwk, data) {
  const key = crypto.createPrivateKey({ key: privateJwk, format: "jwk" });
  return crypto.sign(null, Buffer.from(data, "utf8"), key);
}

export function verifyEd25519(publicJwk, data, signature) {
  const key = crypto.createPublicKey({ key: publicJwk, format: "jwk" });
  return crypto.verify(null, Buffer.from(data, "utf8"), key, Buffer.from(signature));
}

// Build the signature base, sign it, and produce the Signature-Input and
// Signature header values for a labeled signature.
export function signMessage({ key, label = "sig1", components, params }) {
  const signatureBase = buildSignatureBase({ components, params });
  const signature = b64(signEd25519(key, signatureBase));
  return {
    signatureBase,
    signatureInput: `${label}=${serializeSignatureParams({ components, params })}`,
    signature: `${label}=:${signature}:`,
  };
}

// ---------------------------------------------------------------------------
// JWK SHA-256 Thumbprint (RFC 7638). For OKP/Ed25519 the required members are
// crv, kty and x, serialized in lexicographic order (RFC 8037 Appendix A.3).
// Result is base64url without padding.
// ---------------------------------------------------------------------------

export function jwkThumbprint(publicJwk) {
  if (publicJwk.kty !== "OKP" || publicJwk.crv !== "Ed25519") {
    throw new Error("only OKP/Ed25519 public keys are supported");
  }
  const canonical = JSON.stringify({ crv: publicJwk.crv, kty: publicJwk.kty, x: publicJwk.x });
  return b64u(crypto.createHash("sha256").update(canonical, "utf8").digest());
}

// ---------------------------------------------------------------------------
// Content-Digest (RFC 9530) with sha-256. Value is a Dictionary such as
//   sha-256=:BASE64:
// ---------------------------------------------------------------------------

export function contentDigest(body) {
  const digest = crypto.createHash("sha256").update(Buffer.from(body)).digest();
  return `sha-256=:${b64(digest)}:`;
}
