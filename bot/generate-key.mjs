// Generate the Ed25519 signing key for the site's bot/agent.
//
//   node bot/generate-key.mjs
//
// Writes bot/keys/signing-key.jwk.json (git-ignored, mode 0600) and prints
// the public JWKS entry to publish at
// /.well-known/http-message-signatures-directory.

import crypto from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { jwkThumbprint } from "./lib/httpsig.mjs";
import { publicJwk } from "./lib/web-bot-auth.mjs";

const keysDir = new URL("./keys/", import.meta.url);
await mkdir(keysDir, { recursive: true });

const { privateKey } = crypto.generateKeyPairSync("ed25519");
const privateJwk = privateKey.export({ format: "jwk" });

const keyPath = new URL("signing-key.jwk.json", keysDir);
await writeFile(keyPath, `${JSON.stringify(privateJwk, null, 2)}\n`, { mode: 0o600 });

const pub = publicJwk(privateJwk);
console.log(`private key : ${keyPath.pathname} (git-ignored, mode 0600)`);
console.log(`keyid       : ${jwkThumbprint(pub)}`);
console.log("public JWK  :");
console.log(JSON.stringify(pub, null, 2));