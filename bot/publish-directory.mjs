// Publish the Web Bot Auth key directory:
//
//   node bot/publish-directory.mjs
//
// 1. Writes the JWKS body to
//    static/.well-known/http-message-signatures-directory
// 2. Regenerates the matching block in static/_headers: Content-Type,
//    Content-Digest and the HTTP Message Signature that proves possession of
//    the key (tag="http-message-signatures-directory", covered components
//    "@authority";req and content-digest — Appendix B of
//    draft-ietf-webbotauth-httpsig-protocol-01).
//
// Re-run after key rotation; commit both files together.

import { readFile, writeFile } from "node:fs/promises";
import { contentDigest } from "./lib/httpsig.mjs";
import {
  DIRECTORY_MEDIA_TYPE,
  DIRECTORY_PATH,
  directoryResponseHeaders,
  loadSigningKey,
  publicJwk,
} from "./lib/web-bot-auth.mjs";

const AUTHORITY = "littlepathways.org";

const key = await loadSigningKey();
const body = `${JSON.stringify({ keys: [publicJwk(key)] }, null, 2)}\n`;
const headers = directoryResponseHeaders({ authority: AUTHORITY, body, key });

const directoryPath = new URL(`../static${DIRECTORY_PATH}`, import.meta.url);
await writeFile(directoryPath, body);

const headersPath = new URL("../static/_headers", import.meta.url);
const original = await readFile(headersPath, "utf8");
const lines = original.split("\n");
const start = lines.indexOf(DIRECTORY_PATH);
if (start !== -1) {
  let end = start + 1;
  while (end < lines.length && (lines[end].startsWith(" ") || lines[end].startsWith("\t"))) {
    end += 1;
  }
  lines.splice(start, end - start);
}
while (lines.length > 0 && lines[lines.length - 1] === "") {
  lines.pop();
}
const block = [
  DIRECTORY_PATH,
  `  Content-Type: ${DIRECTORY_MEDIA_TYPE}; charset=utf-8`,
  `  Content-Digest: ${headers["Content-Digest"]}`,
  `  Signature-Input: ${headers["Signature-Input"]}`,
  `  Signature: ${headers.Signature}`,
  "  Access-Control-Allow-Origin: *",
  "  Cache-Control: public, max-age=86400",
];
await writeFile(headersPath, `${lines.join("\n").replace(/\n*$/, "")}\n\n${block.join("\n")}\n`);

console.log(`wrote ${directoryPath.pathname}`);
console.log(`  keys[0].kid  : ${publicJwk(key).kid}`);
console.log(`  content-digest: ${contentDigest(body)}`);
console.log(`updated ${headersPath.pathname}`);
console.log(`  ${block[0]}`);
for (const line of block.slice(1)) {
  console.log(line);
}