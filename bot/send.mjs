// Sign an outbound bot/agent request (Web Bot Auth).
//
//   node bot/send.mjs [options] <url>
//
// Options:
//   --method <m>     HTTP method (default GET)
//   --form <f>       Signature-Agent form: dictionary (WG standard) or
//                    legacy (bare sf-string, current Cloudflare verification)
//   --agent <url>    Signature-Agent value (default the key directory URL)
//   --body <text>    request body (implies signing only; body is not covered)
//   --send           actually send the request and print the response status
//   --show-base      print the signature base string
//
// Every request carries Signature-Agent, Signature-Input and Signature.

import { loadSigningKey, signRequest } from "./lib/web-bot-auth.mjs";

const argv = process.argv.slice(2);
const options = { method: "GET", form: "dictionary", send: false, showBase: false };
const positional = [];
for (let i = 0; i < argv.length; i += 1) {
  const arg = argv[i];
  if (arg === "--method") options.method = argv[++i].toUpperCase();
  else if (arg === "--form") options.form = argv[++i];
  else if (arg === "--agent") options.signatureAgent = argv[++i];
  else if (arg === "--body") options.body = argv[++i];
  else if (arg === "--send") options.send = true;
  else if (arg === "--show-base") options.showBase = true;
  else positional.push(arg);
}

const url = positional[0];
if (!url || !["dictionary", "legacy"].includes(options.form)) {
  console.error("usage: node bot/send.mjs [--method M] [--form dictionary|legacy] [--agent URL] [--send] [--show-base] <url>");
  process.exit(2);
}

const key = await loadSigningKey();
const signed = signRequest({
  url,
  method: options.method,
  key,
  form: options.form,
  ...(options.signatureAgent ? { signatureAgent: options.signatureAgent } : {}),
});

console.log(`${signed.method} ${url}`);
for (const [name, value] of Object.entries(signed.headers)) {
  console.log(`${name}: ${value}`);
}
if (options.showBase) {
  console.log("\n# signature base");
  console.log(signed.signatureBase);
}

if (options.send) {
  const response = await fetch(url, {
    method: signed.method,
    headers: signed.headers,
    ...(options.body ? { body: options.body } : {}),
  });
  console.log(`\nHTTP ${response.status} ${response.statusText}`);
  for (const [name, value] of response.headers) {
    console.log(`${name}: ${value}`);
  }
  console.log("");
  console.log((await response.text()).slice(0, 2000));
}