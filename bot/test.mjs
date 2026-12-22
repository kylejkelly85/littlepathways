// Validates the Web Bot Auth implementation against published test vectors.
// Ed25519 is deterministic, so signatures must match byte-for-byte.
//
//   node bot/test.mjs
//
// Vectors:
//   - RFC 9421 Appendix B.2.6 (request, ed25519)
//   - draft-ietf-webbotauth-httpsig-protocol-01 Appendix E.2.1 (request,
//     dictionary Signature-Agent)
//   - draft-ietf-webbotauth-httpsig-protocol-01 Appendix E.2.2 (request,
//     legacy sf-string Signature-Agent)
//   - draft-ietf-webbotauth-httpsig-protocol-01 Appendix E.2.3 (signed
//     key-directory response)

import assert from "node:assert/strict";
import { contentDigest, jwkThumbprint, signMessage, verifyEd25519 } from "./lib/httpsig.mjs";
import { directoryResponseHeaders, publicJwk, signRequest } from "./lib/web-bot-auth.mjs";

// RFC 9421 Appendix B.1.4 test key (test-key-ed25519). Test keys must not be
// used in production (draft-ietf-webbotauth-httpsig-protocol-01 §6.8).
const TEST_KEY = {
  kty: "OKP",
  crv: "Ed25519",
  kid: "test-key-ed25519",
  d: "n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU",
  x: "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
};
const TEST_KEYID = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";

const tests = [];
function test(name, fn) {
  tests.push([name, fn]);
}

test("JWK thumbprint matches the WG test vector (RFC 7638 / RFC 8037 A.3)", () => {
  assert.equal(jwkThumbprint(publicJwk(TEST_KEY)), TEST_KEYID);
});

test("RFC 9421 B.2.6 request signature is byte-exact", () => {
  const components = [
    { name: "date", params: [], value: "Tue, 20 Apr 2021 02:07:55 GMT" },
    { name: "@method", params: [], value: "POST" },
    { name: "@path", params: [], value: "/foo" },
    { name: "@authority", params: [], value: "example.com" },
    { name: "content-type", params: [], value: "application/json" },
    { name: "content-length", params: [], value: "18" },
  ];
  const params = [
    ["created", 1618884473],
    ["keyid", "test-key-ed25519"],
  ];
  const { signatureBase, signatureInput, signature } = signMessage({
    key: TEST_KEY,
    label: "sig-b26",
    components,
    params,
  });

  assert.equal(
    signatureBase,
    '"date": Tue, 20 Apr 2021 02:07:55 GMT\n' +
      '"@method": POST\n' +
      '"@path": /foo\n' +
      '"@authority": example.com\n' +
      '"content-type": application/json\n' +
      '"content-length": 18\n' +
      '"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length")' +
      ';created=1618884473;keyid="test-key-ed25519"'
  );
  assert.equal(
    signatureInput,
    'sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length")' +
      ';created=1618884473;keyid="test-key-ed25519"'
  );
  assert.equal(
    signature,
    "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:"
  );
});

test("WG E.2.1 request signature (dictionary Signature-Agent) is byte-exact", () => {
  const components = [
    { name: "@authority", params: [], value: "example.com" },
    { name: "signature-agent", params: [["key", "sig2"]], value: '"https://signature-agent.test"' },
  ];
  const params = [
    ["created", 1735689600],
    ["keyid", TEST_KEYID],
    ["alg", "ed25519"],
    ["expires", 4889289600],
    ["nonce", "n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA=="],
    ["tag", "web-bot-auth"],
  ];
  const { signatureBase, signature } = signMessage({
    key: TEST_KEY,
    label: "sig2",
    components,
    params,
  });

  assert.equal(
    signatureBase,
    '"@authority": example.com\n' +
      '"signature-agent";key="sig2": "https://signature-agent.test"\n' +
      '"@signature-params": ("@authority" "signature-agent";key="sig2")' +
      ';created=1735689600;keyid="' + TEST_KEYID + '";alg="ed25519";expires=4889289600' +
      ';nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"'
  );
  assert.equal(
    signature,
    "sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:"
  );
});

test("WG E.2.2 request signature (legacy sf-string Signature-Agent) is byte-exact", () => {
  const components = [
    { name: "@authority", params: [], value: "example.com" },
    { name: "signature-agent", params: [], value: '"https://signature-agent.test"' },
  ];
  const params = [
    ["created", 1735689600],
    ["keyid", TEST_KEYID],
    ["alg", "ed25519"],
    ["expires", 1735693200],
    ["nonce", "e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg=="],
    ["tag", "web-bot-auth"],
  ];
  const { signatureBase, signature } = signMessage({
    key: TEST_KEY,
    label: "sig2",
    components,
    params,
  });

  assert.equal(
    signatureBase,
    '"@authority": example.com\n' +
      '"signature-agent": "https://signature-agent.test"\n' +
      '"@signature-params": ("@authority" "signature-agent")' +
      ';created=1735689600;keyid="' + TEST_KEYID + '";alg="ed25519";expires=1735693200' +
      ';nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth"'
  );
  assert.equal(
    signature,
    "sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:"
  );
});

test("WG E.2.3 signed key-directory response is byte-exact", () => {
  const body =
    '{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"' + TEST_KEYID +
    '","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs","use":"sig"}]}';
  const digest = contentDigest(body);
  assert.equal(digest, "sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:");

  const components = [
    { name: "@authority", params: [["req", true]], value: "signature-agent.test" },
    { name: "content-digest", params: [], value: digest },
  ];
  const params = [
    ["created", 1735689600],
    ["expires", 4889289600],
    ["keyid", TEST_KEYID],
    ["tag", "http-message-signatures-directory"],
  ];
  const { signatureBase, signature } = signMessage({
    key: TEST_KEY,
    label: "binding",
    components,
    params,
  });

  assert.equal(
    signatureBase,
    '"@authority";req: signature-agent.test\n' +
      '"content-digest": ' + digest + "\n" +
      '"@signature-params": ("@authority";req "content-digest")' +
      ';created=1735689600;expires=4889289600;keyid="' + TEST_KEYID + '"' +
      ';tag="http-message-signatures-directory"'
  );
  assert.equal(
    signature,
    "binding=:l6P8R67tm3kujAxbHWio7ll01qrEZ0dKD/WWlGhNYEmTnFZM8Wt0VQ9zqGfvo7T/UMkBxsigzChM1Gpz7gOVBg==:"
  );
});

function verifySignatureHeader(headers, signatureBase, label = "sig1") {
  const raw = headers.Signature.slice(`${label}=:`.length, -1);
  assert.ok(verifyEd25519(publicJwk(TEST_KEY), signatureBase, Buffer.from(raw, "base64")));
}

test("signRequest produces verifiable web-bot-auth headers (dictionary form)", () => {
  const signed = signRequest({
    url: "https://example.com/some/path?q=1",
    method: "GET",
    key: TEST_KEY,
    label: "sig1",
    signatureAgent: "https://signature-agent.test",
    form: "dictionary",
    created: 1735689600,
    expires: 1735693200,
    nonce: "test-nonce",
  });

  const { headers, signatureBase } = signed;
  assert.equal(headers["Signature-Agent"], 'sig1="https://signature-agent.test"');
  assert.match(headers["Signature-Input"], /^sig1=\("@authority" "signature-agent";key="sig1"\)/);
  assert.match(headers["Signature-Input"], /;tag="web-bot-auth"$/);
  assert.match(headers["Signature"], /^sig1=:[A-Za-z0-9+/]+={0,2}:$/);
  assert.match(signatureBase, /^"@authority": example\.com\n/);
  verifySignatureHeader(headers, signatureBase);
});

test("signRequest produces verifiable web-bot-auth headers (legacy form)", () => {
  const signed = signRequest({
    url: "https://example.com/",
    key: TEST_KEY,
    form: "legacy",
    signatureAgent: "https://signature-agent.test",
    created: 1735689600,
    expires: 1735693200,
    nonce: "test-nonce",
  });

  const { headers, signatureBase } = signed;
  assert.equal(headers["Signature-Agent"], '"https://signature-agent.test"');
  assert.match(headers["Signature-Input"], /^sig1=\("@authority" "signature-agent"\)/);
  assert.match(signatureBase, /"signature-agent": "https:\/\/signature-agent\.test"/);
  verifySignatureHeader(headers, signatureBase);
});

test("directoryResponseHeaders produce a verifiable possession proof", () => {
  const body = '{"keys":[]}';
  const headers = directoryResponseHeaders({
    authority: "littlepathways.org",
    body,
    key: TEST_KEY,
    created: 1735689600,
    nonce: "test-nonce",
  });

  assert.equal(headers["Content-Digest"], contentDigest(body));
  assert.match(headers["Signature-Input"], /^sig1=\("@authority";req "content-digest"\)/);
  assert.match(headers["Signature-Input"], /;tag="http-message-signatures-directory"$/);
  assert.match(headers.signatureBase, /^"@authority";req: littlepathways\.org\n/);
  verifySignatureHeader(headers, headers.signatureBase);
});

let failed = 0;
for (const [name, fn] of tests) {
  try {
    fn();
    console.log(`ok   - ${name}`);
  } catch (error) {
    failed += 1;
    console.error(`FAIL - ${name}`);
    console.error(error);
  }
}
console.log(failed === 0 ? `\n${tests.length} tests passed` : `\n${failed} of ${tests.length} tests FAILED`);
process.exit(failed === 0 ? 0 : 1);
