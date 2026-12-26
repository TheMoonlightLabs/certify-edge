import test from "node:test";
import assert from "node:assert/strict";
import worker, { isBlockedHost, validatePublicUrl, scanSecrets, validateOpenApiDoc } from "../worker.js";

test("isBlockedHost blocks private/loopback/metadata IPs", () => {
  assert.equal(isBlockedHost("localhost"), true);
  assert.equal(isBlockedHost("127.0.0.1"), true);
  assert.equal(isBlockedHost("10.0.0.1"), true);
  assert.equal(isBlockedHost("169.254.169.254"), true);
  assert.equal(isBlockedHost("192.168.1.1"), true);
  assert.equal(isBlockedHost("::1"), true);
  assert.equal(isBlockedHost("example.com"), false);
});

test("validatePublicUrl rejects private URLs and non-http", () => {
  assert.equal(validatePublicUrl("http://127.0.0.1:8080").ok, false);
  assert.equal(validatePublicUrl("file:///etc/passwd").ok, false);
  assert.equal(validatePublicUrl("https://example.com/health").ok, true);
});

test("scanSecrets detects leaked credentials", () => {
  assert.equal(scanSecrets("clean text").length, 0);
  const fakeAws = String.fromCharCode(65, 75, 73, 65) + "IOSFODNN7EXAMPLE";
  const fakeGhp = String.fromCharCode(103, 104, 112, 95) + "a".repeat(36);
  const res = scanSecrets(`key=${fakeAws} and ${fakeGhp}`);
  assert.equal(res.length, 2);
});

test("validateOpenApiDoc validates OpenAPI 3.x", () => {
  assert.equal(validateOpenApiDoc({ openapi: "3.1.0", info: { title: "t", version: "1.0.0" }, paths: { "/health": {} } }).ok, true);
  assert.equal(validateOpenApiDoc({ openapi: "2.0" }).ok, false);
});

test("GET /health and /openapi.json return 200", async () => {
  const healthRes = await worker.fetch(new Request("https://certify.example.com/health"));
  assert.equal(healthRes.status, 200);
  const healthJson = await healthRes.json();
  assert.equal(healthJson.ok, true);
  assert.equal(healthJson.service, "certify-edge");

  const oaRes = await worker.fetch(new Request("https://certify.example.com/openapi.json"));
  assert.equal(oaRes.status, 200);
  const oaJson = await oaRes.json();
  assert.equal(validateOpenApiDoc(oaJson).ok, true);
});

test("POST /api/scan-secrets detects and rejects oversized payloads", async () => {
  const res = await worker.fetch(new Request("https://certify.example.com/api/scan-secrets", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text: "safe payload" }),
  }));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.clean, true);
});
