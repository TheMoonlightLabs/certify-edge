import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { handleX402Route } from "../src/x402.js";

describe("certify-edge x402 /api/batch-certify", () => {
  it("serves /.well-known/x402 discovery manifest", async () => {
    const res = await handleX402Route(new Request("https://certify-edge.example/.well-known/x402"));
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.x402Version, 2);
    assert.equal(data.routes[0].path, "/api/batch-certify");
    assert.equal(data.routes[0].priceUsd, 0.004);
  });

  it("gates POST /api/batch-certify with HTTP 402 + PAYMENT-REQUIRED", async () => {
    const res = await handleX402Route(
      new Request("https://certify-edge.example/api/batch-certify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targets: ["https://an-sable-payrail-x402.moonlightlabs.workers.dev"] }),
      })
    );
    assert.equal(res.status, 402);
    const hdr = res.headers.get("PAYMENT-REQUIRED");
    assert.ok(hdr);
    const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
    assert.equal(decoded.accepts[0].amount, "4000");
  });
});
