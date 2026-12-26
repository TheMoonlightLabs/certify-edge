// certify-edge: Automated Artifact Certification Worker
// Checks: /health liveness, OpenAPI 3.x schema, Ed25519 signing spec, License/SBOM, Secret Scan

const VERSION = "1.0.0";
const MAX_BODY_BYTES = 65536;
const FETCH_TIMEOUT_MS = 6000;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

const SECRET_PATTERNS = [
  { name: "aws_access_key", regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "github_pat", regex: /\bghp_[A-Za-z0-9]{36}\b/g },
  { name: "github_fine_grained", regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
  { name: "openai_sk", regex: /\bsk-[A-Za-z0-9]{20,}\b/g },
  { name: "slack_token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: "private_key_pem", regex: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { name: "stripe_live_key", regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
];

export function isBlockedHost(hostname) {
  const h = (hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local")) return true;
  if (h === "::1" || h === "::" || h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd")) return true;
  // IPv4 private/loopback/link-local/metadata
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [, a, b] = ipv4.map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

export function validatePublicUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) return { ok: false, error: "empty_url" };
  let parsed;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return { ok: false, error: "invalid_url" };
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, error: "unsupported_protocol" };
  }
  if (isBlockedHost(parsed.hostname)) {
    return { ok: false, error: "ssrf_blocked_host" };
  }
  return { ok: true, url: parsed.toString(), parsed };
}

export function scanSecrets(text) {
  if (typeof text !== "string" || !text) return [];
  const findings = [];
  for (const pat of SECRET_PATTERNS) {
    const matches = text.match(pat.regex);
    if (matches && matches.length > 0) {
      findings.push({ type: pat.name, count: matches.length });
    }
  }
  return findings;
}

export function validateOpenApiDoc(doc) {
  if (!doc || typeof doc !== "object") return { ok: false, errors: ["not_an_object"] };
  const errors = [];
  if (typeof doc.openapi !== "string" || !/^3\.[01]\.\d+/.test(doc.openapi)) {
    errors.push("missing_or_invalid_openapi_version");
  }
  if (!doc.info || typeof doc.info.title !== "string" || typeof doc.info.version !== "string") {
    errors.push("missing_info_title_or_version");
  }
  if (!doc.paths || typeof doc.paths !== "object" || Object.keys(doc.paths).length === 0) {
    errors.push("missing_or_empty_paths");
  }
  return {
    ok: errors.length === 0,
    errors,
    openapi: doc.openapi || null,
    title: doc.info?.title || null,
    path_count: doc.paths ? Object.keys(doc.paths).length : 0,
  };
}

const MAX_RESPONSE_BYTES = 524288;

async function readBoundedText(res, maxBytes = MAX_RESPONSE_BYTES) {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let out = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error("response_too_large");
      }
      out += decoder.decode(value, { stream: true });
    }
    out += decoder.decode();
    return out;
  } finally {
    reader.releaseLock();
  }
}

async function safeFetch(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  const start = Date.now();
  try {
    const res = await fetch(url, {
      ...options,
      signal: controller.signal,
      redirect: "manual",
      headers: {
        "User-Agent": `certify-edge/${VERSION}`,
        ...(options.headers || {}),
      },
    });
    const latency_ms = Date.now() - start;
    const text = await readBoundedText(res);
    return { ok: true, status: res.status, latency_ms, text };
  } catch (err) {
    return { ok: false, error: err?.name === "AbortError" ? "timeout" : String(err?.message || err), latency_ms: Date.now() - start };
  } finally {
    clearTimeout(timer);
  }
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

function buildOpenApiSpec(origin) {
  return {
    openapi: "3.1.0",
    info: {
      title: "certify-edge API",
      version: VERSION,
      description: "Automated artifact certification: /health, OpenAPI 3.x, Ed25519 spec, License/SBOM, and secret-scan.",
    },
    servers: [{ url: origin }],
    paths: {
      "/health": {
        get: {
          summary: "Service health check",
          responses: { "200": { description: "Healthy" } },
        },
      },
      "/openapi.json": {
        get: {
          summary: "OpenAPI 3.1.0 specification",
          responses: { "200": { description: "OpenAPI JSON" } },
        },
      },
      "/api/certify": {
        post: {
          summary: "Run full certification suite against a target artifact",
          responses: { "200": { description: "Certification report" }, "400": { description: "Invalid input" } },
        },
      },
      "/api/scan-secrets": {
        post: {
          summary: "Scan text payload for leaked secrets/credentials",
          responses: { "200": { description: "Secret scan report" }, "400": { description: "Invalid input" } },
        },
      },
    },
  };
}

export async function handleCertify(body) {
  const urlCheck = validatePublicUrl(body.url);
  if (!urlCheck.ok) {
    return { status: 400, data: { ok: false, error: urlCheck.error, field: "url" } };
  }

  const base = urlCheck.parsed.origin;
  const checks = {};
  let score = 0;
  const maxScore = 100;

  // 1. /health check (25 pts)
  const healthUrl = body.health_url ? body.health_url : `${base}/health`;
  const healthCheck = validatePublicUrl(healthUrl);
  if (!healthCheck.ok) {
    checks.health = { pass: false, error: healthCheck.error };
  } else {
    const r = await safeFetch(healthCheck.url);
    if (r.ok && r.status >= 200 && r.status < 300) {
      checks.health = { pass: true, status: r.status, latency_ms: r.latency_ms, url: healthCheck.url, secrets_found: scanSecrets(r.text).length };
      score += 25;
    } else {
      checks.health = { pass: false, status: r.status || null, error: r.error || `http_${r.status}`, latency_ms: r.latency_ms };
    }
  }

  // 2. OpenAPI 3.x check (25 pts)
  const openapiUrl = body.openapi_url ? body.openapi_url : `${base}/openapi.json`;
  const oaCheck = validatePublicUrl(openapiUrl);
  if (!oaCheck.ok) {
    checks.openapi = { pass: false, error: oaCheck.error };
  } else {
    const r = await safeFetch(oaCheck.url);
    if (r.ok && r.status === 200) {
      try {
        const doc = JSON.parse(r.text);
        const v = validateOpenApiDoc(doc);
        checks.openapi = { pass: v.ok, ...v, url: oaCheck.url };
        if (v.ok) score += 25;
      } catch {
        checks.openapi = { pass: false, error: "invalid_json", url: oaCheck.url };
      }
    } else {
      checks.openapi = { pass: false, status: r.status || null, error: r.error || `http_${r.status}`, url: oaCheck.url };
    }
  }

  // 3. Ed25519 signing spec check (20 pts)
  if (body.ed25519_spec_url) {
    const edCheck = validatePublicUrl(body.ed25519_spec_url);
    if (!edCheck.ok) {
      checks.ed25519 = { pass: false, error: edCheck.error };
    } else {
      const r = await safeFetch(edCheck.url);
      if (r.ok && r.status === 200) {
        const hasEd = /ed25519|pubkey|public_key|signature/i.test(r.text);
        checks.ed25519 = { pass: hasEd, status: r.status, url: edCheck.url };
        if (hasEd) score += 20;
      } else {
        checks.ed25519 = { pass: false, status: r.status || null, error: r.error || `http_${r.status}` };
      }
    }
  } else {
    checks.ed25519 = { pass: false, skipped: true, reason: "no_ed25519_spec_url_provided" };
  }

  // 4. License & SBOM check via GitHub repo_url (15 pts)
  if (body.repo_url) {
    const repoMatch = String(body.repo_url).match(/^https:\/\/github\.com\/([^/]+)\/([^/]+?)(?:\.git|\/)?$/);
    if (!repoMatch) {
      checks.license_sbom = { pass: false, error: "invalid_github_repo_url" };
    } else {
      const [, owner, repo] = repoMatch;
      const licRes = await safeFetch(`https://raw.githubusercontent.com/${owner}/${repo}/master/LICENSE`);
      const pkgRes = await safeFetch(`https://raw.githubusercontent.com/${owner}/${repo}/master/package.json`);
      const hasLicense = licRes.ok && licRes.status === 200;
      const hasManifest = pkgRes.ok && pkgRes.status === 200;
      const pass = hasLicense && hasManifest;
      checks.license_sbom = { pass, has_license: hasLicense, has_package_json: hasManifest, repo: `${owner}/${repo}` };
      if (pass) score += 15;
      else if (hasLicense || hasManifest) score += 8;
    }
  } else {
    checks.license_sbom = { pass: false, skipped: true, reason: "no_repo_url_provided" };
  }

  // 5. Secret scan (15 pts)
  const sampleText = typeof body.sample_text === "string" ? body.sample_text : "";
  const secretFindings = scanSecrets(sampleText);
  const secretsPass = secretFindings.length === 0;
  checks.secret_scan = { pass: secretsPass, findings: secretFindings, scanned_bytes: sampleText.length };
  if (secretsPass) score += 15;

  const verdict = score >= 80 ? "PASS" : score >= 50 ? "WARN" : "FAIL";
  return {
    status: 200,
    data: {
      ok: true,
      certifier: `certify-edge/${VERSION}`,
      target: urlCheck.url,
      score,
      max_score: maxScore,
      verdict,
      checks,
      certified_at: new Date().toISOString(),
    },
  };
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && (path === "/" || path === "/health")) {
      return jsonResponse({
        ok: true,
        service: "certify-edge",
        version: VERSION,
        endpoints: ["GET /health", "GET /openapi.json", "POST /api/certify", "POST /api/scan-secrets"],
      });
    }

    if (request.method === "GET" && path === "/openapi.json") {
      return jsonResponse(buildOpenApiSpec(url.origin));
    }

    if (request.method === "POST" && (path === "/api/certify" || path === "/api/scan-secrets")) {
      const contentLength = Number(request.headers.get("content-length") || "0");
      if (contentLength > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "payload_too_large" }, 413);
      }
      const raw = await request.text();
      if (raw.length > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "payload_too_large" }, 413);
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResponse({ ok: false, error: "invalid_json" }, 400);
      }

      if (path === "/api/scan-secrets") {
        const text = typeof body.text === "string" ? body.text : "";
        const findings = scanSecrets(text);
        return jsonResponse({
          ok: true,
          clean: findings.length === 0,
          findings,
          scanned_bytes: text.length,
        });
      }

      const result = await handleCertify(body);
      return jsonResponse(result.data, result.status);
    }

    return jsonResponse({ ok: false, error: "not_found" }, 404);
  },
};
