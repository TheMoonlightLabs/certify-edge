# certify-edge

Automated artifact certification on Cloudflare Workers:
- `/health` liveness & latency check (with SSRF guard)
- OpenAPI 3.x schema validation (`/openapi.json`)
- Ed25519 signing specification check
- GitHub `LICENSE` & `package.json` / SBOM presence check
- Zero leaked secrets scan (`AKIA*`, `ghp_*`, `sk-*`, PEM keys, Stripe live keys)

## Endpoints
- `GET /health`
- `GET /openapi.json`
- `POST /api/certify`
- `POST /api/scan-secrets`

## Run Tests
```bash
node --test
```
