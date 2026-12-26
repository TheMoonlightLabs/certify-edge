export default function (pi) {
  pi.registerTool({
    name: "certify_artifact",
    description: "Run automated certification (/health, OpenAPI 3.x, Ed25519 spec, GitHub LICENSE/manifest, secret-scan) via certify-edge.",
    parameters: {
      type: "object",
      properties: {
        url: { type: "string", description: "Base URL of the live Worker or web_app" },
        repo_url: { type: "string", description: "Optional GitHub repository URL" },
        ed25519_spec_url: { type: "string", description: "Optional Ed25519 spec URL" }
      },
      required: ["url"]
    },
    async execute(_id, params) {
      const res = await fetch("https://an-cora-certify-edge.moonlightlabs.workers.dev/api/certify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(params)
      });
      const data = await res.json();
      return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
    }
  });
}
