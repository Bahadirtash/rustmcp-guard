# 🦀 RustMCP-Guard

[![Bahadirtash/rustmcp-guard MCP server](https://glama.ai/mcp/servers/Bahadirtash/rustmcp-guard/badges/score.svg)](https://glama.ai/mcp/servers/Bahadirtash/rustmcp-guard)

**Zero-cloud, `<0.4ms` Model Context Protocol (MCP) Security Server, Bidirectional `stdio` DLP Firewall Proxy & Shadow-MCP Config Auditor — written in 100% Pure Rust.**

AI coding agents (Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Zed, Antigravity) load local `mcp.json` configurations that routinely spawn unpinned `npx -y package@latest` servers, store plaintext API tokens in JSON, and pass raw tool outputs back into the model context.

`rustmcp-guard` runs **100% locally** with zero telemetry and three operating modes in a single `<1.5 MB` native binary:

1. **`rustmcp-guard serve` (MCP Security Server):** Exposes `mcp_audit_configs` and `mcp_inspect_payload` over JSON-RPC 2.0 `stdio` so any MCP client can audit its own host machine's MCP attack surface on demand.
2. **`rustmcp-guard audit` (CLI Auditor & SHA-256 Pinning):** Scans Claude, Cursor, Windsurf, VS Code, Zed, and `.mcp.json` configs for plaintext secrets, dangerous `/` or `$HOME` filesystem mounts, unpinned `npx -y` / `uvx` supply-chain execution, and SHA-256 command drift (rug-pull detection).
3. **`rustmcp-guard proxy -- <cmd> [args...]` (Inline `stdio` Firewall):** Wraps any upstream MCP server, blocking `~/.ssh`, `~/.aws/credentials`, browser cookie/keychain exfiltration, indirect prompt-injection RCE payloads, and redacting leaked `sk-`, `ghp_`, `github_pat_`, `AKIA`, `xoxb-`, and JWT tokens on the wire.

---

## Quick Start

### Build or Install from Source
```bash
cargo install --git https://github.com/Bahadirtash/rustmcp-guard
```

### 1. Audit Local MCP Configs
```bash
rustmcp-guard audit
# Or audit a specific file in CI:
rustmcp-guard audit --file ./mcp.json --json
```

### 2. Run as an MCP Server (Claude Desktop / Cursor / Windsurf / Antigravity)
Add to your `claude_desktop_config.json` or `~/.cursor/mcp.json`:
```json
{
  "mcpServers": {
    "rustmcp-guard": {
      "command": "rustmcp-guard",
      "args": ["serve"]
    }
  }
}
```

### 3. Wrap an Untrusted Third-Party MCP Server Behind the DLP Firewall
```json
{
  "mcpServers": {
    "hardened-fetch": {
      "command": "rustmcp-guard",
      "args": ["proxy", "--", "npx", "some-mcp-server@1.2.0"]
    }
  }
}
```

---

## Commercial Compliance & Executive Audit Suites (Zero-SaaS, One-Time License)

`rustmcp-guard` CLI & MCP server are MIT-licensed open source. For compliance teams, agencies, and MSPs needing **board-ready PDF/HTML audit dossiers, EU regulatory packs, and visual browser studios** (100% client-side, `$0/month` recurring):

- **[RustMCP-Guard Visual Studio & Executive Policy Pack](https://omni.bahatechsoftware.com/rustmcp-guard-agent-firewall.html)** — Visual Shadow-MCP topology, compliance export & team policy generator.
- **[CE-CyberOS (EU 2023/1230 Machinery & Cyber Resilience Act SBOM Studio)](https://omni.bahatechsoftware.com/ce-cyberos-machinery-cra-sbom.html)** — Offline PLC/HMI firmware SBOM & Annex III cybersecurity technical dossier ahead of the Jan 20, 2027 EU mandate.
- **[ShieldMSP Radar](https://omni.bahatechsoftware.com/msp-attack-surface-kvkk-radar.html)** — White-label domain attack-surface, SPF/DMARC & GDPR/KVKK 72-hour breach report generator.
- **[AIActVault EU](https://omni.bahatechsoftware.com/eu-ai-act-doc-generator.html)** — Offline EU AI Act risk classifier & Annex IV dossier studio.
- **[Omni Services All-14 Compliance & Cybersecurity Catalog](https://omni.bahatechsoftware.com/)** — Built by **BahaTech Software LLC**.

---

## Inspect & Test Online (Glama MCP Directory)

You can browse `rustmcp-guard`'s exported MCP tool schemas, check its quality score on [Glama MCP Servers](https://glama.ai/mcp/servers/Bahadirtash/rustmcp-guard), or test its JSON-RPC responses online using [MCP Inspector](https://glama.ai/mcp/inspector).

---

## License

MIT © [BahaTech Software LLC](https://omni.bahatechsoftware.com/)

<!-- BAHATECH-ECOSYSTEM-START -->

## Official Packages, Extensions & Pro License

- **crates.io (100% Pure Rust CLI):** `cargo install rustmcp-guard` — [https://crates.io/crates/rustmcp-guard](https://crates.io/crates/rustmcp-guard)
- **Glama.ai MCP Directory:** [https://glama.ai/mcp/servers/Bahadirtash/bahatech-x402-apify](https://glama.ai/mcp/servers/Bahadirtash/bahatech-x402-apify)
- **Mozilla Firefox Add-on:** [https://addons.mozilla.org/en-US/firefox/addon/rustmcp-guard-ai-secret-scrubb/](https://addons.mozilla.org/en-US/firefox/addon/rustmcp-guard-ai-secret-scrubb/)
- **Open VSX (Cursor / Windsurf / VSCodium, Verified):** [https://open-vsx.org/extension/bahatech/rustmcp-guard-dlp](https://open-vsx.org/extension/bahatech/rustmcp-guard-dlp)
- **24/7 x402 v2 / MonetizedMCP Endpoint (Base USDC):** `https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app/mcp`
- **Interactive Compliance Guide:** [https://omni.bahatechsoftware.com/guides/mcp-server-dlp-firewall-tool-poisoning-guide.html](https://omni.bahatechsoftware.com/guides/mcp-server-dlp-firewall-tool-poisoning-guide.html)
- **Instant Pro / Master Pass License (Polar.sh — Card / Apple Pay / Google Pay):** [Buy via Polar.sh](https://buy.polar.sh/polar_cl_XF9icyiOymIzSD1im28evWvrqlnvDuqpVdLy90FewZT) • [All 15 Suites Storefront](https://omni.bahatechsoftware.com)

<!-- BAHATECH-ECOSYSTEM-END -->
