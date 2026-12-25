# CRAShield — EU Cyber Resilience Act (CRA) SBOM & Compliance Engine

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-CRAShield%20EU%20CRA-2ea44f?logo=github)](https://github.com/marketplace/actions/crashield-eu-cyber-resilience-act-sbom-compliance-gate)

[![EU CRA Readiness](https://cra.ii-x.com/api/v1/badge.svg?score=100&grade=A)](https://cra.ii-x.com)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Dependencies: 0](https://img.shields.io/badge/runtime%20deps-0-10b981.svg)](#quick-start)

<a href="https://glama.ai/mcp/servers/iix-ai/crashield">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/iix-ai/crashield/badge" alt="CRAShield MCP server" />
</a>


**Zero-dependency CycloneDX 1.5 SBOM generator, live Google OSV.dev CVE scanner, GitHub Action, and stdio MCP server aligned with Regulation (EU) 2024/2847 (EU Cyber Resilience Act).**

EU CRA Article 14 mandatory **24-hour ENISA vulnerability reporting** took effect **September 11, 2026**, with full SBOM and CE-marking enforcement arriving **December 11, 2027**. CRAShield automates technical readiness checks deterministically with zero LLM hallucinations.

- **Live Web Scanner & SBOM Generator**: https://cra.ii-x.com
- **VS Code Marketplace (Official)**: [IIXLab.crashield-eu-cra](https://marketplace.visualstudio.com/items?itemName=IIXLab.crashield-eu-cra)
- **Open VSX (Cursor / Windsurf / VSCodium)**: [iix-ai.crashield-eu-cra](https://open-vsx.org/extension/iix-ai/crashield-eu-cra)
- **Interactive OpenAPI Docs**: https://cra.ii-x.com/docs

## 1. GitHub Action (CI/CD Compliance Gate)

```yaml
- name: EU CRA SBOM & Compliance Audit
  uses: iix-ai/crashield@v1
  with:
    manifest: 'package.json'
    min-score: '65'
    sbom-out: 'sbom.cdx.json'
```

## 2. MCP Server (Claude Desktop / Cursor / Windsurf)

```json
{
  "mcpServers": {
    "crashield": {
      "command": "crashield-mcp"
    }
  }
}
```

## 3. Supported Ecosystems
- npm (`package.json`, `package-lock.json`)
- Python (`requirements.txt`, `pyproject.toml`)
- Go (`go.mod`)
- Rust (`Cargo.toml`)

## Open-Core & Audit Dossier Packs
- **Open Source (MIT — `$0`)**: Local core parser, CycloneDX 1.5 SBOM generator, GitHub Action, and stdio MCP server.
- **CRA Readiness Pack (`$79` one-time)** / **Team CI/CD (`$149/mo`)** / **Enterprise Annual (`$499/yr`)**: Full Annex VII Technical File dossiers, ENISA 24h/72h kits, VEX templates, and B2B VAT invoices at https://cra.ii-x.com/#pricing.
