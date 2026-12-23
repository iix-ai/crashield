"""Zero-dependency stdio MCP server for CRAShield (EU Cyber Resilience Act SBOM & Compliance)."""
from __future__ import annotations

import json
import sys
from typing import Any, Dict

import crashield_core as core

TOOLS = [
    {
        "name": "scan_cra_readiness",
        "description": "Audit a dependency manifest or public GitHub repo against 20 deterministic EU Cyber Resilience Act (Regulation 2024/2847) checks, query OSV.dev CVEs, and generate a CycloneDX 1.5 SBOM.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "github_repo": {"type": "string", "description": "Optional public GitHub repo (owner/repo)"},
                "filename": {"type": "string", "description": "Manifest filename (package.json, requirements.txt, go.mod, Cargo.toml)"},
                "manifest_content": {"type": "string", "description": "Raw manifest file content"},
                "live_osv": {"type": "boolean", "description": "Query live OSV.dev CVE database (default true)"},
            },
        },
    },
    {
        "name": "generate_cyclonedx_sbom",
        "description": "Deterministically parse a dependency manifest into an NTIA/CRA-compliant CycloneDX 1.5 SBOM JSON.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project_name": {"type": "string"},
                "filename": {"type": "string"},
                "manifest_content": {"type": "string"},
            },
            "required": ["filename", "manifest_content"],
        },
    },
]


def handle_request(msg: Dict[str, Any]) -> Dict[str, Any]:
    mid = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "crashield-mcp", "version": "1.0.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "scan_cra_readiness":
            sig = core.fetch_github_repo_signals(args["github_repo"]) if args.get("github_repo") else None
            fname = args.get("filename") or (sig.get("manifest_name") if sig else "package.json")
            content = args.get("manifest_content") or (sig.get("manifest_content") if sig else "")
            eco, comps = core.parse_dependencies(fname, content)
            vulns, osv_status = core.query_osv_with_status(comps, live_osv=bool(args.get("live_osv", True)))
            rep = core.evaluate_cra_readiness(args.get("github_repo") or fname, eco, comps, vulns, repo_signals=sig, osv_status=osv_status)
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(rep, indent=2)}]}}
        if name == "generate_cyclonedx_sbom":
            eco, comps = core.parse_dependencies(args["filename"], args["manifest_content"])
            sbom = core.build_cyclonedx_sbom(args.get("project_name") or args["filename"], comps, [])
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": json.dumps(sbom, indent=2)}]}}
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Unknown tool {name}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": {}}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if "id" not in req:
                continue
            sys.stdout.write(json.dumps(handle_request(req)) + "\n")
            sys.stdout.flush()
        except Exception as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": str(exc)}}) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
