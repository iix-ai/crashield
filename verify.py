"""Automated verification suite for CRAShield (0 CJK + hidden file input + core + API + billing + MCP)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CJK_RE = re.compile(r"[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]")

passed = 0
total = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global passed, total
    total += 1
    if not cond:
        raise AssertionError(f"FAIL [{name}]: {detail}")
    passed += 1


def main() -> int:
    # 1. Zero CJK & zero unhidden <input type="file"> across all product files
    for p in list(ROOT.rglob("*.py")) + list(ROOT.rglob("*.html")):
        if p.name == "verify.py":
            continue
        txt = p.read_text(encoding="utf-8")
        check(f"zero_cjk:{p.name}", len(CJK_RE.findall(txt)) == 0, f"CJK found in {p.name}")
        if p.suffix == ".html":
            for m in re.finditer(r"<input\b[^>]*type=[\"']file[\"'][^>]*>", txt, re.I):
                check("no_raw_file_input", "hidden-input" in m.group(0), f"Unhidden file input: {m.group(0)}")

    # 2. Core parsers across 4 ecosystems
    import crashield_core as core

    eco1, c1 = core.parse_dependencies("package.json", '{"dependencies":{"express":"4.18.2","lodash":"*"}}')
    check("parse_npm", eco1 == "npm" and len(c1) == 2 and c1[0]["pinned"] and not c1[1]["pinned"])

    eco2, c2 = core.parse_dependencies("requirements.txt", "fastapi==0.115.0\nuvicorn>=0.30.0\n# comment\n")
    check("parse_pypi", eco2 == "PyPI" and len(c2) == 2 and c2[0]["pinned"] and not c2[1]["pinned"])

    eco3, c3 = core.parse_dependencies("go.mod", "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n)\n")
    check("parse_go", eco3 == "Go" and len(c3) == 1 and c3[0]["version"] == "1.10.0")

    eco4, c4 = core.parse_dependencies("Cargo.toml", '[package]\nname="x"\n[dependencies]\nserde = "1.0.210"\n')
    check("parse_cargo", eco4 == "crates.io" and len(c4) == 1 and c4[0]["name"] == "serde")

    # 3. CycloneDX 1.5 SBOM + 20-point CRA readiness
    rep = core.evaluate_cra_readiness("demo-app", "npm", c1, [{"id": "GHSA-test-1", "package": "lodash", "version": "unpinned", "ecosystem": "npm"}], has_enisa_contact=False)
    check("checks_count_20", len(rep["checks"]) == 20, str(len(rep["checks"])))
    check("cdx_1_5", rep["sbom"]["bomFormat"] == "CycloneDX" and rep["sbom"]["specVersion"] == "1.5")
    check("enisa_template", "Article 14" in rep["enisa_template"])
    check("badge_svg", "<svg" in core.render_badge_svg(rep["score"], rep["grade"]))

    # 4. MCP stdio handler
    import mcp_server

    r_init = mcp_server.handle_request({"id": 1, "method": "initialize"})
    check("mcp_init", r_init["result"]["serverInfo"]["name"] == "crashield-mcp")
    r_list = mcp_server.handle_request({"id": 2, "method": "tools/list"})
    check("mcp_tools", len(r_list["result"]["tools"]) == 2)
    r_call = mcp_server.handle_request({
        "id": 3,
        "method": "tools/call",
        "params": {"name": "scan_cra_readiness", "arguments": {"filename": "requirements.txt", "manifest_content": "fastapi==0.115.0\n", "live_osv": False}},
    })
    check("mcp_scan_call", "CycloneDX" in r_call["result"]["content"][0]["text"])

    # 5. FastAPI endpoints + HMAC webhook (if fastapi/httpx installed — runs on GCP & local venv)
    try:
        from fastapi.testclient import TestClient
        with tempfile.TemporaryDirectory() as td:
            os.environ["CRA_DB_PATH"] = str(Path(td) / "test.db")
            os.environ["CRA_ADMIN_TOKEN"] = "test_adm_tok"
            os.environ["CRA_CREEM_WEBHOOK_SECRET"] = "whsec_test_123"
            import importlib
            import server
            importlib.reload(server)
            client = TestClient(server.app)

            h = client.get("/health")
            check("api_health", h.status_code == 200 and h.json()["status"] == "ok")
            home = client.get("/")
            check("api_home", home.status_code == 200 and "CRAShield" in home.text and "Strict-Transport-Security" in home.headers)
            check("api_llms", client.get("/llms.txt").status_code == 200)
            check("api_robots", client.get("/robots.txt").status_code == 200)
            check("api_sitemap", client.get("/sitemap.xml").status_code == 200)
            check("api_legal", all(client.get(p).status_code == 200 for p in ("/privacy", "/terms", "/refund")))
            check("api_vertical", client.get("/eu-cra-sbom-generator").status_code == 200)

            sc = client.post("/api/v1/scan", json={"filename": "package.json", "manifest_content": '{"dependencies":{"express":"4.18.2"}}', "live_osv": False})
            check("api_scan", sc.status_code == 200 and sc.json()["dependencies_count"] == 1)
            rid = sc.json()["report_id"]
            check("api_share_page", client.get(f"/r/{rid}").status_code == 200)
            check("api_sbom_dl", client.get(f"/api/v1/sbom/{rid}.json").status_code == 200)

            wh_body = json.dumps({"id": "evt_1", "eventType": "checkout.completed", "object": {"request_id": "cra_pack_abc", "metadata": {"plan": "pack"}, "customer": {"email": "cto@eu.example"}}}).encode("utf-8")
            sig = hmac.new(b"whsec_test_123", wh_body, hashlib.sha256).hexdigest()
            wh_bad = client.post("/api/v1/billing/creem/webhook", content=wh_body, headers={"creem-signature": "bad"})
            check("webhook_reject_bad_sig", wh_bad.status_code == 401)
            wh_ok = client.post("/api/v1/billing/creem/webhook", content=wh_body, headers={"creem-signature": sig})
            check("webhook_provision", wh_ok.status_code == 200 and wh_ok.json()["status"] == "provisioned")
            met = client.get("/api/v1/metrics", headers={"X-Admin-Token": "test_adm_tok"})
            check("api_metrics", met.status_code == 200 and met.json()["paid_orders"] == 1 and met.json()["total_scans"] == 1)
    except ImportError:
        pass

    print(f"CRASHIELD_VERIFY: {passed}/{total} PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
