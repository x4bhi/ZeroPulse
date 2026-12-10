"""End-to-end FastAPI endpoint tests."""

from __future__ import annotations

from pathlib import Path

import anyio
import httpx

from app.config import Settings
from app.db import get_conn, init_db
from app.ingest.cisa_kev import ingest_cisa_kev_payload
from app.main import create_app


def test_api_endpoints_flow(tmp_path: Path) -> None:
    db_path = tmp_path / "api.db"
    init_db(db_path)
    with get_conn(db_path) as conn:
        ingest_cisa_kev_payload(
            conn,
            {
                "catalogVersion": "2026.12.01",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-21762",
                        "vendorProject": "Fortinet",
                        "product": "FortiOS",
                        "vulnerabilityName": "FortiOS Out-of-Bound Write",
                        "dateAdded": "2024-02-09",
                        "shortDescription": "Out-of-bounds write in FortiOS SSL VPN.",
                        "requiredAction": "Apply patches.",
                        "dueDate": "2024-02-16",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ],
            },
        )

    app = create_app(Settings(db_path=db_path, enable_on_demand_hydration=False))

    async def _run() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            assert (await client.get("/api/health")).status_code == 200

            cves_resp = await client.get("/api/cves", params={"kev": "true"})
            assert cves_resp.status_code == 200
            data = cves_resp.json()
            assert data["total"] == 1
            assert data["items"][0]["cve_id"] == "CVE-2024-21762"

            detail_resp = await client.get("/api/cves/CVE-2024-21762")
            assert detail_resp.status_code == 200
            assert detail_resp.json()["kev_ransomware"] is True

            assert (await client.get("/api/cves/CVE-1999-99999")).status_code == 404

            analytics_resp = await client.get("/api/analytics")
            assert analytics_resp.status_code == 200
            assert analytics_resp.json()["kpi"]["kev_count"] == 1

            facets_resp = await client.get("/api/facets")
            assert facets_resp.status_code == 200
            assert any(v["name"] == "fortinet" for v in facets_resp.json()["vendors"])

            export_resp = await client.get("/api/cves/export", params={"format": "json"})
            assert export_resp.status_code == 200
            assert "CVE-2024-21762" in export_resp.text

            multi_resp = await client.get(
                "/api/cves",
                params={"q": "CVE-2024-21762,CVE-1999-99999 CVE-2099-0001"},
            )
            assert multi_resp.status_code == 200
            assert multi_resp.json()["total"] == 1
            assert multi_resp.json()["items"][0]["cve_id"] == "CVE-2024-21762"

            wl_create = await client.post(
                "/api/watchlists",
                json={"name": "Fortinet Watch", "vendor": "fortinet", "kev_only": True},
            )
            assert wl_create.status_code == 201
            assert wl_create.json()["match_count"] == 1

            scan_resp = await client.post(
                "/api/scans/import",
                json={
                    "name": "Firewall Scan",
                    "format": "csv",
                    "content": "asset,cve_id\nfw-edge-1,CVE-2024-21762\n",
                },
            )
            assert scan_resp.status_code == 201
            assert scan_resp.json()["kev_hits"] == 1

            # Malformed JSON/SARIF payload returns 400 (never unhandled 500)
            bad_scan = await client.post(
                "/api/scans/import",
                json={"name": "Bad", "format": "json", "content": "{not valid json"},
            )
            assert bad_scan.status_code == 400

            # Validation bounds enforced consistently across analytics & export
            assert (await client.get("/api/analytics", params={"min_cvss": 99})).status_code == 422
            assert (await client.get("/api/cves/export", params={"min_epss": 5.0})).status_code == 422

            # Whitespace-only watchlist/scan names & empty content fail cleanly with 422
            assert (
                await client.post("/api/watchlists", json={"name": "   ", "vendor": "fortinet"})
            ).status_code == 422
            assert (
                await client.post(
                    "/api/scans/import",
                    json={"name": "   ", "format": "csv", "content": "asset,cve_id\nh1,CVE-2024-21762"},
                )
            ).status_code == 422
            assert (
                await client.post(
                    "/api/scans/import",
                    json={"name": "Blank", "format": "auto", "content": "   "},
                )
            ).status_code == 422

            # UTF-8 BOM CSV preserves first column header (asset)
            bom_scan = await client.post(
                "/api/scans/import",
                json={
                    "name": "BOM Scan",
                    "format": "auto",
                    "content": "\ufeffasset,cve_id\nbom-edge-1,CVE-2024-21762\n",
                },
            )
            assert bom_scan.status_code == 201
            assert bom_scan.json()["findings"][0]["asset"] == "bom-edge-1"

    anyio.run(_run)
