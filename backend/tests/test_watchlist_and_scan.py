"""Tests for watchlist rule matching and CSV/Trivy/SARIF scanner ingestion."""

from __future__ import annotations

import json
from pathlib import Path

from app.db import get_conn, init_db
from app.ingest.cisa_kev import ingest_cisa_kev_payload
from app.ingest.first_epss import ingest_epss_records
from app.ingest.nvd import ingest_nvd_payload
from app.models import WatchlistCreate
from app.services.scanner_import import import_scan_findings
from app.services.watchlist import acknowledge_alert, create_watchlist, list_watchlist_alerts


def test_watchlist_and_scanner_correlation(tmp_path: Path) -> None:
    db_path = tmp_path / "wl_scan.db"
    init_db(db_path)

    with get_conn(db_path) as conn:
        ingest_nvd_payload(
            conn,
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-5555",
                            "published": "2024-06-01T00:00:00Z",
                            "lastModified": "2024-06-01T00:00:00Z",
                            "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "Nginx HTTP/3 buffer overflow."}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "source": "nvd@nist.gov",
                                        "type": "Primary",
                                        "cvssData": {
                                            "version": "3.1",
                                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                            "baseScore": 9.8,
                                            "baseSeverity": "CRITICAL",
                                        },
                                    }
                                ]
                            },
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "cpeMatch": [
                                                {
                                                    "vulnerable": True,
                                                    "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                                                    "versionEndExcluding": "1.26.1",
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ],
                        }
                    }
                ]
            },
        )
        ingest_cisa_kev_payload(
            conn,
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-5555",
                        "vendorProject": "F5",
                        "product": "NGINX",
                        "vulnerabilityName": "NGINX Overflow",
                        "dateAdded": "2024-06-02",
                        "shortDescription": "Actively exploited.",
                        "requiredAction": "Patch to 1.26.1",
                        "dueDate": "2024-06-23",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ]
            },
        )
        ingest_epss_records(conn, [("CVE-2024-5555", 0.85, 0.99, "2024-06-03")])

        wl = create_watchlist(
            conn,
            WatchlistCreate(name="Edge Nginx", product="nginx", min_cvss=7.0, kev_only=True),
        )
        assert wl.match_count == 1
        assert wl.unacknowledged_count == 1

        alerts = list_watchlist_alerts(conn, only_unacknowledged=True)
        assert len(alerts) == 1
        assert alerts[0].cve_id == "CVE-2024-5555"
        assert acknowledge_alert(conn, alerts[0].id) is True
        assert len(list_watchlist_alerts(conn, only_unacknowledged=True)) == 0

        # Scanner CSV import
        scan_csv = import_scan_findings(
            conn,
            "Prod Edge CSV",
            "csv",
            "asset,package,version,cve_id,severity\nweb-01,nginx,1.25.0,CVE-2024-5555,CRITICAL\nweb-02,openssl,3.0.0,CVE-2024-0001,LOW\n",
        )
        assert scan_csv.total_rows == 2
        assert scan_csv.matched_cves == 1
        assert scan_csv.kev_hits == 1
        assert scan_csv.findings[0].cve_id == "CVE-2024-5555"
        assert scan_csv.findings[0].priority_score > 70.0

        # Trivy JSON import
        trivy_json = json.dumps(
            {
                "Results": [
                    {
                        "Target": "alpine:3.19",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-5555",
                                "PkgName": "nginx",
                                "InstalledVersion": "1.25.0",
                                "Severity": "CRITICAL",
                            }
                        ],
                    }
                ]
            }
        )
        scan_trivy = import_scan_findings(conn, "Container Trivy", "auto", trivy_json)
        assert scan_trivy.matched_cves == 1
        assert scan_trivy.kev_hits == 1
