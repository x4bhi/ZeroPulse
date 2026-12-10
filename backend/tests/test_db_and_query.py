"""Tests for SQLite FTS5 schema, CVSS parsing, search filtering, sorting, analytics, and export."""

from __future__ import annotations

from pathlib import Path

from app.db import get_conn, init_db
from app.ingest.cisa_kev import ingest_cisa_kev_payload
from app.ingest.first_epss import ingest_epss_records
from app.ingest.nvd import ingest_nvd_payload
from app.services.cvss import CvssEntry, parse_vector_breakdown, select_best_cvss
from app.services.query import (
    CveFilterParams,
    export_cves,
    extract_cve_ids,
    get_analytics,
    get_cve_detail,
    search_cves,
)


def _seed_sample(db_path: Path) -> None:
    init_db(db_path)
    with get_conn(db_path) as conn:
        ingest_nvd_payload(
            conn,
            {
                "totalResults": 2,
                "resultsPerPage": 2,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-3094",
                            "sourceIdentifier": "cve@mitre.org",
                            "published": "2024-03-29T17:15:00.000",
                            "lastModified": "2024-04-02T10:00:00.000",
                            "vulnStatus": "Analyzed",
                            "descriptions": [
                                {
                                    "lang": "en",
                                    "value": "Malicious code discovered in upstream tarballs of xz utils liblzma.",
                                }
                            ],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "source": "nvd@nist.gov",
                                        "type": "Primary",
                                        "cvssData": {
                                            "version": "3.1",
                                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                            "baseScore": 10.0,
                                            "baseSeverity": "CRITICAL",
                                        },
                                    }
                                ]
                            },
                            "weaknesses": [
                                {"description": [{"lang": "en", "value": "CWE-506"}]}
                            ],
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "cpeMatch": [
                                                {
                                                    "vulnerable": True,
                                                    "criteria": "cpe:2.3:a:tukaani:xz:*:*:*:*:*:*:*:*",
                                                    "versionStartIncluding": "5.6.0",
                                                    "versionEndIncluding": "5.6.1",
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ],
                            "references": [
                                {
                                    "url": "https://tukaani.org/xz-backdoor/",
                                    "source": "nvd@nist.gov",
                                    "tags": ["Vendor Advisory", "Exploit"],
                                }
                            ],
                        }
                    },
                    {
                        "cve": {
                            "id": "CVE-2024-9999",
                            "sourceIdentifier": "psirt@vendor.com",
                            "published": "2024-05-10T12:00:00.000",
                            "lastModified": "2024-05-12T12:00:00.000",
                            "vulnStatus": "Modified",
                            "descriptions": [
                                {
                                    "lang": "en",
                                    "value": "Cross-site scripting issue in Example Web Admin dashboard.",
                                }
                            ],
                            "metrics": {
                                "cvssMetricV40": [
                                    {
                                        "source": "psirt@vendor.com",
                                        "type": "Secondary",
                                        "cvssData": {
                                            "version": "4.0",
                                            "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
                                            "baseScore": 5.1,
                                            "baseSeverity": "MEDIUM",
                                        },
                                    }
                                ]
                            },
                            "weaknesses": [
                                {"description": [{"lang": "en", "value": "CWE-79"}]}
                            ],
                            "configurations": [
                                {
                                    "nodes": [
                                        {
                                            "cpeMatch": [
                                                {
                                                    "vulnerable": True,
                                                    "criteria": "cpe:2.3:a:example:web_admin:*:*:*:*:*:*:*:*",
                                                    "versionEndExcluding": "3.2.0",
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ],
                            "references": [],
                        }
                    },
                ],
            },
        )
        ingest_cisa_kev_payload(
            conn,
            {
                "catalogVersion": "2026.12.01",
                "dateReleased": "2026-12-01",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-3094",
                        "vendorProject": "Tukaani",
                        "product": "XZ Utils",
                        "vulnerabilityName": "XZ Utils Embedded Malicious Code",
                        "dateAdded": "2024-04-01",
                        "shortDescription": "Backdoor in xz.",
                        "requiredAction": "Downgrade to 5.4.x.",
                        "dueDate": "2024-04-22",
                        "knownRansomwareCampaignUse": "Unknown",
                        "notes": "Monitor builds",
                    }
                ],
            },
        )
        ingest_epss_records(
            conn,
            [
                ("CVE-2024-3094", 0.94123, 0.9991, "2026-12-07"),
                ("CVE-2024-9999", 0.012, 0.25, "2026-12-07"),
            ],
        )


def test_cvss_selection_and_vector_breakdown() -> None:
    best = select_best_cvss(
        [
            CvssEntry("3.1", 8.1, "HIGH", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "cna", "Secondary"),
            CvssEntry("4.0", 9.3, "CRITICAL", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "nvd", "Primary"),
        ]
    )
    assert best["cvss_score"] == 9.3
    assert best["cvss_version"] == "4.0"
    assert best["cvss_v3_score"] == 8.1
    breakdown = parse_vector_breakdown("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert breakdown[0] == {"code": "AV", "metric": "Attack Vector", "value": "N", "label": "Network"}


def test_fts_filters_sorting_and_export(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    _seed_sample(db_path)

    with get_conn(db_path) as conn:
        # Exact CVE lookup & FTS keyword search with punctuation
        assert search_cves(conn, CveFilterParams(q="CVE-2024-3094")).total == 1
        assert search_cves(conn, CveFilterParams(q="tarballs liblzma")).total == 1
        assert search_cves(conn, CveFilterParams(q="example/web-admin:xss!")).total >= 0  # must not raise

        # Filter combinations
        kev_res = search_cves(conn, CveFilterParams(is_kev=True))
        assert kev_res.total == 1
        assert kev_res.items[0].cve_id == "CVE-2024-3094"
        assert kev_res.items[0].has_poc is True

        epss_res = search_cves(conn, CveFilterParams(min_epss=0.5))
        assert epss_res.total == 1

        cwe_res = search_cves(conn, CveFilterParams(cwe="CWE-79"))
        assert cwe_res.total == 1
        assert cwe_res.items[0].cve_id == "CVE-2024-9999"

        vendor_res = search_cves(conn, CveFilterParams(vendor="tukaani"))
        assert vendor_res.total == 1

        date_res = search_cves(
            conn, CveFilterParams(date_from="2024-03-29", date_to="2024-03-29")
        )
        assert date_res.total == 1
        assert date_res.items[0].cve_id == "CVE-2024-3094"

        conn.execute(
            "UPDATE cves SET ssvc_decision = 'Act' WHERE cve_id = 'CVE-2024-3094'"
        )
        assert search_cves(conn, CveFilterParams(ssvc="Act")).total == 1
        assert search_cves(conn, CveFilterParams(ssvc="Track")).total == 0

        # Detail view
        detail = get_cve_detail(conn, "CVE-2024-3094")
        assert detail is not None
        assert detail.kev_required_action == "Downgrade to 5.4.x."
        assert len(detail.epss_history) == 1
        assert len(detail.affected) >= 1

        # Analytics
        analytics = get_analytics(conn, CveFilterParams())
        assert analytics.kpi.total_cves == 2
        assert analytics.kpi.kev_count == 1
        assert analytics.kpi.high_epss_count == 1

        # CSV export
        ctype, csv_body = export_cves(conn, CveFilterParams(), fmt="csv")
        assert ctype == "text/csv"
        assert "CVE-2024-3094" in csv_body


def test_multi_cve_detection_and_query_separators(tmp_path: Path) -> None:
    assert extract_cve_ids("CVE-2024-3094") == ["CVE-2024-3094"]
    assert extract_cve_ids(
        "cve-2024-3094,CVE-2024-9999,cve-2024-3094"
    ) == ["CVE-2024-3094", "CVE-2024-9999"]
    assert extract_cve_ids(
        "CVE-2024-3094 CVE-2024-9999"
    ) == ["CVE-2024-3094", "CVE-2024-9999"]
    assert extract_cve_ids(
        "CVE-2024-3094CVE-2024-9999"
    ) == ["CVE-2024-3094", "CVE-2024-9999"]
    assert extract_cve_ids(
        "CVE-2026-143150, CVE-2026-132825\nCVE-2026-114938;CVE-2026-119618|CVE-2026-98432"
    ) == [
        "CVE-2026-143150",
        "CVE-2026-132825",
        "CVE-2026-114938",
        "CVE-2026-119618",
        "CVE-2026-98432",
    ]
    # Single CVE + free-text keyword must still route through FTS rather than exact ID list
    assert extract_cve_ids("CVE-2024-3094 liblzma") == []

    db_path = tmp_path / "multi.db"
    _seed_sample(db_path)

    with get_conn(db_path) as conn:
        for query in (
            "CVE-2024-3094,CVE-2024-9999",
            "CVE-2024-3094, CVE-2024-9999",
            "CVE-2024-3094 CVE-2024-9999",
            "cve-2024-3094cve-2024-9999",
            "CVE-2024-3094; CVE-2024-9999, CVE-2099-0001",
        ):
            res = search_cves(conn, CveFilterParams(q=query))
            assert res.total == 2, f"Expected 2 results for {query!r}, got {res.total}"
            assert {item.cve_id for item in res.items} == {"CVE-2024-3094", "CVE-2024-9999"}

        # Normal FTS phrase still filters as expected
        assert search_cves(conn, CveFilterParams(q="CVE-2024-3094 liblzma")).total == 1


def test_comma_vendor_preservation_and_ecosystem_facets(tmp_path: Path) -> None:
    from app.db import refresh_affected_cache
    from app.ingest.common import upsert_affected_rows
    from app.services.query import get_facets

    db_path = tmp_path / "comma_eco.db"
    init_db(db_path)
    with get_conn(db_path) as conn:
        ingest_nvd_payload(
            conn,
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2025-7777",
                            "published": "2025-07-01T00:00:00Z",
                            "lastModified": "2025-07-01T00:00:00Z",
                            "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "Comma vendor test."}],
                        }
                    },
                    {
                        "cve": {
                            "id": "CVE-2025-7778",
                            "published": "2025-07-02T00:00:00Z",
                            "lastModified": "2025-07-02T00:00:00Z",
                            "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "Ecosystem case test."}],
                        }
                    },
                ]
            },
        )
        upsert_affected_rows(
            conn,
            "CVE-2025-7777",
            [
                {
                    "source": "cna",
                    "vendor": "Red Hat, Inc.",
                    "product": ".NET Framework, .NET Core, and PowerShell Core",
                    "ecosystem": "npm",
                }
            ],
            refresh_cache=True,
        )
        upsert_affected_rows(
            conn,
            "CVE-2025-7778",
            [{"source": "cna", "vendor": "VendorTwo", "product": "PkgTwo", "ecosystem": "Npm"}],
            refresh_cache=True,
        )
        refresh_affected_cache(conn, ["CVE-2025-7777", "CVE-2025-7778"])

        res = search_cves(conn, CveFilterParams(q="CVE-2025-7777"))
        assert res.items[0].vendors == ["Red Hat, Inc."]
        assert res.items[0].products == [".NET Framework, .NET Core, and PowerShell Core"]

        fac = get_facets(conn)
        assert len([e for e in fac.ecosystems if e.name.lower() == "npm"]) == 1
        npm_bucket = next(e for e in fac.ecosystems if e.name.lower() == "npm")
        assert npm_bucket.count == 2
