"""Tests for all 6 upstream CVE feed parsers and non-destructive merge rules."""

from __future__ import annotations

from pathlib import Path

from app.db import get_conn, init_db
from app.ingest.cisa_kev import ingest_cisa_kev_payload
from app.ingest.cvelist_v5 import cve_id_to_cvelist_raw_url, ingest_cvelist_v5_record
from app.ingest.exploits import ingest_exploitdb_csv, ingest_nuclei_cves_text
from app.ingest.first_epss import ingest_epss_records, parse_epss_csv_bytes
from app.ingest.osv import ingest_osv_vuln
from app.services.query import get_cve_detail


def test_cvelist_v5_and_non_destructive_merge(tmp_path: Path) -> None:
    db_path = tmp_path / "ingest.db"
    init_db(db_path)

    assert (
        cve_id_to_cvelist_raw_url("CVE-2024-12345", "https://raw.githubusercontent.com/CVEProject/cvelistV5/main")
        == "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/12xxx/CVE-2024-12345.json"
    )

    sample_v5 = {
        "cveMetadata": {
            "cveId": "CVE-2025-1001",
            "state": "PUBLISHED",
            "assignerShortName": "github_m",
            "datePublished": "2025-02-01T10:00:00Z",
            "dateUpdated": "2025-02-02T12:00:00Z",
        },
        "containers": {
            "cna": {
                "title": "Remote Code Execution in SamplePkg",
                "descriptions": [{"lang": "en", "value": "SamplePkg allows RCE via unsafe eval."}],
                "affected": [
                    {
                        "vendor": "acme",
                        "product": "samplepkg",
                        "packageName": "samplepkg",
                        "collectionURL": "https://registry.npmjs.org",
                        "versions": [{"status": "affected", "version": "1.0.0", "lessThan": "1.2.4"}],
                    }
                ],
                "metrics": [
                    {
                        "cvssV3_1": {
                            "version": "3.1",
                            "baseScore": 9.8,
                            "baseSeverity": "CRITICAL",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    }
                ],
                "problemTypes": [
                    {"descriptions": [{"cweId": "CWE-94", "description": "Code Injection"}]}
                ],
                "cpeApplicability": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:acme:samplepkg:1.1.0:*:*:*:*:*:*:*",
                                    }
                                ]
                            }
                        ]
                    }
                ],
                "references": [{"url": "https://github.com/advisories/GHSA-1111-2222-3333"}],
            },
            "adp": [
                {
                    "title": "CISA ADP Vulnrichment",
                    "providerMetadata": {"shortName": "CISA-ADP"},
                    "metrics": [
                        {
                            "other": {
                                "type": "ssvc",
                                "content": {
                                    "version": "2.0.3",
                                    "role": "CISA Coordinator",
                                    "options": [
                                        {"Exploitation": "active"},
                                        {"Automatable": "yes"},
                                        {"Technical Impact": "total"},
                                    ],
                                },
                            }
                        }
                    ],
                }
            ],
        },
    }

    with get_conn(db_path) as conn:
        assert ingest_cvelist_v5_record(conn, sample_v5) is True
        # KEV arrives later — must preserve CVSS 9.8 and description while setting KEV fields
        ingest_cisa_kev_payload(
            conn,
            {
                "catalogVersion": "2025.02.03",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2025-1001",
                        "vendorProject": "Acme",
                        "product": "SamplePkg",
                        "vulnerabilityName": "Acme SamplePkg RCE",
                        "dateAdded": "2025-02-03",
                        "shortDescription": "Short KEV desc",
                        "requiredAction": "Upgrade to 1.2.4",
                        "dueDate": "2025-02-24",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ],
            },
        )
        # EPSS CSV parser
        epss_rows = parse_epss_csv_bytes(
            "#model_version:v2025.03.14,score_date:2025-02-04T00:00:00+0000\n"
            "cve,epss,percentile\n"
            "CVE-2025-1001,0.88100,0.99500\n"
        )
        assert len(epss_rows) == 1
        ingest_epss_records(conn, epss_rows)

        # OSV enrichment (package + GIT repo fallback)
        added = ingest_osv_vuln(
            conn,
            "CVE-2025-1001",
            {
                "affected": [
                    {
                        "package": {"ecosystem": "npm", "name": "samplepkg"},
                        "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.4"}]}],
                    },
                    {
                        "ranges": [
                            {
                                "type": "GIT",
                                "repo": "https://github.com/acme/samplepkg",
                                "events": [{"introduced": "0"}, {"fixed": "abc123"}],
                            }
                        ]
                    },
                ],
                "references": [{"type": "ADVISORY", "url": "https://osv.dev/vulnerability/GHSA-1111-2222-3333"}],
            },
        )
        assert added == 2

        # Exploit-DB + Nuclei PoCs
        _, edb_matched = ingest_exploitdb_csv(
            conn,
            "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes\n"
            '51999,exploits/multiple/webapps/51999.py,"SamplePkg RCE PoC",2025-02-03,tester,webapps,multiple,0,2025-02-03,2025-02-03,1,"CVE-2025-1001"\n',
        )
        assert edb_matched == 1

        _, nuc_matched = ingest_nuclei_cves_text(
            conn,
            '{"ID":"CVE-2025-1001","Info":{"Name":"SamplePkg RCE Check","Severity":"critical"},"file_path":"http/cves/2025/CVE-2025-1001.yaml"}\n',
        )
        assert nuc_matched == 1

        detail = get_cve_detail(conn, "CVE-2025-1001")
        assert detail is not None
        assert detail.cvss_score == 9.8
        assert detail.is_kev is True
        assert detail.kev_ransomware is True
        assert detail.epss_score == 0.881
        assert detail.has_poc is True
        assert detail.has_exploitdb is True
        assert detail.has_nuclei is True
        assert detail.poc_count == 2
        assert detail.ssvc_decision == "Act"
        assert detail.ssvc_exploitation == "active"
        assert any(a.cpe_uri.startswith("cpe:2.3:a:acme:samplepkg:1.1.0") for a in detail.affected)
        assert any(a.ecosystem == "GIT" and a.package_name == "acme/samplepkg" for a in detail.affected)
        assert any(a.ecosystem == "npm" and "< 1.2.4" in a.version_summary for a in detail.affected)
