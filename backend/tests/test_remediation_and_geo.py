"""Tests for vendor remediation extraction, Red Hat backport builds, geo attribution, and endpoints."""

from __future__ import annotations

from pathlib import Path

import anyio
import httpx

from app.config import Settings
from app.db import get_conn, init_db
from app.ingest.cvelist_v5 import ingest_cvelist_v5_record
from app.ingest.geo import apply_geo_attribution, normalize_country_name
from app.ingest.remediation import extract_remediations_for_cves, ingest_redhat_cve_payload
from app.main import create_app
from app.services.query import (
    CveFilterParams,
    get_analytics,
    get_cve_detail,
    get_redhat_scope,
    get_remediation_overview,
    search_cves,
)


def test_remediation_extraction_backports_and_geo(tmp_path: Path) -> None:
    db_path = tmp_path / "rem_geo.db"
    init_db(db_path)

    dell_v5 = {
        "cveMetadata": {
            "cveId": "CVE-2026-22769",
            "state": "PUBLISHED",
            "assignerShortName": "dell",
            "datePublished": "2026-02-18T00:00:00Z",
            "dateUpdated": "2026-02-26T14:44:19Z",
        },
        "containers": {
            "cna": {
                "descriptions": [
                    {
                        "lang": "en",
                        "value": "Dell RecoverPoint for Virtual Machines firmware authentication bypass.",
                    }
                ],
                "affected": [
                    {
                        "vendor": "Dell",
                        "product": "RecoverPoint for Virtual Machines",
                        "versions": [
                            {"version": "6.0", "lessThan": "6.0.3.1 HF1", "status": "affected"}
                        ],
                    }
                ],
                "references": [
                    {
                        "url": "https://www.dell.com/support/kbdoc/en-us/000426773/dsa-2026-079",
                        "tags": ["vendor-advisory"],
                    },
                    {
                        "url": "https://h20564.www2.hpe.com/portal/site/hpsc/public/kb/docDisplay?docId=emr_na-c04789415",
                        "tags": ["vendor-advisory"],
                    },
                ],
            }
        },
    }

    rh_v5 = {
        "cveMetadata": {
            "cveId": "CVE-2024-11831",
            "state": "PUBLISHED",
            "assignerShortName": "redhat",
            "datePublished": "2024-09-16T00:00:00Z",
            "dateUpdated": "2026-12-01T03:17:09Z",
        },
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": "Package serialization flaw in Red Hat Enterprise Linux."}],
                "references": [
                    {"url": "https://access.redhat.com/errata/RHBA-2025:0304"},
                    {"url": "https://usn.ubuntu.com/4186-1/"},
                ],
            }
        },
    }

    with get_conn(db_path) as conn:
        assert ingest_cvelist_v5_record(conn, dell_v5) is True
        assert ingest_cvelist_v5_record(conn, rh_v5) is True

        # Ingest live Red Hat payload structure with backported RPM/container build + release_date
        rh_payload = {
            "affected_release": [
                {
                    "product_name": "Red Hat Enterprise Linux 9",
                    "release_date": "2025-02-13T00:00:00Z",
                    "advisory": "RHSA-2025:1468",
                    "cpe": "cpe:/o:redhat:enterprise_linux:9",
                    "package": "openssl-3.0.7-28.el9_4",
                }
            ],
            "package_state": [
                {
                    "product_name": "Cryostat 3",
                    "fix_state": "Will not fix",
                    "package_name": "serialize-javascript",
                    "cpe": "cpe:/a:redhat:cryostat:3",
                },
                {
                    "product_name": "Red Hat OpenShift Container Platform 4.14",
                    "fix_state": "Will not fix",
                    "package_name": "serialize-javascript",
                    "cpe": "cpe:/a:redhat:openshift:4.14",
                },
                {
                    "product_name": "Red Hat JBoss Enterprise Application Platform 8",
                    "fix_state": "Not affected",
                    "package_name": "serialize-javascript",
                    "cpe": "cpe:/a:redhat:jboss_enterprise_application_platform:8",
                },
            ],
        }
        inserted = ingest_redhat_cve_payload(conn, "CVE-2024-11831", rh_payload)
        assert inserted == 4

        # Also test unaffected (Not Affected) & pure Affected on Oracle / Apache records
        apache_v5 = {
            "cveMetadata": {
                "cveId": "CVE-2025-55555",
                "state": "PUBLISHED",
                "assignerShortName": "apache",
                "datePublished": "2025-05-01T00:00:00Z",
            },
            "containers": {
                "cna": {
                    "descriptions": [{"lang": "en", "value": "Apache component issue."}],
                    "affected": [
                        {
                            "vendor": "Apache",
                            "product": "HTTP Server",
                            "versions": [
                                {"version": "2.4.58", "status": "affected"},
                                {"version": "2.4.59", "status": "unaffected"},
                            ],
                        },
                        {
                            "vendor": "Oracle",
                            "product": "WebLogic Server",
                            "defaultStatus": "unaffected",
                        },
                    ],
                }
            },
        }
        assert ingest_cvelist_v5_record(conn, apache_v5) is True

        extract_remediations_for_cves(conn)

        # Seed cna_directory and apply geo attribution
        conn.executemany(
            "INSERT INTO cna_directory (assigner_key, short_name, organization_name, country, source, updated_at) VALUES (?, ?, ?, ?, 'test', '2026-12-08T00:00:00Z')",
            [
                ("dell", "dell", "Dell Technologies", normalize_country_name("USA")),
                ("redhat", "redhat", "Red Hat, Inc.", normalize_country_name("USA")),
            ],
        )
        apply_geo_attribution(conn)

        detail_rh = get_cve_detail(conn, "CVE-2024-11831")
        assert detail_rh is not None
        assert detail_rh.patched_at == "2025-02-13T00:00:00Z"
        assert detail_rh.modified_at == "2026-12-01T03:17:09Z"
        assert detail_rh.remediation_status == "Backported"
        assert detail_rh.cna_country == "United States"
        assert any(r.advisory_id == "RHSA-2025:1468" and r.is_backport and r.fixed_version == "openssl-3.0.7-28.el9_4" for r in detail_rh.remediations)
        assert any(r.fix_state == "Fixed in a Different Release" for r in detail_rh.remediations)
        assert any(r.fix_state == "Not Affected" for r in detail_rh.remediations)
        assert any(r.advisory_type == "Ubuntu USN" and r.vendor_category == "OS" for r in detail_rh.remediations)

        # Search by advisory ID, vendor category, and granular statuses across all vendors
        assert search_cves(conn, CveFilterParams(q="RHSA-2025:1468")).total == 1
        assert search_cves(conn, CveFilterParams(vendor_category="Dell")).total == 1
        assert search_cves(conn, CveFilterParams(vendor_category="HPE")).total == 1
        assert search_cves(conn, CveFilterParams(advisory_type="RHBA")).total == 1
        assert search_cves(conn, CveFilterParams(remediation_status="Fixed in a Different Release")).total == 1
        assert search_cves(conn, CveFilterParams(remediation_status="Not Affected")).total >= 2
        assert search_cves(conn, CveFilterParams(remediation_status="Affected")).total >= 1

        ov = get_remediation_overview(conn)
        assert ov.total_remediation_cves == 3
        assert ov.backported_cves >= 1
        assert ov.vendor_count >= 5
        assert any(v.name == "Oracle" for v in ov.vendor_breakdown)
        assert any(v.name == "Apache" for v in ov.vendor_breakdown)
        assert any(s.name == "Not Affected" for s in ov.status_breakdown)
        assert any(s.name == "Fixed in a Different Release" for s in ov.status_breakdown)
        cat_map = {c.category: c for c in ov.categories}
        assert cat_map["Red Hat"].cve_count == 1
        assert cat_map["Dell"].cve_count == 1
        assert cat_map["HPE"].cve_count == 1
        assert cat_map["OS"].cve_count == 1

    app = create_app(Settings(db_path=db_path, enable_on_demand_hydration=False))

    async def _run() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_ov = await client.get(
                "/api/remediations/overview",
                params={"vendor": "Oracle", "fix_state": "Not Affected", "sort": "status_asc"},
            )
            assert r_ov.status_code == 200
            assert len(r_ov.json()["recent_remediations"]) == 1

            r_list = await client.get("/api/cves", params={"advisory_type": "Dell DSA", "sort": "remediation_status_asc"})
            assert r_list.status_code == 200
            assert r_list.json()["total"] == 1
            assert r_list.json()["items"][0]["cve_id"] == "CVE-2026-22769"

            r_rh = await client.get(
                "/api/redhat/scope",
                params={"rhel_versions": "9", "confirmed_only": "true"},
            )
            assert r_rh.status_code == 200
            rh_json = r_rh.json()
            assert rh_json["total"] >= 1
            assert rh_json["items"][0]["is_redhat_confirmed"] is True

    anyio.run(_run)


def test_redhat_scope_and_authoritative_metadata(tmp_path: Path) -> None:
    db_path = tmp_path / "rh_scope.db"
    init_db(db_path)

    log4j_v5 = {
        "cveMetadata": {
            "cveId": "CVE-2021-44228",
            "state": "PUBLISHED",
            "assignerShortName": "apache",
            "datePublished": "2021-12-10T10:15:00Z",
            "dateUpdated": "2024-10-01T00:00:00Z",
        },
        "containers": {
            "cna": {
                "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI RCE."}],
                "metrics": [
                    {
                        "cvssV3_1": {
                            "version": "3.1",
                            "baseScore": 10.0,
                            "baseSeverity": "CRITICAL",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        }
                    }
                ],
                "cpeApplicability": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:o:redhat:enterprise_linux:10.0:*:*:*:*:*:*:*",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        },
    }

    with get_conn(db_path) as conn:
        assert ingest_cvelist_v5_record(conn, log4j_v5) is True
        extract_remediations_for_cves(conn)

        # General DB record before Red Hat API sync shows RHEL 10 CPE cleanly as General CVE DB
        before = get_redhat_scope(conn, rhel_versions=["10"])
        assert before.total == 1
        assert before.items[0].is_redhat_confirmed is False
        assert before.items[0].entries[0].data_authority == "General CVE DB"
        assert before.items[0].entries[0].product_or_component == "Red Hat Enterprise Linux 10"

        # Now ingest official Red Hat Security Data payload (distinct CVSS 9.8 + RHEL 8/9 statements)
        ingest_redhat_cve_payload(
            conn,
            "CVE-2021-44228",
            {
                "threat_severity": "Critical",
                "public_date": "2021-12-10T02:01:00Z",
                "cvss3": {
                    "cvss3_base_score": "9.8",
                    "cvss3_scoring_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "status": "verified",
                },
                "bugzilla": {"id": "2030932", "description": "log4j-core: RCE"},
                "statement": "Red Hat Enterprise Linux 8 ships parfait log4j12 only; Log4j2 core is not included.",
                "mitigation": {"value": "Set LOG4J_FORMAT_MSG_NO_LOOKUPS=true on Log4j >= 2.10."},
                "affected_release": {
                    "product_name": "Red Hat OpenShift Container Platform 4.9",
                    "release_date": "2021-12-13T00:00:00Z",
                    "advisory": "RHSA-2021:5109",
                    "package": "openshift4/ose-logging-fluentd:v4.9.0-20211212",
                },
                "package_state": [
                    {
                        "product_name": "Red Hat Enterprise Linux 8",
                        "fix_state": "Not affected",
                        "package_name": "parfait:0.5/log4j12",
                    },
                    {
                        "product_name": "Red Hat Enterprise Linux 9",
                        "fix_state": "Not affected",
                        "package_name": "log4j",
                    },
                ],
            },
        )

        detail = get_cve_detail(conn, "CVE-2021-44228")
        assert detail is not None
        assert detail.cvss_score == 10.0  # General NVD/CNA score preserved
        assert detail.redhat_meta is not None
        assert detail.redhat_meta.rh_cvss3_score == 9.8  # Official Red Hat score distinct
        assert detail.redhat_meta.rh_threat_severity == "Critical"
        assert "parfait" in detail.redhat_meta.rh_statement

        scoped_rhel8 = get_redhat_scope(conn, rhel_versions=["8"], q="CVE-2021-44228")
        assert scoped_rhel8.total == 1
        assert scoped_rhel8.items[0].is_redhat_confirmed is True
        # status_counts must only count RHEL 8 statuses (Not Affected), not OpenShift's Backported
        assert {s.name for s in scoped_rhel8.status_counts} == {"Not Affected"}
        assert any(
            e.rhel_stream == "RHEL 8" and e.fix_state == "Not Affected" and e.data_authority == "Red Hat Official"
            for e in scoped_rhel8.items[0].entries
        )

        scoped_ocp = get_redhat_scope(conn, rhel_versions=["openshift"], fix_state="Backported")
        assert scoped_ocp.total == 1
        assert scoped_ocp.items[0].entries[0].advisory_id == "RHSA-2021:5109"

        # Generic Red Hat reference advisories must not pollute the OpenShift stream
        generic_rh_v5 = {
            "cveMetadata": {
                "cveId": "CVE-2026-22222",
                "state": "PUBLISHED",
                "assignerShortName": "redhat",
                "datePublished": "2026-03-01T00:00:00Z",
            },
            "containers": {
                "cna": {
                    "descriptions": [{"lang": "en", "value": "Generic Red Hat advisory reference."}],
                    "references": [{"url": "https://access.redhat.com/errata/RHSA-2026:9999"}],
                }
            },
        }
        assert ingest_cvelist_v5_record(conn, generic_rh_v5) is True
        ocp_after = get_redhat_scope(conn, rhel_versions=["openshift"])
        assert all(it.cve_id != "CVE-2026-22222" for it in ocp_after.items)


def test_vendor_category_boundaries_and_remediation_multi_cve(tmp_path: Path) -> None:
    from app.ingest.remediation import _vendor_category_for

    # Word-boundary classification must not misclassify unrelated words (e.g. memcached vs emc)
    assert _vendor_category_for("memcached", "app") == "Other"
    assert _vendor_category_for("modelle", "app") == "Other"
    assert _vendor_category_for("Dell") == "Dell"
    assert _vendor_category_for("HPE") == "HPE"
    assert _vendor_category_for("Red Hat") == "Red Hat"

    db_path = tmp_path / "multi_rem.db"
    init_db(db_path)
    with get_conn(db_path) as conn:
        for cid, vname in (("CVE-2026-10001", "Dell"), ("CVE-2026-10002", "Oracle")):
            ingest_cvelist_v5_record(
                conn,
                {
                    "cveMetadata": {"cveId": cid, "state": "PUBLISHED", "datePublished": "2026-01-10T00:00:00Z"},
                    "containers": {
                        "cna": {
                            "descriptions": [{"lang": "en", "value": f"Issue in {vname}."}],
                            "affected": [
                                {
                                    "vendor": vname,
                                    "product": "Server",
                                    "versions": [{"version": "1.0", "lessThan": "1.1", "status": "affected"}],
                                }
                            ],
                        }
                    },
                },
            )
        ov_multi = get_remediation_overview(conn, q="CVE-2026-10001, CVE-2026-10002")
        assert {r.cve_id for r in ov_multi.recent_remediations} == {"CVE-2026-10001", "CVE-2026-10002"}
        ov_concat = get_remediation_overview(conn, q="CVE-2026-10001CVE-2026-10002")
        assert {r.cve_id for r in ov_concat.recent_remediations} == {"CVE-2026-10001", "CVE-2026-10002"}


def test_vendor_and_remediation_search_coverage(tmp_path: Path) -> None:
    from app.services.query import get_facets

    db_path = tmp_path / "vendor_search.db"
    init_db(db_path)
    with get_conn(db_path) as conn:
        # CVE whose description mentions neither HPE nor Broadcom / VMware directly,
        # but whose remediation advisories carry vendor attribution.
        ingest_cvelist_v5_record(
            conn,
            {
                "cveMetadata": {"cveId": "CVE-2026-30001", "state": "PUBLISHED", "datePublished": "2026-03-01T00:00:00Z"},
                "containers": {
                    "cna": {
                        "descriptions": [{"lang": "en", "value": "Authentication bypass in Integrated Lights-Out firmware."}],
                        "affected": [{"vendor": "Hewlett Packard (HP)", "product": "iLO 5", "versions": [{"version": "2.90", "status": "affected"}]}],
                        "references": [{"url": "https://support.hpe.com/hpesc/public/docDisplay?docId=emr_na-hpesbhf04999", "tags": ["vendor-advisory"]}],
                    }
                },
            },
        )
        ingest_cvelist_v5_record(
            conn,
            {
                "cveMetadata": {"cveId": "CVE-2026-30002", "state": "PUBLISHED", "datePublished": "2026-03-02T00:00:00Z"},
                "containers": {
                    "cna": {
                        "descriptions": [{"lang": "en", "value": "Privilege escalation in hypervisor appliance."}],
                        "affected": [{"vendor": "Broadcom", "product": "ESXi", "versions": [{"version": "8.0", "status": "affected"}]}],
                        "references": [{"url": "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/VMware-VMSA-2026-0001", "tags": ["vendor-advisory"]}],
                    }
                },
            },
        )
        extract_remediations_for_cves(conn)

        # Free-text search finds remediation vendor_category ('HPE') and remediation vendor_name ('Broadcom / VMware')
        hpe_q = search_cves(conn, CveFilterParams(q="hpe"))
        assert "CVE-2026-30001" in {it.cve_id for it in hpe_q.items}

        # Cross-field multi-word search (vendor_category in remediations + product in description/affected)
        hpe_ilo = search_cves(conn, CveFilterParams(q="hpe ilo"))
        assert {it.cve_id for it in hpe_ilo.items} == {"CVE-2026-30001"}

        vmw_q = search_cves(conn, CveFilterParams(q="vmware"))
        assert "CVE-2026-30002" in {it.cve_id for it in vmw_q.items}

        # Vendor filter matches both cve_affected and cve_remediations vendor names/categories
        assert "CVE-2026-30001" in {it.cve_id for it in search_cves(conn, CveFilterParams(vendor="HPE")).items}
        assert "CVE-2026-30002" in {it.cve_id for it in search_cves(conn, CveFilterParams(vendor="Broadcom / VMware")).items}

        # Remediation hub search matches vendor_category and multi-word queries
        ov_hpe = get_remediation_overview(conn, q="hpe ilo")
        assert any(r.cve_id == "CVE-2026-30001" for r in ov_hpe.recent_remediations)

        fac = get_facets(conn)
        assert any("hpe" in v.name for v in fac.vendors)
        assert any("broadcom" in v.name for v in fac.vendors)
