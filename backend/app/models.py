"""ZeroPulse Pydantic API schemas ensuring strict contracts between FastAPI and clients.

Author: @x4bhi (https://github.com/x4bhi)
Copyright (c) 2026 x4bhi.
"""

from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator


SeverityLiteral = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]
SortField = Literal[
    "published_desc",
    "published_asc",
    "modified_desc",
    "patched_desc",
    "remediation_status_asc",
    "cvss_desc",
    "epss_desc",
    "kev_date_desc",
]


class CvssScoreItem(BaseModel):
    version: str
    score: float
    severity: str
    vector: str
    source: str
    type: str = "Secondary"


class ExploitItem(BaseModel):
    source: str
    id: str = ""
    title: str = ""
    url: str = ""
    verified: bool = False
    published_at: str = ""


class ReferenceItem(BaseModel):
    url: str
    source: str = ""
    tags: list[str] = Field(default_factory=list)


class AffectedItem(BaseModel):
    source: str
    vendor: str = ""
    product: str = ""
    ecosystem: str = ""
    package_name: str = ""
    cpe_uri: str = ""
    version_summary: str = ""
    version_ranges: list[dict[str, Any]] = Field(default_factory=list)
    vulnerable: bool = True


class CweItem(BaseModel):
    cwe_id: str
    cwe_name: str = ""


class EpssHistoryPoint(BaseModel):
    recorded_date: str
    epss_score: float
    epss_percentile: float


class RemediationItem(BaseModel):
    vendor_category: str
    vendor_name: str = ""
    advisory_type: str = ""
    advisory_id: str = ""
    advisory_url: str = ""
    release_date: str | None = None
    product_or_component: str = ""
    package_name: str = ""
    fixed_version: str = ""
    fix_state: str = ""
    is_backport: bool = False
    source: str = ""
    summary: str = ""


class RedhatMetaItem(BaseModel):
    rh_public_date: str | None = None
    rh_threat_severity: str = ""
    rh_cvss3_score: float | None = None
    rh_cvss3_vector: str = ""
    rh_cvss3_status: str = ""
    rh_bugzilla_id: str = ""
    rh_bugzilla_desc: str = ""
    rh_statement: str = ""
    rh_mitigation: str = ""
    fetched_at: str = ""


class CveSummary(BaseModel):
    cve_id: str
    state: str
    source_origin: str
    assigner: str = ""
    title: str = ""
    description: str = ""
    published_at: str | None = None
    modified_at: str | None = None
    vuln_status: str = ""
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    severity: str = "UNKNOWN"
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: str | None = None
    is_kev: bool = False
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    kev_ransomware: bool = False
    has_poc: bool = False
    poc_count: int = 0
    has_nuclei: bool = False
    has_exploitdb: bool = False
    has_metasploit: bool = False
    ssvc_decision: str = ""
    ssvc_exploitation: str = ""
    ssvc_automatable: str = ""
    ssvc_technical_impact: str = ""
    cwes: list[str] = Field(default_factory=list)
    vendors: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    patched_at: str | None = None
    remediation_status: str = ""
    advisory_count: int = 0
    advisories: list[str] = Field(default_factory=list)
    cna_country: str = ""
    cna_org: str = ""


class CveDetail(CveSummary):
    cvss_v4_score: float | None = None
    cvss_v4_vector: str | None = None
    cvss_v4_severity: str | None = None
    cvss_v4_source: str | None = None
    cvss_v3_score: float | None = None
    cvss_v3_vector: str | None = None
    cvss_v3_severity: str | None = None
    cvss_v3_source: str | None = None
    cvss_v2_score: float | None = None
    cvss_v2_vector: str | None = None
    cvss_v2_severity: str | None = None
    cvss_v2_source: str | None = None
    all_cvss: list[CvssScoreItem] = Field(default_factory=list)
    vector_breakdown: list[dict[str, str]] = Field(default_factory=list)
    kev_ransomware_raw: str = ""
    kev_required_action: str = ""
    kev_vulnerability_name: str = ""
    kev_notes: str = ""
    exploits: list[ExploitItem] = Field(default_factory=list)
    references: list[ReferenceItem] = Field(default_factory=list)
    affected: list[AffectedItem] = Field(default_factory=list)
    cwe_details: list[CweItem] = Field(default_factory=list)
    epss_history: list[EpssHistoryPoint] = Field(default_factory=list)
    ssvc_data: dict[str, Any] = Field(default_factory=dict)
    remediations: list[RemediationItem] = Field(default_factory=list)
    redhat_meta: RedhatMetaItem | None = None


class CveListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    total_pages: int
    items: list[CveSummary]


class KpiStats(BaseModel):
    total_cves: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    unknown_count: int
    kev_count: int
    ransomware_kev_count: int
    high_epss_count: int
    poc_count: int
    nuclei_count: int
    published_last_7d: int
    published_last_30d: int
    patched_count: int = 0
    backported_count: int = 0
    advisory_count: int = 0
    unpatched_count: int = 0


class VolumeBucket(BaseModel):
    bucket: str
    critical: int
    high: int
    medium: int
    low: int
    unknown: int
    total: int


class ScatterPoint(BaseModel):
    cve_id: str
    cvss_score: float
    epss_score: float
    severity: str
    is_kev: bool
    has_poc: bool
    title: str = ""


class FacetBucket(BaseModel):
    name: str
    count: int


class CountryMetric(BaseModel):
    country: str
    count: int
    critical_high_count: int = 0
    kev_count: int = 0
    top_orgs: list[str] = Field(default_factory=list)


class VendorCategorySummary(BaseModel):
    category: str
    cve_count: int
    advisory_record_count: int
    patched_with_date_count: int
    backport_count: int
    advisory_types: list[FacetBucket] = Field(default_factory=list)


class RemediationLedgerRow(RemediationItem):
    cve_id: str
    severity: str = "UNKNOWN"
    cvss_score: float | None = None
    is_kev: bool = False
    title: str = ""
    cna_country: str = ""


class RemediationOverviewResponse(BaseModel):
    total_remediation_cves: int
    total_advisory_records: int
    patched_with_date_cves: int
    backported_cves: int
    unpatched_cves: int
    vendor_count: int = 0
    categories: list[VendorCategorySummary] = Field(default_factory=list)
    vendor_breakdown: list[FacetBucket] = Field(default_factory=list)
    status_breakdown: list[FacetBucket] = Field(default_factory=list)
    redhat_breakdown: list[FacetBucket] = Field(default_factory=list)
    recent_remediations: list[RemediationLedgerRow] = Field(default_factory=list)


class RedhatProductEntry(BaseModel):
    product_or_component: str
    rhel_stream: str = ""
    advisory_type: str = ""
    advisory_id: str = ""
    advisory_url: str = ""
    release_date: str | None = None
    package_name: str = ""
    fixed_version: str = ""
    fix_state: str = ""
    is_backport: bool = False
    source: str = ""
    data_authority: str = "General CVE DB"
    summary: str = ""


class RedhatScopeCveItem(BaseModel):
    cve_id: str
    title: str = ""
    description: str = ""
    published_at: str | None = None
    modified_at: str | None = None
    patched_at: str | None = None
    cvss_score: float | None = None
    cvss_version: str | None = None
    severity: str = "UNKNOWN"
    epss_score: float | None = None
    is_kev: bool = False
    remediation_status: str = ""
    is_redhat_confirmed: bool = False
    rh_public_date: str | None = None
    rh_threat_severity: str = ""
    rh_cvss3_score: float | None = None
    rh_cvss3_vector: str = ""
    rh_cvss3_status: str = ""
    rh_bugzilla_id: str = ""
    rh_bugzilla_desc: str = ""
    rh_statement: str = ""
    rh_mitigation: str = ""
    entries: list[RedhatProductEntry] = Field(default_factory=list)


class RedhatScopeResponse(BaseModel):
    total: int
    page: int
    page_size: int
    total_pages: int
    confirmed_count: int = 0
    general_db_count: int = 0
    stream_counts: list[FacetBucket] = Field(default_factory=list)
    status_counts: list[FacetBucket] = Field(default_factory=list)
    items: list[RedhatScopeCveItem] = Field(default_factory=list)


class AnalyticsResponse(BaseModel):
    kpi: KpiStats
    volume_series: list[VolumeBucket]
    cvss_epss_scatter: list[ScatterPoint]
    top_vendors: list[FacetBucket]
    top_cwes: list[FacetBucket]
    geo_distribution: list[CountryMetric] = Field(default_factory=list)
    unattributed_geo_count: int = 0


class FacetsResponse(BaseModel):
    vendors: list[FacetBucket]
    products: list[FacetBucket]
    cwes: list[FacetBucket]
    ecosystems: list[FacetBucket]
    countries: list[FacetBucket] = Field(default_factory=list)
    advisory_types: list[FacetBucket] = Field(default_factory=list)
    remediation_statuses: list[FacetBucket] = Field(default_factory=list)
    fix_states: list[FacetBucket] = Field(default_factory=list)


class SyncTriggerRequest(BaseModel):
    feeds: list[
        Literal[
            "cisa_kev",
            "first_epss",
            "nvd",
            "cvelist_v5",
            "exploits",
            "osv",
            "hydrate_db",
            "redhat",
            "geo_cna",
        ]
    ] = Field(default_factory=lambda: ["cvelist_v5", "nvd", "cisa_kev", "first_epss"])
    nvd_days: int = Field(default=14, ge=1, le=120)
    nvd_max_pages: int = Field(default=10, ge=1, le=50)
    cvelist_limit: int = Field(default=300, ge=1, le=2000)
    osv_limit: int = Field(default=50, ge=1, le=500)


class SyncRunInfo(BaseModel):
    id: int
    feed_name: str
    status: str
    started_at: str
    finished_at: str | None = None
    items_processed: int
    items_upserted: int
    cursor_value: str | None = None
    details: str = ""
    error_message: str = ""


class SyncStatusResponse(BaseModel):
    is_running: bool
    feeds: list[dict[str, Any]]
    recent_runs: list[SyncRunInfo]


class WatchlistCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    vendor: str = ""
    product: str = ""
    cpe_prefix: str = ""
    keyword: str = ""
    min_cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    min_epss: float | None = Field(default=None, ge=0.0, le=1.0)
    kev_only: bool = False
    enabled: bool = True

    @field_validator("name", mode="before")
    @classmethod
    def _strip_name(cls, v: Any) -> Any:
        return v.strip() if isinstance(v, str) else v


class WatchlistItem(WatchlistCreate):
    id: int
    created_at: str
    match_count: int = 0
    unacknowledged_count: int = 0


class WatchlistAlertItem(BaseModel):
    id: int
    watchlist_id: int
    watchlist_name: str
    cve_id: str
    match_reason: str
    acknowledged: bool
    created_at: str
    severity: str = "UNKNOWN"
    cvss_score: float | None = None
    epss_score: float | None = None
    is_kev: bool = False
    title: str = ""


class ScanImportRequest(BaseModel):
    name: str = Field(default="Scanner Import", min_length=1, max_length=120)
    format: Literal["auto", "csv", "json", "sarif"] = "auto"
    content: str = Field(min_length=1)

    @field_validator("name", "content", mode="before")
    @classmethod
    def _strip_text(cls, v: Any) -> Any:
        return v.strip() if isinstance(v, str) else v


class ScanFindingResult(BaseModel):
    id: int
    asset: str
    package_name: str
    version: str
    cve_id: str
    scanner_severity: str
    in_db: bool
    db_severity: str = "UNKNOWN"
    cvss_score: float | None = None
    epss_score: float | None = None
    is_kev: bool = False
    kev_ransomware: bool = False
    has_poc: bool = False
    priority_score: float = 0.0
    title: str = ""


class ScanImportSummary(BaseModel):
    id: int
    name: str
    format: str
    total_rows: int
    matched_cves: int
    kev_hits: int
    created_at: str


class ScanImportDetail(ScanImportSummary):
    findings: list[ScanFindingResult]
