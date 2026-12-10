export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE' | 'UNKNOWN'

export type SortField =
  | 'published_desc'
  | 'published_asc'
  | 'modified_desc'
  | 'patched_desc'
  | 'remediation_status_asc'
  | 'cvss_desc'
  | 'epss_desc'
  | 'kev_date_desc'

export interface CvssScoreItem {
  version: string
  score: number
  severity: string
  vector: string
  source: string
  type: string
}

export interface ExploitItem {
  source: string
  id: string
  title: string
  url: string
  verified: boolean
  published_at: string
}

export interface ReferenceItem {
  url: string
  source: string
  tags: string[]
}

export interface AffectedItem {
  source: string
  vendor: string
  product: string
  ecosystem: string
  package_name: string
  cpe_uri: string
  version_summary: string
  version_ranges: Record<string, unknown>[]
  vulnerable: boolean
}

export interface CweItem {
  cwe_id: string
  cwe_name: string
}

export interface EpssHistoryPoint {
  recorded_date: string
  epss_score: number
  epss_percentile: number
}

export interface RemediationItem {
  vendor_category: 'Red Hat' | 'OS' | 'HPE' | 'Dell' | 'Other' | string
  vendor_name: string
  advisory_type: string
  advisory_id: string
  advisory_url: string
  release_date: string | null
  product_or_component: string
  package_name: string
  fixed_version: string
  fix_state: string
  is_backport: boolean
  source: string
  summary: string
}

export interface RedhatMetaItem {
  rh_public_date: string | null
  rh_threat_severity: string
  rh_cvss3_score: number | null
  rh_cvss3_vector: string
  rh_cvss3_status: string
  rh_bugzilla_id: string
  rh_bugzilla_desc: string
  rh_statement: string
  rh_mitigation: string
  fetched_at: string
}

export interface RedhatProductEntry {
  product_or_component: string
  rhel_stream: string
  advisory_type: string
  advisory_id: string
  advisory_url: string
  release_date: string | null
  package_name: string
  fixed_version: string
  fix_state: string
  is_backport: boolean
  source: string
  data_authority: 'Red Hat Official' | 'General CVE DB' | string
  summary: string
}

export interface RedhatScopeCveItem {
  cve_id: string
  title: string
  description: string
  published_at: string | null
  modified_at: string | null
  patched_at: string | null
  cvss_score: number | null
  cvss_version: string | null
  severity: Severity
  epss_score: number | null
  is_kev: boolean
  remediation_status: string
  is_redhat_confirmed: boolean
  rh_public_date: string | null
  rh_threat_severity: string
  rh_cvss3_score: number | null
  rh_cvss3_vector: string
  rh_cvss3_status: string
  rh_bugzilla_id: string
  rh_bugzilla_desc: string
  rh_statement: string
  rh_mitigation: string
  entries: RedhatProductEntry[]
}

export interface RedhatScopeResponse {
  total: number
  page: number
  page_size: number
  total_pages: number
  confirmed_count: number
  general_db_count: number
  stream_counts: FacetBucket[]
  status_counts: FacetBucket[]
  items: RedhatScopeCveItem[]
}

export interface CveSummary {
  cve_id: string
  state: string
  source_origin: string
  assigner: string
  title: string
  description: string
  published_at: string | null
  modified_at: string | null
  vuln_status: string
  cvss_score: number | null
  cvss_version: string | null
  cvss_vector: string | null
  severity: Severity
  epss_score: number | null
  epss_percentile: number | null
  epss_date: string | null
  is_kev: boolean
  kev_date_added: string | null
  kev_due_date: string | null
  kev_ransomware: boolean
  has_poc: boolean
  poc_count: number
  has_nuclei: boolean
  has_exploitdb: boolean
  has_metasploit: boolean
  ssvc_decision: string
  ssvc_exploitation: string
  ssvc_automatable: string
  ssvc_technical_impact: string
  cwes: string[]
  vendors: string[]
  products: string[]
  patched_at: string | null
  remediation_status: string
  advisory_count: number
  advisories: string[]
  cna_country: string
  cna_org: string
}

export interface VectorBreakdownItem {
  code: string
  metric: string
  value: string
  label: string
}

export interface CveDetail extends CveSummary {
  cvss_v4_score: number | null
  cvss_v4_vector: string | null
  cvss_v4_severity: string | null
  cvss_v4_source: string | null
  cvss_v3_score: number | null
  cvss_v3_vector: string | null
  cvss_v3_severity: string | null
  cvss_v3_source: string | null
  cvss_v2_score: number | null
  cvss_v2_vector: string | null
  cvss_v2_severity: string | null
  cvss_v2_source: string | null
  all_cvss: CvssScoreItem[]
  vector_breakdown: VectorBreakdownItem[]
  kev_ransomware_raw: string
  kev_required_action: string
  kev_vulnerability_name: string
  kev_notes: string
  exploits: ExploitItem[]
  references: ReferenceItem[]
  affected: AffectedItem[]
  cwe_details: CweItem[]
  epss_history: EpssHistoryPoint[]
  ssvc_data: Record<string, string>
  remediations: RemediationItem[]
  redhat_meta?: RedhatMetaItem | null
}

export interface CveListResponse {
  total: number
  page: number
  page_size: number
  total_pages: number
  items: CveSummary[]
}

export interface KpiStats {
  total_cves: number
  critical_count: number
  high_count: number
  medium_count: number
  low_count: number
  unknown_count: number
  kev_count: number
  ransomware_kev_count: number
  high_epss_count: number
  poc_count: number
  nuclei_count: number
  published_last_7d: number
  published_last_30d: number
  patched_count: number
  backported_count: number
  advisory_count: number
  unpatched_count: number
}

export interface VolumeBucket {
  bucket: string
  critical: number
  high: number
  medium: number
  low: number
  unknown: number
  total: number
}

export interface ScatterPoint {
  cve_id: string
  cvss_score: number
  epss_score: number
  severity: Severity
  is_kev: boolean
  has_poc: boolean
  title: string
}

export interface FacetBucket {
  name: string
  count: number
}

export interface CountryMetric {
  country: string
  count: number
  critical_high_count: number
  kev_count: number
  top_orgs: string[]
}

export interface VendorCategorySummary {
  category: string
  cve_count: number
  advisory_record_count: number
  patched_with_date_count: number
  backport_count: number
  advisory_types: FacetBucket[]
}

export interface RemediationLedgerRow extends RemediationItem {
  cve_id: string
  severity: Severity
  cvss_score: number | null
  is_kev: boolean
  title: string
  cna_country: string
}

export interface RemediationOverviewResponse {
  total_remediation_cves: number
  total_advisory_records: number
  patched_with_date_cves: number
  backported_cves: number
  unpatched_cves: number
  vendor_count: number
  categories: VendorCategorySummary[]
  vendor_breakdown: FacetBucket[]
  status_breakdown: FacetBucket[]
  redhat_breakdown: FacetBucket[]
  recent_remediations: RemediationLedgerRow[]
}

export interface AnalyticsResponse {
  kpi: KpiStats
  volume_series: VolumeBucket[]
  cvss_epss_scatter: ScatterPoint[]
  top_vendors: FacetBucket[]
  top_cwes: FacetBucket[]
  geo_distribution: CountryMetric[]
  unattributed_geo_count: number
}

export interface FacetsResponse {
  vendors: FacetBucket[]
  products: FacetBucket[]
  cwes: FacetBucket[]
  ecosystems: FacetBucket[]
  countries: FacetBucket[]
  advisory_types: FacetBucket[]
  remediation_statuses: FacetBucket[]
  fix_states: FacetBucket[]
}

export interface FeedStateInfo {
  feed_name: string
  last_success_at: string | null
  cursor_value: string | null
  total_synced: number
}

export interface SyncRunInfo {
  id: number
  feed_name: string
  status: string
  started_at: string
  finished_at: string | null
  items_processed: number
  items_upserted: number
  cursor_value: string | null
  details: string
  error_message: string
}

export interface SyncStatusResponse {
  is_running: boolean
  feeds: FeedStateInfo[]
  recent_runs: SyncRunInfo[]
}

export interface WatchlistCreate {
  name: string
  vendor: string
  product: string
  cpe_prefix: string
  keyword: string
  min_cvss: number | null
  min_epss: number | null
  kev_only: boolean
  enabled: boolean
}

export interface WatchlistItem extends WatchlistCreate {
  id: number
  created_at: string
  match_count: number
  unacknowledged_count: number
}

export interface WatchlistAlertItem {
  id: number
  watchlist_id: number
  watchlist_name: string
  cve_id: string
  match_reason: string
  acknowledged: boolean
  created_at: string
  severity: Severity
  cvss_score: number | null
  epss_score: number | null
  is_kev: boolean
  title: string
}

export interface ScanFindingResult {
  id: number
  asset: string
  package_name: string
  version: string
  cve_id: string
  scanner_severity: string
  in_db: boolean
  db_severity: Severity
  cvss_score: number | null
  epss_score: number | null
  is_kev: boolean
  kev_ransomware: boolean
  has_poc: boolean
  priority_score: number
  title: string
}

export interface ScanImportSummary {
  id: number
  name: string
  format: string
  total_rows: number
  matched_cves: number
  kev_hits: number
  created_at: string
}

export interface ScanImportDetail extends ScanImportSummary {
  findings: ScanFindingResult[]
}

export interface FilterState {
  q: string
  severities: Severity[]
  kev: boolean | null
  ransomware: boolean
  hasPoc: boolean | null
  hasNuclei: boolean
  minCvss: number | null
  minEpss: number | null
  vendor: string
  product: string
  ecosystem: string
  cwe: string
  ssvc: string
  country: string
  remediationStatus: string
  advisoryType: string
  vendorCategory: string
  dateField: 'published' | 'modified' | 'patched'
  dateFrom: string
  dateTo: string
  includeRejected: boolean
  sort: SortField
  page: number
  pageSize: number
}
