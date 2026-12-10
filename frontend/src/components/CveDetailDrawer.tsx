import { useEffect, useMemo, useState } from 'react'
import {
  BellPlus,
  Bug,
  CalendarCheck2,
  Check,
  ClipboardCheck,
  Copy,
  ExternalLink,
  Flame,
  GitBranch,
  RefreshCw,
  ServerCog,
  Shield,
  ShieldCheck,
  Skull,
  X,
} from 'lucide-react'
import { Chip } from '@/components/boardui/base/badges/chip'
import { Button } from '@/components/boardui/base/buttons/button'
import { CloseButton } from '@/components/boardui/base/buttons/close-button'
import { Drawer, DrawerBody } from '@/components/boardui/base/drawer/drawer'
import { useThemeMode } from '@/components/boardui/application/theme/theme-toggle'
import { cx } from '@/utils/cx'
import type { CveDetail } from '../types/cve'
import { api } from '../api/client'
import { formatEpss, formatShortDate, safeExternalUrl, severityBadgeClass } from '../utils/format'
import { EChartBox } from './EChartBox'
import { InfoTip } from './InfoTip'

interface CveDetailDrawerProps {
  detail: CveDetail | null
  loading: boolean
  onClose: () => void
  onWatchAdded: () => void
  onDetailUpdated: (updated: CveDetail) => void
}

export function CveDetailDrawer({
  detail,
  loading,
  onClose,
  onWatchAdded,
  onDetailUpdated,
}: CveDetailDrawerProps) {
  const theme = useThemeMode()
  const isDark = theme === 'dark'

  const [copied, setCopied] = useState(false)
  const [auditCopied, setAuditCopied] = useState(false)
  const [watchSaving, setWatchSaving] = useState(false)
  const [watchSaved, setWatchSaved] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [syncingRh, setSyncingRh] = useState(false)
  const [drawerError, setDrawerError] = useState('')

  useEffect(() => {
    setDrawerError('')
  }, [detail?.cve_id])

  const epssChartOption = useMemo(() => {
    const pts = detail?.epss_history ?? []
    return {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'axis',
        backgroundColor: isDark ? '#1f1f1f' : '#ffffff',
        borderColor: isDark ? '#515151' : '#e2e8f0',
        textStyle: { color: isDark ? '#f5f4ef' : '#0a0a0a', fontSize: 12 },
      },
      grid: { left: 42, right: 12, top: 14, bottom: 24 },
      xAxis: {
        type: 'category',
        data: pts.map((p) => p.recorded_date),
        axisLabel: { color: isDark ? '#cbd5e1' : '#525252', fontSize: 11.5 },
      },
      yAxis: {
        type: 'value',
        min: 0,
        max: 100,
        axisLabel: { color: isDark ? '#cbd5e1' : '#525252', fontSize: 11.5, formatter: '{value}%' },
        splitLine: { lineStyle: { color: isDark ? 'rgba(255,255,255,0.06)' : 'rgba(15,23,42,0.08)', type: 'dashed' } },
      },
      series: [
        {
          name: 'EPSS %',
          type: 'line',
          smooth: true,
          symbolSize: 6,
          lineStyle: { color: isDark ? '#22d3ee' : '#0891b2', width: 2 },
          itemStyle: { color: isDark ? '#22d3ee' : '#0891b2' },
          areaStyle: { color: isDark ? 'rgba(34, 211, 238, 0.16)' : 'rgba(8, 145, 178, 0.14)' },
          data: pts.map((p) => Number((p.epss_score * 100).toFixed(2))),
        },
      ],
    }
  }, [detail, isDark])

  const isOpen = Boolean(detail || loading)

  const copyId = async () => {
    if (!detail) return
    try {
      await navigator.clipboard.writeText(detail.cve_id)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      setDrawerError('Clipboard copy was blocked by browser permissions.')
    }
  }

  const handleQuickWatch = async () => {
    if (!detail) return
    const firstVendor = detail.vendors[0] || ''
    const firstProduct = detail.products[0] || ''
    setDrawerError('')
    setWatchSaving(true)
    try {
      await api.createWatchlist({
        name: firstProduct ? `${firstVendor ? `${firstVendor} / ` : ''}${firstProduct}` : detail.cve_id,
        vendor: firstVendor,
        product: firstProduct,
        cpe_prefix: '',
        keyword: firstProduct ? '' : detail.cve_id,
        min_cvss: null,
        min_epss: null,
        kev_only: false,
        enabled: true,
      })
      setWatchSaved(true)
      onWatchAdded()
      setTimeout(() => setWatchSaved(false), 2500)
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : 'Failed to create watchlist rule')
    } finally {
      setWatchSaving(false)
    }
  }

  return (
    <Drawer
      isOpen={isOpen}
      onOpenChange={(next) => {
        if (!next) onClose()
      }}
      placement="end"
      size="xl"
      aria-label="CVE vulnerability details"
      className="gap-0 overflow-hidden rounded-2xl border-border-button-default bg-background-primary-default py-0 shadow-waitlist"
    >
      <div className="flex flex-col gap-3 border-b border-separator-border bg-background-secondary-default px-4 py-4 sm:px-6 lg:flex-row lg:items-start lg:justify-between">
        <div className="flex min-w-0 flex-1 items-start justify-between gap-2">
          {detail ? (
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2 sm:gap-2.5">
              <h2 id="drawer-cve-title" className="whitespace-nowrap font-mono text-title-3-bold text-text-primary">
                {detail.cve_id}
              </h2>
              <Button variant="secondary" size="xs" onClick={copyId} className="h-7 rounded-lg px-2.5">
                <span className="inline-flex items-center gap-1">
                  {copied ? (
                    <Check aria-hidden="true" className="size-3 text-status-emerald-ink" />
                  ) : (
                    <Copy aria-hidden="true" className="size-3" />
                  )}
                  {copied ? 'Copied' : 'Copy'}
                </span>
              </Button>
              <span
                className={cx(
                  'whitespace-nowrap rounded-full border px-2.5 py-0.5 font-mono text-caption-1-semibold',
                  severityBadgeClass(detail.severity),
                )}
              >
                {detail.cvss_score !== null ? detail.cvss_score.toFixed(1) : '—'} · {detail.severity}
              </span>
              {detail.is_kev && (
                <Chip variant="caption" color="orange" className="gap-1 rounded-full px-2.5 py-0.5 font-mono font-semibold">
                  <Flame className="size-3 shrink-0" /> CISA KEV
                </Chip>
              )}
              {detail.kev_ransomware && (
                <Chip variant="caption" color="rose" className="gap-1 rounded-full px-2.5 py-0.5 font-mono font-semibold">
                  <Skull className="size-3 shrink-0" /> Ransomware
                </Chip>
              )}
            </div>
          ) : (
            <div id="drawer-cve-title" className="text-body-2-regular text-text-secondary">
              Loading CVE details...
            </div>
          )}

          <CloseButton
            size="sm"
            onClick={onClose}
            aria-label="Close CVE details drawer"
            className="shrink-0 rounded-lg border border-border-button-default bg-background-primary-default hover:bg-background-primary-hover lg:hidden"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2 lg:shrink-0">
          {detail && (
            <Button
              variant="secondary"
              size="small"
              disabled={refreshing}
              onClick={async () => {
                setDrawerError('')
                setRefreshing(true)
                try {
                  const updated = await api.refreshCve(detail.cve_id)
                  onDetailUpdated(updated)
                } catch (err) {
                  setDrawerError(err instanceof Error ? err.message : 'Failed to refresh CVE data')
                } finally {
                  setRefreshing(false)
                }
              }}
              className="h-8 rounded-lg px-3"
              title="Re-fetch live data from CVEListV5, NVD, EPSS, OSV, and Red Hat"
            >
              <span className="inline-flex items-center gap-1.5">
                <RefreshCw className={cx('size-3.5 shrink-0', refreshing && 'animate-spin text-accent-solid')} />
                {refreshing ? 'Refreshing...' : 'Refresh'}
              </span>
            </Button>
          )}
          {detail && (
            <Button
              variant="secondary"
              size="small"
              disabled={syncingRh}
              onClick={async () => {
                setDrawerError('')
                setSyncingRh(true)
                try {
                  const updated = await api.syncRedhatCve(detail.cve_id)
                  onDetailUpdated(updated)
                } catch (err) {
                  setDrawerError(err instanceof Error ? err.message : 'Failed to sync Red Hat metadata')
                } finally {
                  setSyncingRh(false)
                }
              }}
              className="h-8 rounded-lg border-rose-400/35 bg-status-rose-background px-3 text-status-rose-ink hover:border-rose-400/55"
              title="Query official access.redhat.com advisory & RHEL status for this CVE"
            >
              <span className="inline-flex items-center gap-1.5">
                <ServerCog className={cx('size-3.5 shrink-0', syncingRh && 'animate-pulse')} />
                {syncingRh ? 'Checking RH...' : detail.redhat_meta ? 'Red Hat Synced' : 'Check Red Hat'}
              </span>
            </Button>
          )}
          {detail && (
            <Button
              variant="primary"
              size="small"
              disabled={watchSaving}
              onClick={handleQuickWatch}
              className="h-8 rounded-lg px-3"
            >
              <span className="inline-flex items-center gap-1.5">
                <BellPlus className="size-3.5 shrink-0" />
                {watchSaved ? 'Watchlist Added' : 'Watch Stack'}
              </span>
            </Button>
          )}
          <CloseButton
            size="sm"
            onClick={onClose}
            aria-label="Close CVE details drawer"
            className="hidden rounded-lg border border-border-button-default bg-background-primary-default hover:bg-background-primary-hover lg:inline-flex"
          />
        </div>
      </div>

      <DrawerBody className="glass-scroll space-y-6 p-4 sm:p-6">
          {drawerError && (
            <div
              role="alert"
              className="flex items-center justify-between gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-2.5 text-[13px] text-status-rose-ink"
            >
              <span>{drawerError}</span>
              <button
                type="button"
                onClick={() => setDrawerError('')}
                aria-label="Dismiss drawer error"
                className="rounded p-1 hover:bg-rose-500/20 hover:text-text-primary"
              >
                <X aria-hidden="true" className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
          {loading || !detail ? (
            <div className="py-12 text-center text-[15px] text-text-tertiary">Loading record...</div>
          ) : (
            <>
              <div className="space-y-2">
                {detail.title && <h3 className="break-words text-lg font-semibold text-text-primary">{detail.title}</h3>}
                <p className="break-words text-sm leading-relaxed text-text-prose">
                  {detail.description || 'No English description published yet.'}
                </p>
                <div className="flex flex-wrap gap-x-4 gap-y-1.5 pt-1 font-mono text-[13px] text-text-secondary">
                  <span>Published: {formatShortDate(detail.published_at)}</span>
                  <span title="Timestamp when the CVE record metadata was last edited (not the vendor patch release date)">
                    Record Modified: {formatShortDate(detail.modified_at)}
                  </span>
                  <span className={detail.patched_at ? 'font-semibold text-status-emerald-ink' : 'text-text-secondary'}>
                    <CalendarCheck2 aria-hidden="true" className="mr-1 inline h-3.5 w-3.5" />
                    Vendor Patched: {detail.patched_at ? formatShortDate(detail.patched_at) : 'Unconfirmed / Pending'}
                  </span>
                  {detail.vuln_status && <span>NVD Status: {detail.vuln_status}</span>}
                  {detail.assigner && <span className="break-all">Assigner: {detail.assigner}</span>}
                </div>
              </div>

              {detail.redhat_meta && (
                <div className="rounded-xl border border-rose-400/30 bg-background-secondary-default p-4 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <ServerCog aria-hidden="true" className="h-4 w-4 text-status-rose-ink" />
                      <h4 className="text-xs font-semibold uppercase tracking-[0.08em] text-status-rose-ink">
                        Red Hat Official Source vs. General CVE Database
                      </h4>
                    </div>
                    <span className="rounded-full bg-status-lime-background px-2.5 py-0.5 font-mono text-[11px] font-semibold text-status-emerald-ink">
                      access.redhat.com Official
                    </span>
                  </div>
                  <div className="grid grid-cols-1 gap-2.5 text-[13px] sm:grid-cols-2">
                    <div className="glass-card-subtle rounded-lg p-3 space-y-1.5">
                      <div className="font-mono text-[11px] uppercase text-status-emerald-ink">
                        Red Hat Confirmed Metadata
                      </div>
                      <div className="font-mono text-text-primary">
                        Public Date: {formatShortDate(detail.redhat_meta.rh_public_date)} · Severity:{' '}
                        {detail.redhat_meta.rh_threat_severity || '—'}
                      </div>
                      <div className="font-mono text-text-secondary">
                        RH CVSS v3:{' '}
                        {detail.redhat_meta.rh_cvss3_score !== null
                          ? `${detail.redhat_meta.rh_cvss3_score.toFixed(1)} (${detail.redhat_meta.rh_cvss3_status || 'scored'})`
                          : '—'}
                        {detail.redhat_meta.rh_bugzilla_id && (
                          <a
                            href={`https://bugzilla.redhat.com/show_bug.cgi?id=${detail.redhat_meta.rh_bugzilla_id}`}
                            target="_blank"
                            rel="noreferrer"
                            className="ml-2 text-accent-ink hover:text-accent-solid hover:underline"
                          >
                            BZ#{detail.redhat_meta.rh_bugzilla_id}
                          </a>
                        )}
                      </div>
                    </div>
                    <div className="glass-card-subtle rounded-lg p-3 space-y-1">
                      <div className="font-mono text-[11px] uppercase text-text-tertiary">
                        General CVE Database (NVD / CVE.org)
                      </div>
                      <div className="font-mono text-text-primary">
                        NVD Pub: {formatShortDate(detail.published_at)} · Severity: {detail.severity}
                      </div>
                      <div className="font-mono text-text-secondary">
                        DB CVSS ({detail.cvss_version || '—'}):{' '}
                        {detail.cvss_score !== null ? detail.cvss_score.toFixed(1) : '—'} · Patched:{' '}
                        {detail.patched_at ? formatShortDate(detail.patched_at) : 'Pending'}
                      </div>
                    </div>
                  </div>
                  {detail.redhat_meta.rh_statement && (
                    <p className="text-[13px] leading-relaxed text-text-prose">
                      <strong className="text-text-primary">Red Hat Impact Statement:</strong> {detail.redhat_meta.rh_statement}
                    </p>
                  )}
                  {detail.redhat_meta.rh_mitigation && (
                    <p className="text-[13px] leading-relaxed text-text-prose">
                      <strong className="text-text-primary">Red Hat Mitigation:</strong> {detail.redhat_meta.rh_mitigation}
                    </p>
                  )}
                </div>
              )}

              {/* Auditor Verification & Parameter Breakdown (Simple Line -> Value -> Detailed Analysis -> Practical Meaning) */}
              {(() => {
                const fixedList = detail.remediations.filter(
                  (r) => r.fix_state === 'Fixed' || r.fix_state === 'Backported'
                )
                const diffReleaseList = detail.remediations.filter(
                  (r) => r.fix_state === 'Fixed in a Different Release'
                )
                const notAffectedList = detail.remediations.filter((r) => r.fix_state === 'Not Affected')
                const affectedList = detail.remediations.filter((r) => r.fix_state === 'Affected')
                const advisoryList = detail.remediations.filter((r) => Boolean(r.advisory_id))

                const copyAuditSummary = async () => {
                  const lines = [
                    `AUDIT EVIDENCE SUMMARY — ${detail.cve_id}`,
                    `Status: ${detail.remediation_status || 'Unpatched'} | NVD Status: ${detail.vuln_status || 'N/A'} | Assigner: ${detail.assigner || 'N/A'}`,
                    `Published: ${formatShortDate(detail.published_at)} | Record Modified: ${formatShortDate(detail.modified_at)} | Vendor Patched Date: ${detail.patched_at ? formatShortDate(detail.patched_at) : 'Unconfirmed'}`,
                    `Severity/CVSS: ${detail.cvss_score !== null ? `${detail.cvss_score.toFixed(1)} (${detail.severity}) v${detail.cvss_version || ''}` : 'N/A'} ${detail.cvss_vector || ''}`,
                    `EPSS 30d Exploit Likelihood: ${formatEpss(detail.epss_score)} | CISA KEV: ${detail.is_kev ? `YES (Due ${formatShortDate(detail.kev_due_date)})` : 'No'} | SSVC: ${detail.ssvc_decision || 'N/A'}`,
                    `Vendors: ${detail.vendors.join(', ') || 'None recorded'} | Products: ${detail.products.slice(0, 10).join(', ') || 'None recorded'}`,
                    `Fixed/Backported Evidence (${fixedList.length}): ${fixedList.slice(0, 6).map((f) => `${f.vendor_name} ${f.advisory_id || f.product_or_component} -> ${f.fixed_version}`).join(' ; ') || 'None'}`,
                    `Fixed in Different Release (${diffReleaseList.length}) | Not Affected (${notAffectedList.length}) | Affected (${affectedList.length})`,
                  ]
                  try {
                    await navigator.clipboard.writeText(lines.join('\n'))
                    setAuditCopied(true)
                    setTimeout(() => setAuditCopied(false), 1800)
                  } catch {
                    setDrawerError('Clipboard copy was blocked by browser permissions.')
                  }
                }

                return (
                  <div className="rounded-xl border border-accent-solid/30 bg-background-secondary-default p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5">
                        <span className="mars-icon-box flex h-8 w-8 shrink-0 items-center justify-center">
                          <ClipboardCheck aria-hidden="true" className="h-4 w-4 text-accent-solid" />
                        </span>
                        <div>
                          <h4 className="text-xs font-semibold uppercase tracking-[0.08em] text-accent-ink">
                            Auditor Justification &amp; Parameter Breakdown
                          </h4>
                          <p className="text-xs text-text-secondary">
                            Every parameter structured as: simple explanation, actual value, analysis, and practical audit meaning.
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={copyAuditSummary}
                        className="btn-glass inline-flex items-center gap-1.5 rounded-lg px-3 py-1 text-xs font-medium"
                      >
                        {auditCopied ? <Check className="h-3 w-3 text-status-emerald-ink" /> : <Copy className="h-3 w-3" />}
                        {auditCopied ? 'Audit Text Copied' : 'Copy Audit Evidence'}
                      </button>
                    </div>

                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      <div className="glass-card-subtle rounded-lg p-3 text-[13px] space-y-1.5">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-status-emerald-ink">
                          1. Remediation Status & Patch Proof
                        </div>
                        <p className="text-xs leading-relaxed text-text-secondary">
                          Shows whether a vendor fix, backported OS build, or exemption exists.
                        </p>
                        <div className="font-mono text-[13px] font-semibold text-text-primary">
                          Value: {detail.remediation_status || 'Unpatched'} · {fixedList.length} fixed/backport · {notAffectedList.length} not affected
                        </div>
                        <p className="text-xs leading-relaxed text-text-prose">
                          <span className="font-medium text-text-primary">Practical:</span>{' '}
                          {fixedList.length > 0
                            ? `Use ${advisoryList[0]?.advisory_id || fixedList[0].fixed_version} & build release as remediation evidence.`
                            : diffReleaseList.length > 0
                              ? 'Patched in a newer release stream; document upgrade path or controls.'
                              : notAffectedList.length > 0 && affectedList.length === 0
                                ? 'Vendor confirmed product versions are unaffected.'
                                : 'No verified vendor fix recorded yet; apply mitigations or track vendor advisories.'}
                        </p>
                      </div>

                      <div className="glass-card-subtle rounded-lg p-3 text-[13px] space-y-1.5">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-accent-ink">
                          2. Timeline Accuracy (Published vs. Patched vs. Modified)
                        </div>
                        <p className="text-xs leading-relaxed text-text-secondary">
                          Separates metadata edits from the actual date a vendor shipped a fix.
                        </p>
                        <div className="font-mono text-[13px] font-semibold text-text-primary">
                          Fix: {detail.patched_at ? formatShortDate(detail.patched_at) : 'Pending'} · Pub: {formatShortDate(detail.published_at)} · Mod: {formatShortDate(detail.modified_at)}
                        </div>
                        <p className="text-xs leading-relaxed text-text-prose">
                          <span className="font-medium text-text-primary">Practical:</span>{' '}
                          {detail.patched_at
                            ? `Vendor shipped fix evidence on ${formatShortDate(detail.patched_at)}, independent of later NVD record edits.`
                            : 'NVD modified date only reflects text/tag updates, not a vendor patch release.'}
                        </p>
                      </div>

                      <div className="glass-card-subtle rounded-lg p-3 text-[13px] space-y-1.5">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-status-amber-ink">
                          3. Scope, Affected & Not-Affected Products
                        </div>
                        <p className="text-xs leading-relaxed text-text-secondary">
                          Identifies which vendors, OS releases, firmware, or packages are in scope.
                        </p>
                        <div className="font-mono text-[13px] font-semibold break-words text-text-primary" title={detail.vendors.join(', ')}>
                          {detail.vendors.length} vendors · {detail.products.length} products · {affectedList.length} affected / {notAffectedList.length} unaffected
                        </div>
                        <p className="text-xs leading-relaxed text-text-prose">
                          <span className="font-medium text-text-primary">Practical:</span> Match exact CPEs, firmware, BIOS, or OS versions against your asset inventory to prove scope.
                        </p>
                      </div>

                      <div className="glass-card-subtle rounded-lg p-3 text-[13px] space-y-1.5">
                        <div className="text-[11px] font-semibold uppercase tracking-wider text-violet-800 dark:text-violet-300">
                          4. Risk & Urgency Justification
                        </div>
                        <p className="text-xs leading-relaxed text-text-secondary">
                          Combines potential damage (CVSS), 30-day attack odds (EPSS), and active exploits (KEV).
                        </p>
                        <div className="font-mono text-[13px] font-semibold text-text-primary">
                          CVSS {detail.cvss_score !== null ? detail.cvss_score.toFixed(1) : '—'} · EPSS {formatEpss(detail.epss_score)} · KEV {detail.is_kev ? 'YES' : 'No'} · SSVC {detail.ssvc_decision || '—'}
                        </div>
                        <p className="text-xs leading-relaxed text-text-prose">
                          <span className="font-medium text-text-primary">Practical:</span>{' '}
                          {detail.is_kev
                            ? 'Confirmed active exploitation (KEV) justifies emergency SLA & immediate patching.'
                            : (detail.epss_score ?? 0) >= 0.5
                              ? 'High 30-day exploitation probability requires prioritized remediation.'
                              : 'Standard SLA prioritization aligned with technical severity and exposure.'}
                        </p>
                      </div>
                    </div>
                  </div>
                )
              })()}

              {detail.is_kev && (
                <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4">
                  <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-status-amber-ink">
                    <Flame className="h-4 w-4" /> CISA Known Exploited Vulnerability Mandate
                  </div>
                  <div className="mt-2 grid grid-cols-1 gap-2 text-xs text-text-primary sm:grid-cols-3">
                    <div>
                      <span className="text-status-amber-ink">Added:</span>{' '}
                      <span className="font-mono">{formatShortDate(detail.kev_date_added)}</span>
                    </div>
                    <div>
                      <span className="text-status-amber-ink">Due Date:</span>{' '}
                      <span className="font-mono">{formatShortDate(detail.kev_due_date)}</span>
                    </div>
                    <div>
                      <span className="text-status-amber-ink">Ransomware:</span>{' '}
                      <span className="font-mono">{detail.kev_ransomware_raw || 'Unknown'}</span>
                    </div>
                  </div>
                  {detail.kev_required_action && (
                    <p className="mt-2 text-xs leading-relaxed text-text-prose">
                      <strong className="text-text-primary">Required Action:</strong> {detail.kev_required_action}
                    </p>
                  )}
                </div>
              )}

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="glass-card-subtle min-w-0 rounded-xl p-4">
                  <div className="mb-2.5 flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1 text-xs font-semibold uppercase tracking-[0.07em] text-text-primary">
                      Scoring Triangulation (CVSS)
                      <InfoTip
                        label="CVSS Score (0–10)"
                        text="Standard severity score measuring technical impact if exploited (Critical 9.0–10.0, High 7.0–8.9)."
                      />
                    </span>
                    <Shield aria-hidden="true" className="h-4 w-4 shrink-0 text-status-sky-ink" />
                  </div>
                  {detail.all_cvss.length > 0 ? (
                    <div className="space-y-2">
                      {detail.all_cvss.map((c, idx) => (
                        <div
                          key={`${c.version}-${c.source}-${idx}`}
                          className="glass-row rounded-lg p-3 text-[13px]"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-1.5">
                            <span className="whitespace-nowrap font-mono font-semibold text-text-primary">
                              CVSS v{c.version} · {c.score.toFixed(1)} ({c.severity})
                            </span>
                            <span className="break-all font-mono text-[11px] text-text-secondary">
                              {c.type} · {c.source}
                            </span>
                          </div>
                          {c.vector && (
                            <div className="mt-1 break-all font-mono text-xs text-accent-ink">
                              {c.vector}
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[13px] text-text-prose">No CVSS vectors scored yet.</p>
                  )}
                </div>

                <div className="glass-card-subtle min-w-0 rounded-xl p-4">
                  <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1 text-xs font-semibold uppercase tracking-[0.07em] text-text-primary">
                      FIRST EPSS Prediction
                      <InfoTip
                        label="EPSS Probability"
                        text="Estimated percentage chance attackers will exploit this CVE within the next 30 days."
                      />
                    </span>
                    <span className="whitespace-nowrap font-mono text-[13px] font-semibold text-accent-ink">
                      {formatEpss(detail.epss_score)}
                      {detail.epss_percentile !== null
                        ? ` (p${Math.round(detail.epss_percentile * 100)})`
                        : ''}
                    </span>
                  </div>
                  {detail.epss_history.length > 1 ? (
                    <EChartBox option={epssChartOption} className="h-36 w-full" />
                  ) : (
                    <div className="flex h-32 items-center justify-center rounded-lg border border-dashed border-border-button-default bg-background-secondary-default px-3 text-center text-[13px] text-text-prose">
                      {detail.epss_score !== null
                        ? `Snapshot recorded on ${detail.epss_date || 'latest sync'}. Run daily syncs to chart trend.`
                        : 'No EPSS score synced yet.'}
                    </div>
                  )}
                </div>
              </div>

              {detail.ssvc_decision && (
                <div className="rounded-2xl border border-accent-solid/30 bg-accent-solid/[0.06] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-semibold uppercase tracking-[0.07em] text-accent-ink">
                      CISA SSVC Categorization
                    </span>
                    <span className="whitespace-nowrap rounded-full border border-accent-solid/45 bg-accent-solid/15 px-2.5 py-0.5 font-mono text-xs font-semibold text-accent-ink">
                      Decision: {detail.ssvc_decision}
                    </span>
                  </div>
                  <div className="mt-2.5 grid grid-cols-1 gap-2 text-[13px] sm:grid-cols-3">
                    <div className="glass-row min-w-0 rounded-lg px-3 py-2">
                      <div className="text-[11px] text-text-secondary">Exploitation</div>
                      <div className="break-words font-mono font-semibold uppercase text-text-primary">
                        {detail.ssvc_exploitation || '—'}
                      </div>
                    </div>
                    <div className="glass-row min-w-0 rounded-lg px-3 py-2">
                      <div className="text-[11px] text-text-secondary">Automatable</div>
                      <div className="break-words font-mono font-semibold uppercase text-text-primary">
                        {detail.ssvc_automatable || '—'}
                      </div>
                    </div>
                    <div className="glass-row min-w-0 rounded-lg px-3 py-2">
                      <div className="text-[11px] text-text-secondary">Technical Impact</div>
                      <div className="break-words font-mono font-semibold uppercase text-text-primary">
                        {detail.ssvc_technical_impact || '—'}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {detail.vector_breakdown.length > 0 && (
                <div className="glass-card-subtle rounded-xl p-4">
                  <h4 className="mb-3 text-xs font-semibold uppercase tracking-[0.07em] text-text-primary">
                    Vector Breakdown ({detail.cvss_version})
                  </h4>
                  <div className="grid grid-cols-1 gap-2 min-[420px]:grid-cols-2 sm:grid-cols-4">
                    {detail.vector_breakdown.map((m, idx) => (
                      <div
                        key={`${m.code}-${idx}`}
                        className="glass-row min-w-0 rounded-lg px-3 py-2"
                      >
                        <div className="truncate text-[11px] text-text-secondary">{m.metric}</div>
                        <div className="mt-0.5 break-words font-mono text-[13px] font-semibold text-text-primary">
                          {m.label} <span className="text-text-secondary">({m.code}:{m.value})</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {detail.cwe_details.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold uppercase tracking-[0.07em] text-text-primary">
                    Weaknesses (CWE)
                  </h4>
                  <div className="flex flex-wrap gap-2">
                    {detail.cwe_details.map((w) => (
                      <a
                        key={w.cwe_id}
                        href={`https://cwe.mitre.org/data/definitions/${w.cwe_id.replace('CWE-', '')}.html`}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex max-w-full items-center gap-1 break-words rounded-md border border-violet-500/35 bg-violet-500/12 px-2.5 py-1 font-mono text-xs text-violet-800 transition hover:bg-violet-500/20 dark:border-violet-400/30 dark:bg-violet-500/10 dark:text-violet-200"
                      >
                        <span className="min-w-0 break-words">
                          {w.cwe_id}
                          {w.cwe_name ? ` — ${w.cwe_name}` : ''}
                        </span>
                        <ExternalLink aria-hidden="true" className="h-3 w-3 shrink-0" />
                      </a>
                    ))}
                  </div>
                </div>
              )}

              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-[0.07em] text-status-emerald-ink">
                    <ShieldCheck aria-hidden="true" className="h-4 w-4 shrink-0" />
                    Vendor Remediation, Advisories & Backported Fixes ({detail.remediations.length})
                    <InfoTip
                      label="Vendor Advisories & Backports"
                      text="Verifiable patch releases across Red Hat (RHSA/RHBA/RHEA + EVR build numbers), OS vendors, HPE, Dell, and upstream vendors. Backports increment package release numbers without changing the major version."
                    />
                  </h4>
                  {detail.remediation_status && (
                    <span className="rounded border border-border-button-default bg-background-tertiary-default px-2 py-0.5 font-mono text-[11px] text-text-secondary">
                      Status: {detail.remediation_status}
                    </span>
                  )}
                </div>

                {detail.remediations.length > 0 ? (
                  <div className="space-y-2">
                    {detail.remediations.slice(0, 60).map((rem, idx) => (
                      <div
                        key={`${rem.vendor_category}-${rem.advisory_id}-${rem.fixed_version}-${idx}`}
                        className="glass-card-subtle rounded-xl p-3.5 text-[13px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="rounded border border-border-button-default bg-background-tertiary-default px-1.5 py-0.5 font-mono text-[11px] font-semibold text-text-primary">
                              {rem.vendor_category}
                            </span>
                            <span className="rounded border border-accent-solid/35 bg-accent-solid/12 px-1.5 py-0.5 font-mono text-[11px] text-accent-ink">
                              {rem.advisory_type}
                            </span>
                            {safeExternalUrl(rem.advisory_url) ? (
                              <a
                                href={safeExternalUrl(rem.advisory_url)!}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 font-mono font-semibold text-accent-ink hover:text-accent-solid hover:underline"
                              >
                                {rem.advisory_id || 'Official Advisory'}
                                <ExternalLink aria-hidden="true" className="h-3 w-3 shrink-0" />
                              </a>
                            ) : (
                              <span className="font-mono font-semibold text-text-primary">
                                {rem.advisory_id || rem.vendor_name}
                              </span>
                            )}
                          </div>

                          <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                            {rem.release_date && (
                              <span className="inline-flex items-center gap-1 rounded border border-emerald-400/30 bg-emerald-500/10 px-1.5 py-0.5 text-status-emerald-ink">
                                <CalendarCheck2 aria-hidden="true" className="h-2.5 w-2.5" />
                                Patched {formatShortDate(rem.release_date)}
                              </span>
                            )}
                            <span
                              className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 ${
                                rem.is_backport
                                  ? 'border-rose-400/35 bg-rose-500/15 text-status-rose-ink'
                                  : rem.fix_state === 'Fixed'
                                    ? 'border-emerald-400/35 bg-emerald-500/15 text-status-emerald-ink'
                                    : rem.fix_state === 'Fixed in a Different Release'
                                      ? 'border-amber-400/35 bg-amber-500/15 text-status-amber-ink'
                                      : rem.fix_state === 'Not Affected'
                                        ? 'border-slate-500/35 bg-slate-500/15 text-text-secondary'
                                        : rem.fix_state === 'Affected'
                                          ? 'border-amber-400/35 bg-amber-500/15 text-status-amber-ink'
                                          : 'border-border-button-default bg-background-tertiary-default text-text-secondary'
                              }`}
                            >
                              {rem.is_backport && <GitBranch aria-hidden="true" className="h-2.5 w-2.5" />}
                              {rem.fix_state || 'Advisory'}
                            </span>
                          </div>
                        </div>

                        {(rem.product_or_component || rem.fixed_version || rem.summary) && (
                          <div className="mt-2 space-y-1 text-xs text-text-secondary">
                            {rem.product_or_component && (
                              <div className="font-medium text-text-primary">{rem.product_or_component}</div>
                            )}
                            {rem.fixed_version && (
                              <div className="break-all font-mono text-status-amber-ink">
                                Fixed / Build Release: {rem.fixed_version}
                                {rem.is_backport && (
                                  <span className="ml-2 text-[11px] text-status-rose-ink">
                                    (Backported fix — verify release/build suffix)
                                  </span>
                                )}
                              </div>
                            )}
                            {rem.summary && !rem.fixed_version && (
                              <div className="text-text-prose">{rem.summary}</div>
                            )}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="rounded-lg border border-dashed border-border-button-default bg-background-secondary-default px-3 py-2.5 text-[13px] leading-relaxed text-text-prose">
                    No vendor advisory or fixed package release recorded yet for this CVE. Click Refresh above to query live upstream feeds.
                  </p>
                )}
              </div>

              <div className="space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-[0.07em] text-text-primary">
                  Affected Products, Packages & CPEs ({detail.affected.length})
                </h4>
                {detail.affected.length > 0 ? (
                  <div className="glass-card-subtle overflow-hidden rounded-xl">
                    <div className="glass-scroll overflow-x-auto">
                    <table className="w-full text-left text-[13px]">
                      <thead className="border-b border-border-button-default bg-background-secondary-default text-[11.5px] uppercase tracking-[0.05em] text-text-tertiary">
                        <tr>
                          <th className="whitespace-nowrap px-3.5 py-2.5">Source</th>
                          <th className="whitespace-nowrap px-3.5 py-2.5">Vendor / Ecosystem</th>
                          <th className="whitespace-nowrap px-3.5 py-2.5">Product / Package</th>
                          <th className="whitespace-nowrap px-3.5 py-2.5">Version Range</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border-table/75">
                        {detail.affected.slice(0, 50).map((a, idx) => (
                          <tr key={idx} className="hover:bg-background-tertiary-default">
                            <td className="whitespace-nowrap px-3.5 py-2.5 align-top font-mono text-xs uppercase text-text-tertiary">
                              {a.source}
                            </td>
                            <td className="break-words px-3.5 py-2 align-top font-mono text-text-primary">
                              {a.vendor || a.ecosystem || '—'}
                            </td>
                            <td className="min-w-[180px] max-w-sm px-3.5 py-2.5 align-top font-mono text-accent-ink">
                              <div className="break-words">{a.product || a.package_name || '—'}</div>
                              {a.cpe_uri && (
                                <div className="mt-0.5 break-all text-[11px] text-text-tertiary">{a.cpe_uri}</div>
                              )}
                            </td>
                            <td className="min-w-[120px] break-words px-3.5 py-2 align-top font-mono text-status-amber-ink">
                              {a.version_summary || '*'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    </div>
                  </div>
                ) : (
                  <p className="text-[13px] text-text-prose">No CPE or package ranges recorded yet.</p>
                )}
              </div>

              {detail.exploits.length > 0 && (
                <div className="space-y-2">
                  <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-[0.07em] text-status-emerald-ink">
                    <Bug aria-hidden="true" className="h-3.5 w-3.5 shrink-0" /> Public Exploits & Detection Templates (
                    {detail.exploits.length})
                  </h4>
                  <div className="space-y-2">
                    {detail.exploits.map((ex, i) => {
                      const exHref = safeExternalUrl(ex.url)
                      return exHref ? (
                        <a
                          key={`${ex.source}-${ex.id}-${i}`}
                          href={exHref}
                          target="_blank"
                          rel="noreferrer"
                          className="flex min-w-0 items-center justify-between gap-3 rounded-xl border border-emerald-400/25 bg-emerald-400/[0.06] px-3 py-2.5 text-[13px] transition hover:border-emerald-400/45 hover:bg-emerald-400/[0.12]"
                        >
                          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                            <span className="shrink-0 rounded bg-emerald-500/20 px-1.5 py-0.5 font-mono text-[11px] uppercase text-status-emerald-ink">
                              {ex.source}
                            </span>
                            <span className="min-w-0 break-words font-medium text-text-primary">{ex.title || ex.id}</span>
                          </div>
                          <ExternalLink aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-status-emerald-ink" />
                        </a>
                      ) : (
                        <div
                          key={`${ex.source}-${ex.id}-${i}`}
                          className="flex min-w-0 items-center justify-between gap-3 rounded-xl border border-emerald-400/25 bg-emerald-400/[0.06] px-3 py-2.5 text-[13px]"
                        >
                          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                            <span className="shrink-0 rounded bg-emerald-500/20 px-1.5 py-0.5 font-mono text-[11px] uppercase text-status-emerald-ink">
                              {ex.source}
                            </span>
                            <span className="min-w-0 break-words font-medium text-text-primary">{ex.title || ex.id}</span>
                          </div>
                        </div>
                      )
                    })}
                  </div>
                </div>
              )}

              {detail.references.length > 0 && (
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold uppercase tracking-[0.07em] text-text-primary">
                    External References ({detail.references.length})
                  </h4>
                  <div className="space-y-1.5">
                    {detail.references.map((r, i) => {
                      const refHref = safeExternalUrl(r.url)
                      return refHref ? (
                        <a
                          key={`${r.url}-${i}`}
                          href={refHref}
                          target="_blank"
                          rel="noreferrer"
                          className="glass-row flex min-w-0 items-center justify-between gap-2 overflow-hidden rounded-xl px-3 py-2.5 text-[13px] text-text-prose hover:border-accent-solid/45 hover:text-accent-ink"
                        >
                          <span className="min-w-0 flex-1 truncate font-mono text-xs">{r.url}</span>
                          <div className="flex shrink-0 items-center gap-1.5">
                            {r.tags.slice(0, 3).map((t) => (
                              <span
                                key={t}
                                className="hidden rounded border border-border-button-default bg-background-tertiary-default px-1.5 py-0.5 text-[11px] text-text-prose sm:inline-block"
                              >
                                {t}
                              </span>
                            ))}
                            <ExternalLink aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-text-secondary" />
                          </div>
                        </a>
                      ) : (
                        <div
                          key={`${r.url}-${i}`}
                          className="glass-row flex min-w-0 items-center justify-between gap-2 overflow-hidden rounded-xl px-3 py-2.5 text-[13px] text-text-prose"
                        >
                          <span className="min-w-0 flex-1 truncate font-mono text-xs">{r.url}</span>
                        </div>
                      )
                    })}
                  </div>
                </div>
              )}
            </>
          )}
      </DrawerBody>
    </Drawer>
  )
}
