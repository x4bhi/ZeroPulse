import { useState } from 'react'
import { CheckCircle2, RefreshCw, XCircle } from 'lucide-react'
import { Chip } from '@/components/boardui/base/badges/chip'
import { Button } from '@/components/boardui/base/buttons/button'
import { InputBase } from '@/components/boardui/base/input/input'
import { Modal, ModalBody, ModalFooter, ModalHeader } from '@/components/boardui/base/modal/modal'
import { SpinnerGlyph } from '@/components/boardui/base/spinner/spinner'
import { cx } from '@/utils/cx'
import type { SyncStatusResponse } from '../types/cve'
import { api } from '../api/client'
import { formatRelativeTime, latestIsoTimestamp } from '../utils/format'

interface SyncModalProps {
  open: boolean
  status: SyncStatusResponse | null
  syncCompletedState?: 'none' | 'success' | 'error'
  onClose: () => void
  onTriggered: () => void
}

const FEED_META: { id: string; label: string; desc: string }[] = [
  { id: 'cvelist_v5', label: 'CVEListV5 (CVE.org)', desc: 'Day-zero CNA/ADP delta records + SSVC' },
  { id: 'nvd', label: 'NVD API v2.0', desc: 'Normalized CVSS, CWEs, SSVC & CPE 2.3' },
  { id: 'cisa_kev', label: 'CISA KEV', desc: 'Actively exploited + ransomware catalog' },
  { id: 'first_epss', label: 'FIRST EPSS', desc: '30-day exploitation probabilities' },
  { id: 'osv', label: 'OSV.dev / GHSA', desc: 'Ecosystem package & repo fixed versions' },
  { id: 'exploits', label: 'Exploit-DB & Nuclei', desc: 'Public PoCs & YAML templates' },
  { id: 'hydrate_db', label: 'Hydrate Missing Details', desc: 'Backfill CVSS/SSVC on unenriched DB CVEs' },
  { id: 'redhat', label: 'Red Hat Security Data', desc: 'RHSA/RHBA/RHEA errata, EVR backports & release dates' },
  { id: 'geo_cna', label: 'CNA Geo Registry', desc: 'Official CVE.org CNA countries & NVD source attribution' },
]

export function SyncModal({
  open,
  status,
  syncCompletedState = 'none',
  onClose,
  onTriggered,
}: SyncModalProps) {
  const [selectedFeeds, setSelectedFeeds] = useState<string[]>(() =>
    FEED_META.map((f) => f.id),
  )
  const [nvdDays, setNvdDays] = useState(14)
  const [nvdPages, setNvdPages] = useState(10)
  const [cvelistLimit, setCvelistLimit] = useState(300)
  const [osvLimit, setOsvLimit] = useState(50)
  const [error, setError] = useState('')
  const [starting, setStarting] = useState(false)

  const latestFeedSync = latestIsoTimestamp(status?.feeds.map((f) => f.last_success_at) ?? [])

  const toggleFeed = (id: string) => {
    setSelectedFeeds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    )
  }

  const clamp = (val: number, lo: number, hi: number, fallback: number) =>
    Number.isFinite(val) && val > 0 ? Math.min(hi, Math.max(lo, Math.round(val))) : fallback

  const startSync = async () => {
    if (selectedFeeds.length === 0) return
    setError('')
    setStarting(true)
    const safeDays = clamp(nvdDays, 1, 120, 14)
    const safePages = clamp(nvdPages, 1, 50, 10)
    const safeCvelist = clamp(cvelistLimit, 1, 2000, 300)
    const safeOsv = clamp(osvLimit, 1, 500, 50)
    setNvdDays(safeDays)
    setNvdPages(safePages)
    setCvelistLimit(safeCvelist)
    setOsvLimit(safeOsv)
    try {
      await api.triggerSync({
        feeds: selectedFeeds,
        nvd_days: safeDays,
        nvd_max_pages: safePages,
        cvelist_limit: safeCvelist,
        osv_limit: safeOsv,
      })
      onTriggered()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start sync')
    } finally {
      setStarting(false)
    }
  }

  return (
    <Modal
      isOpen={open}
      onOpenChange={(next) => {
        if (!next) onClose()
      }}
      size="xl"
      aria-label="Upstream Feed Ingestion"
      className="max-h-[90vh] max-w-3xl rounded-2xl border-border-button-default bg-background-primary-default"
    >
      <ModalHeader
        title={
          <div className="flex items-center gap-3">
            <span className="mars-icon-box flex size-9 shrink-0 items-center justify-center">
              <RefreshCw
                aria-hidden="true"
                className={cx('size-4 text-accent-solid', status?.is_running && 'animate-spin')}
              />
            </span>
            <span id="sync-modal-title" className="font-display text-title-3-semibold text-text-primary">
              Upstream Feed Ingestion
            </span>
          </div>
        }
        closeLabel="Close upstream feed sync dialog"
        className="border-b border-separator-border px-6 pb-3"
      />

      <ModalBody className="glass-scroll space-y-4 px-6 py-4">
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-border-error-default/40 bg-background-tertiary-error px-3 py-2 text-body-2-regular text-text-error-primary"
          >
            {error}
          </div>
        )}

        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          {FEED_META.map((fm, idx) => {
            const checked = selectedFeeds.includes(fm.id)
            const st = status?.feeds.find((f) => f.feed_name === fm.id)
            const isOddTrailing = FEED_META.length % 2 === 1 && idx === FEED_META.length - 1
            return (
              <button
                key={fm.id}
                type="button"
                aria-pressed={checked}
                onClick={() => toggleFeed(fm.id)}
                className={cx(
                  'flex flex-col rounded-xl border p-3.5 text-left transition-colors',
                  isOddTrailing && 'sm:col-span-2',
                  checked
                    ? 'border-accent-400/60 bg-accent-400/[0.09]'
                    : 'border-border-button-default bg-background-secondary-default opacity-75 hover:border-border-button-hover hover:opacity-100',
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="min-w-0 truncate text-body-2-semibold text-text-primary">{fm.label}</span>
                  <span className="shrink-0 whitespace-nowrap font-mono text-caption-1-regular text-text-tertiary">
                    {formatRelativeTime(st?.last_success_at)}
                  </span>
                </div>
                <span className="mt-1 text-caption-1-regular leading-relaxed text-text-prose">{fm.desc}</span>
              </button>
            )
          })}
        </div>

        <div className="grid grid-cols-2 gap-3 rounded-xl border border-border-button-default bg-background-secondary-default p-3.5 text-body-2-regular sm:grid-cols-4">
          <label className="space-y-1">
            <span className="block text-caption-1-medium text-text-secondary">NVD Days</span>
            <InputBase
              type="number"
              size="small"
              min={1}
              max={120}
              value={nvdDays}
              onChange={(e) => setNvdDays(Number(e.target.value))}
              fieldClassName="border border-border-button-default bg-background-primary-default"
              className="font-mono text-text-primary"
            />
          </label>
          <label className="space-y-1">
            <span className="block text-caption-1-medium text-text-secondary">NVD Pages</span>
            <InputBase
              type="number"
              size="small"
              min={1}
              max={50}
              value={nvdPages}
              onChange={(e) => setNvdPages(Number(e.target.value))}
              fieldClassName="border border-border-button-default bg-background-primary-default"
              className="font-mono text-text-primary"
            />
          </label>
          <label className="space-y-1">
            <span className="block text-caption-1-medium text-text-secondary">CVEListV5 Limit</span>
            <InputBase
              type="number"
              size="small"
              min={10}
              max={2000}
              value={cvelistLimit}
              onChange={(e) => setCvelistLimit(Number(e.target.value))}
              fieldClassName="border border-border-button-default bg-background-primary-default"
              className="font-mono text-text-primary"
            />
          </label>
          <label className="space-y-1">
            <span className="block text-caption-1-medium text-text-secondary">OSV Limit</span>
            <InputBase
              type="number"
              size="small"
              min={5}
              max={500}
              value={osvLimit}
              onChange={(e) => setOsvLimit(Number(e.target.value))}
              fieldClassName="border border-border-button-default bg-background-primary-default"
              className="font-mono text-text-primary"
            />
          </label>
        </div>

        <div className="space-y-2">
          <h3 className="font-display text-caption-1-semibold uppercase tracking-[0.08em] text-text-tertiary">
            Recent Sync Runs
          </h3>
          <div className="overflow-hidden rounded-xl border border-border-button-default bg-background-secondary-default">
            <div className="glass-scroll max-h-48 space-y-1.5 overflow-y-auto p-1.5">
              {(status?.recent_runs ?? []).map((run) => (
                <div
                  key={run.id}
                  className="flex items-start justify-between gap-3 rounded-lg border border-border-button-default bg-background-primary-default px-3 py-2 text-body-2-regular transition-colors hover:bg-background-tertiary-default"
                >
                  <div className="flex min-w-0 flex-1 items-start gap-2">
                    <span className="mt-0.5 shrink-0">
                      {run.status === 'running' && (
                        <SpinnerGlyph size="xs" className="text-accent-solid" />
                      )}
                      {run.status === 'success' && (
                        <CheckCircle2 className="size-3.5 text-status-emerald-ink" />
                      )}
                      {run.status === 'error' && <XCircle className="size-3.5 text-status-rose-ink" />}
                    </span>
                    <span className="shrink-0 font-mono font-semibold text-text-primary">{run.feed_name}</span>
                    <span
                      className="min-w-0 break-words leading-snug text-text-secondary"
                      title={run.error_message || run.details || `${run.items_upserted} upserted`}
                    >
                      {run.error_message || run.details || `${run.items_upserted} upserted`}
                    </span>
                  </div>
                  <span className="shrink-0 whitespace-nowrap font-mono text-caption-1-regular text-text-tertiary">
                    {formatRelativeTime(run.started_at)}
                  </span>
                </div>
              ))}
              {(!status || status.recent_runs.length === 0) && (
                <p className="p-2 text-body-2-regular text-text-tertiary">No sync runs recorded yet.</p>
              )}
            </div>
          </div>
        </div>
      </ModalBody>

      <ModalFooter className="flex-wrap justify-between border-t border-separator-border px-6 pt-3 sm:justify-between">
        <div aria-live="polite" className="flex min-w-0 items-center">
          {status?.is_running || starting ? (
            <Chip variant="caption" color="cyan" className="gap-1.5 rounded-lg border border-accent-solid/35 px-2.5">
              <SpinnerGlyph size="xs" className="text-current" />
              <span>Syncing feeds...</span>
            </Chip>
          ) : syncCompletedState === 'success' ? (
            <Chip variant="caption" color="lime" className="gap-1.5 rounded-lg border border-status-emerald-ink/25 px-2.5">
              <CheckCircle2 aria-hidden="true" className="size-3.5 shrink-0" />
              <span>Sync Completed</span>
            </Chip>
          ) : syncCompletedState === 'error' ? (
            <Chip variant="caption" color="rose" className="gap-1.5 rounded-lg border border-status-rose-ink/25 px-2.5">
              <XCircle aria-hidden="true" className="size-3.5 shrink-0" />
              <span>Sync Completed with Errors</span>
            </Chip>
          ) : latestFeedSync ? (
            <span className="inline-flex items-center gap-1.5 text-caption-1-regular text-text-secondary">
              <CheckCircle2 aria-hidden="true" className="size-3.5 shrink-0 text-status-emerald-ink" />
              <span>Synced · {formatRelativeTime(latestFeedSync)}</span>
            </span>
          ) : null}
        </div>

        <div className="flex shrink-0 items-center gap-2.5">
          {selectedFeeds.length < FEED_META.length && (
            <Button
              variant="ghost"
              size="small"
              onClick={() => setSelectedFeeds(FEED_META.map((f) => f.id))}
              className="h-8 rounded-lg border border-accent-solid/35 px-3"
            >
              Select all
            </Button>
          )}
          <Button
            variant="secondary"
            size="small"
            onClick={onClose}
            className="h-8 rounded-lg border-border-button-hover bg-background-tertiary-default px-3.5 font-medium text-text-primary hover:bg-background-tertiary-hover"
          >
            Close
          </Button>
          <Button
            variant="primary"
            size="small"
            disabled={starting || status?.is_running || selectedFeeds.length === 0}
            onClick={startSync}
            className={cx(
              'h-8 rounded-lg px-3.5 font-semibold',
              (starting || status?.is_running) &&
                'disabled:border disabled:border-accent-solid/45 disabled:bg-none disabled:bg-status-cyan-background disabled:text-accent-ink',
              selectedFeeds.length === 0 &&
                !(starting || status?.is_running) &&
                'disabled:border disabled:border-border-button-hover disabled:bg-none disabled:bg-background-tertiary-default disabled:text-text-secondary',
            )}
          >
            {status?.is_running ? 'Sync Running...' : 'Run Selected Sync'}
          </Button>
        </div>
      </ModalFooter>
    </Modal>
  )
}
