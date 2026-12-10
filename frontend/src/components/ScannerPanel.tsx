import { useState, type ChangeEvent, type FormEvent } from 'react'
import { Bug, FileScan, Flame, Upload } from 'lucide-react'
import { Chip } from '@/components/boardui/base/badges/chip'
import { Button } from '@/components/boardui/base/buttons/button'
import { InputBase } from '@/components/boardui/base/input/input'
import { TextareaBase } from '@/components/boardui/base/textarea/textarea'
import { cx } from '@/utils/cx'
import type { ScanImportDetail, ScanImportSummary } from '../types/cve'
import { api } from '../api/client'
import { formatEpss, formatShortDate, severityBadgeClass } from '../utils/format'
import { GlassSelect } from './GlassDropdown'

interface ScannerPanelProps {
  scans: ScanImportSummary[]
  onRefresh: () => void | Promise<void>
  onSelectCve: (cveId: string) => void
}

export function ScannerPanel({ scans, onRefresh, onSelectCve }: ScannerPanelProps) {
  const [name, setName] = useState('Production Scan Import')
  const [format, setFormat] = useState<'auto' | 'csv' | 'json' | 'sarif'>('auto')
  const [content, setContent] = useState('')
  const [activeScan, setActiveScan] = useState<ScanImportDetail | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const handleFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setError('')
    try {
      setName(file.name)
      const text = await file.text()
      setContent(text)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to read selected file')
    }
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    const trimmed = content.trim()
    if (!trimmed) return
    setError('')
    if (
      format === 'json' ||
      format === 'sarif' ||
      (format === 'auto' && (trimmed.startsWith('{') || trimmed.startsWith('[')))
    ) {
      try {
        JSON.parse(trimmed)
      } catch (parseErr) {
        setError(
          `Invalid JSON or SARIF payload: ${
            parseErr instanceof Error ? parseErr.message : 'syntax error'
          }`,
        )
        return
      }
    }
    setLoading(true)
    try {
      const detail = await api.importScan({
        name: name.trim() || 'Scanner Import',
        format,
        content,
      })
      setActiveScan(detail)
      await onRefresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan import failed')
    } finally {
      setLoading(false)
    }
  }

  const loadScan = async (id: number) => {
    setError('')
    setLoading(true)
    try {
      const detail = await api.getScanDetail(id)
      setActiveScan(detail)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load scanner import details')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      <div className="min-w-0 space-y-5 lg:col-span-4">
        <form
          onSubmit={handleSubmit}
          className="space-y-3 rounded-2xl border border-border-button-default bg-background-primary-default p-6 shadow-card"
        >
          <div className="flex items-center justify-between">
            <h2 className="font-display text-title-3-semibold text-text-primary">Ingest Scanner Report</h2>
            <span className="mars-icon-box flex size-9 items-center justify-center">
              <FileScan aria-hidden="true" className="size-4 text-accent-solid" />
            </span>
          </div>
          <p className="text-body-2-regular leading-relaxed text-text-prose">
            Supports CSV, Trivy JSON, Grype JSON, generic JSON, and SARIF 2.1.0. Correlates every
            CVE against live CISA KEV, EPSS, and PoC data.
          </p>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-border-error-default/40 bg-background-tertiary-error px-3 py-2 text-body-2-regular text-text-error-primary"
            >
              {error}
            </div>
          )}

          <div className="flex items-center gap-2">
            <label htmlFor="scan-name" className="sr-only">Scan name</label>
            <InputBase
              id="scan-name"
              size="small"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Scan Name"
              fieldClassName="min-w-0 flex-1 border border-border-button-default bg-background-secondary-default"
              className="text-body-2-regular text-text-primary"
            />
            <GlassSelect
              value={format}
              options={[
                { value: 'auto', label: 'Auto' },
                { value: 'csv', label: 'CSV' },
                { value: 'json', label: 'JSON' },
                { value: 'sarif', label: 'SARIF' },
              ]}
              onChange={(v) => setFormat(v as 'auto' | 'csv' | 'json' | 'sarif')}
              ariaLabel="Scan Format"
              align="right"
              menuClassName="min-w-[110px]"
            />
          </div>

          <label className="flex cursor-pointer items-center justify-center gap-2 rounded-lg border border-dashed border-border-button-default bg-background-secondary-default px-3 py-3 text-body-2-regular text-text-secondary transition-colors hover:border-accent-solid/55 hover:text-accent-ink">
            <Upload aria-hidden="true" className="size-4" />
            <span>Choose CSV / JSON / SARIF file</span>
            <input type="file" accept=".csv,.json,.sarif,.txt" onChange={handleFile} className="hidden" />
          </label>

          <div>
            <label htmlFor="scan-content" className="sr-only">Scanner report payload</label>
            <TextareaBase
              id="scan-content"
              rows={7}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder={'asset,package,version,cve_id,severity\nweb-01,openssl,3.0.1,CVE-2024-3094,CRITICAL'}
              fieldClassName="border border-border-button-default bg-background-secondary-default"
              className="font-mono text-caption-1-regular text-text-primary"
            />
          </div>

          <Button
            type="submit"
            variant="primary"
            size="medium"
            disabled={loading || !content.trim()}
            className="w-full rounded-lg"
          >
            {loading ? 'Correlating...' : 'Correlate with KEV & EPSS'}
          </Button>
        </form>

        <div className="min-w-0 space-y-3 rounded-2xl border border-border-button-default bg-background-primary-default p-6 shadow-card">
          <h3 className="font-display text-body-semibold text-text-primary">
            Recent Imports ({scans.length})
          </h3>
          {scans.length === 0 ? (
            <p className="text-body-2-regular text-text-tertiary">No scanner imports yet.</p>
          ) : (
            <div className="space-y-2">
              {scans.map((s) => {
                const isSelected = activeScan?.id === s.id
                return (
                  <button
                    key={s.id}
                    type="button"
                    aria-current={isSelected ? 'true' : undefined}
                    onClick={() => loadScan(s.id)}
                    className={cx(
                      'flex w-full min-w-0 items-center justify-between gap-3 rounded-xl border p-3 text-left text-body-2-regular transition-colors',
                      isSelected
                        ? 'border-accent-400/60 bg-accent-400/[0.09]'
                        : 'border-border-button-default bg-background-secondary-default hover:border-accent-400/45 hover:bg-background-tertiary-default',
                    )}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-medium text-text-primary">{s.name}</div>
                      <div className="truncate text-caption-1-regular text-text-tertiary">
                        {s.format.toUpperCase()} · {s.total_rows} findings · {formatShortDate(s.created_at)}
                      </div>
                    </div>
                    {s.kev_hits > 0 && (
                      <Chip variant="caption" color="orange" className="shrink-0 rounded-full px-2 py-0.5 font-mono">
                        {s.kev_hits} KEV
                      </Chip>
                    )}
                  </button>
                )
              })}
            </div>
          )}
        </div>
      </div>

      <div className="min-w-0 rounded-2xl border border-border-button-default bg-background-primary-default p-6 shadow-card lg:col-span-8">
        {activeScan ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-separator-border pb-3.5">
              <div className="min-w-0">
                <h2 className="break-words font-display text-title-3-semibold text-text-primary">
                  {activeScan.name}
                </h2>
                <p className="text-body-2-regular text-text-secondary">
                  {activeScan.total_rows} rows · {activeScan.matched_cves} matched in local DB ·{' '}
                  <span className="text-status-amber-ink">{activeScan.kev_hits} CISA KEV hits</span>
                </p>
              </div>
            </div>

            <div className="overflow-hidden rounded-xl border border-border-button-default bg-background-secondary-default">
              <div className="glass-scroll overflow-x-auto">
                <table className="w-full text-left text-body-2-regular">
                  <thead className="border-b border-border-table bg-background-secondary-default text-caption-2-semibold uppercase tracking-[0.05em] text-text-tertiary">
                    <tr>
                      <th className="whitespace-nowrap px-3.5 py-3">Priority</th>
                      <th className="whitespace-nowrap px-3.5 py-3">CVE ID</th>
                      <th className="whitespace-nowrap px-3.5 py-3">Asset / Package</th>
                      <th className="whitespace-nowrap px-3.5 py-3">CVSS</th>
                      <th className="whitespace-nowrap px-3.5 py-3">EPSS</th>
                      <th className="whitespace-nowrap px-3.5 py-3">Signals</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-table/80">
                    {activeScan.findings.map((f) => (
                      <tr
                        key={f.id}
                        tabIndex={f.in_db ? 0 : undefined}
                        onClick={() => f.in_db && onSelectCve(f.cve_id)}
                        onKeyDown={(e) => {
                          if (f.in_db && (e.key === 'Enter' || e.key === ' ')) {
                            e.preventDefault()
                            onSelectCve(f.cve_id)
                          }
                        }}
                        className={
                          f.in_db
                            ? 'cursor-pointer transition-colors hover:bg-background-tertiary-default'
                            : 'opacity-70'
                        }
                      >
                        <td className="whitespace-nowrap px-3.5 py-3 font-mono font-bold text-accent-ink tabular-nums">
                          {f.priority_score.toFixed(1)}
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-3 font-mono text-text-primary">{f.cve_id}</td>
                        <td className="max-w-[240px] break-words px-3.5 py-3 text-text-primary">
                          <div>{f.asset}</div>
                          <div className="font-mono text-caption-1-regular text-text-secondary">
                            {f.package_name} {f.version}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-3">
                          <span
                            className={cx(
                              'whitespace-nowrap rounded-full border px-2 py-0.5 font-mono text-caption-1-regular',
                              severityBadgeClass(f.db_severity),
                            )}
                          >
                            {f.cvss_score !== null ? f.cvss_score.toFixed(1) : '—'}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-3 font-mono text-status-amber-ink">
                          {formatEpss(f.epss_score)}
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-3">
                          <div className="flex flex-wrap gap-1">
                            {f.is_kev && (
                              <Chip variant="caption" color="orange" className="gap-0.5 rounded-full px-2 py-0.5 font-mono">
                                <Flame aria-hidden="true" className="size-2.5 shrink-0" /> KEV
                              </Chip>
                            )}
                            {f.has_poc && (
                              <Chip variant="caption" color="lime" className="gap-0.5 rounded-full px-2 py-0.5 font-mono">
                                <Bug aria-hidden="true" className="size-2.5 shrink-0" /> PoC
                              </Chip>
                            )}
                            {!f.in_db && (
                              <span className="whitespace-nowrap text-caption-1-regular text-text-tertiary">
                                Not in local DB
                              </span>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        ) : (
          <div className="flex h-full min-h-[280px] flex-col items-center justify-center text-center text-body-2-regular text-text-tertiary">
            <span className="mars-icon-box mb-3 flex size-12 items-center justify-center">
              <FileScan aria-hidden="true" className="size-6 text-accent-solid" />
            </span>
            Paste or upload a scanner report on the left to prioritize findings by KEV + EPSS.
          </div>
        )}
      </div>
    </div>
  )
}
