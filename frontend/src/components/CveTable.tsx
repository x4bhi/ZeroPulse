import { useMemo } from 'react'
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from '@tanstack/react-table'
import { Bug, CalendarCheck2, ChevronLeft, ChevronRight, Flame, GitBranch, ShieldAlert, Skull } from 'lucide-react'
import { Chip } from '@/components/boardui/base/badges/chip'
import { Button } from '@/components/boardui/base/buttons/button'
import { cx } from '@/utils/cx'
import type { CveListResponse, CveSummary } from '../types/cve'
import { formatEpss, formatShortDate, severityBadgeClass, summarizeCompleteSentences } from '../utils/format'
import { GlassSelect } from './GlassDropdown'

interface CveTableProps {
  data: CveListResponse | null
  loading: boolean
  selectedCveId: string | null
  onSelectCve: (cveId: string) => void
  onPageChange: (page: number) => void
  onPageSizeChange: (pageSize: number) => void
  onOpenSync: () => void
}

const columnHelper = createColumnHelper<CveSummary>()

function buildPageNumbers(current: number, total: number, sibling = 1): (number | 'dots')[] {
  const range = (s: number, e: number) => Array.from({ length: e - s + 1 }, (_, i) => s + i)
  if (total <= sibling * 2 + 5) return range(1, total)
  const left = Math.max(current - sibling, 1)
  const right = Math.min(current + sibling, total)
  const showLeft = left > 2
  const showRight = right < total - 2
  if (!showLeft && showRight) return [...range(1, 3 + 2 * sibling), 'dots', total]
  if (showLeft && !showRight) return [1, 'dots', ...range(total - (2 + 2 * sibling), total)]
  return [1, 'dots', ...range(left, right), 'dots', total]
}

export function CveTable({
  data,
  loading,
  selectedCveId,
  onSelectCve,
  onPageChange,
  onPageSizeChange,
  onOpenSync,
}: CveTableProps) {
  const columns = useMemo(
    () => [
      columnHelper.accessor('cve_id', {
        header: 'CVE ID & Signals',
        cell: (info) => {
          const row = info.row.original
          return (
            <div className="min-w-[180px] max-w-[260px] space-y-1.5">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="whitespace-nowrap rounded-md border border-border-button-default bg-background-tertiary-default px-2 py-0.5 font-mono text-body-2-semibold text-accent-ink">
                  {row.cve_id}
                </span>
                {row.is_kev && (
                  <Chip variant="caption" color="orange" className="gap-0.5 rounded-full px-2 py-0.5 font-mono font-semibold">
                    <Flame aria-hidden="true" className="size-2.5 shrink-0" /> KEV
                  </Chip>
                )}
                {row.kev_ransomware && (
                  <Chip variant="caption" color="rose" className="gap-0.5 rounded-full px-2 py-0.5 font-mono font-semibold">
                    <Skull aria-hidden="true" className="size-2.5 shrink-0" /> RANSOM
                  </Chip>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-xs text-text-secondary">
                <span className="whitespace-nowrap rounded-full border border-border-button-default bg-background-tertiary-default px-2 py-0.5 font-mono text-[11px] uppercase text-text-secondary">
                  {row.source_origin}
                </span>
                {row.ssvc_decision && (
                  <Chip
                    variant="caption"
                    color={row.ssvc_decision === 'Act' ? 'rose' : row.ssvc_decision === 'Attend' ? 'orange' : 'neutral'}
                    className="rounded-full px-2 py-0.5 font-mono font-semibold"
                  >
                    SSVC:{row.ssvc_decision}
                  </Chip>
                )}
                {row.cwes.slice(0, 2).map((cwe) => (
                  <Chip
                    key={cwe}
                    variant="caption"
                    color="yellow"
                    className="rounded-full border border-amber-500/25 px-2 py-0.5 font-mono"
                  >
                    {cwe}
                  </Chip>
                ))}
              </div>
              {row.advisories.length > 0 && (
                <div className="flex flex-wrap items-center gap-1 text-[11px]">
                  {row.advisories.slice(0, 2).map((adv) => (
                    <Chip
                      key={adv}
                      variant="caption"
                      color="lime"
                      className="max-w-full justify-start whitespace-normal break-words rounded-full px-2 py-0.5 text-left font-mono leading-snug"
                    >
                      {adv}
                    </Chip>
                  ))}
                  {row.advisories.length > 2 && (
                    <span className="font-mono text-text-tertiary">+{row.advisories.length - 2}</span>
                  )}
                </div>
              )}
            </div>
          )
        },
      }),
      columnHelper.accessor('description', {
        header: 'Summary & Affected Stack',
        cell: (info) => {
          const row = info.row.original
          const headline = summarizeCompleteSentences(
            row.title || row.description || 'No description provided yet.',
            165,
            210
          )
          return (
            <div className="min-w-[280px] max-w-2xl space-y-2">
              <p className="break-words text-[13.5px] leading-relaxed text-text-primary">{headline}</p>
              {(row.vendors.length > 0 || row.products.length > 0) && (
                <div className="flex flex-wrap gap-1.5">
                  {row.vendors.slice(0, 2).map((v) => (
                    <span
                      key={`v-${v}`}
                      title={v}
                      className="inline-block max-w-full whitespace-normal break-words rounded-full border border-border-button-default bg-background-tertiary-default px-2.5 py-0.5 text-left font-mono text-[11px] leading-snug text-text-secondary"
                    >
                      {v}
                    </span>
                  ))}
                  {row.products.slice(0, 3).map((p) => (
                    <span
                      key={`p-${p}`}
                      title={p}
                      className="inline-block max-w-full whitespace-normal break-words rounded-full border border-accent-solid/30 bg-status-cyan-background px-2.5 py-0.5 text-left font-mono text-[11px] leading-snug text-accent-ink"
                    >
                      {p}
                    </span>
                  ))}
                </div>
              )}
            </div>
          )
        },
      }),
      columnHelper.accessor('cvss_score', {
        header: 'CVSS',
        cell: (info) => {
          const row = info.row.original
          return (
            <div className="flex flex-col items-start gap-1 whitespace-nowrap">
              <span
                className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2.5 py-0.5 font-mono text-[12.5px] font-semibold tabular-nums ${severityBadgeClass(
                  row.severity
                )}`}
              >
                {row.cvss_score !== null ? row.cvss_score.toFixed(1) : '—'} · {row.severity}
              </span>
              {row.cvss_version && (
                <span className="pl-1 font-mono text-xs text-text-tertiary">
                  CVSS v{row.cvss_version}
                </span>
              )}
            </div>
          )
        },
      }),
      columnHelper.accessor('epss_score', {
        header: 'EPSS (30d)',
        cell: (info) => {
          const row = info.row.original
          const pct = row.epss_score !== null ? Math.min(100, row.epss_score * 100) : 0
          return (
            <div className="w-28 space-y-1.5">
              <div className="flex items-center justify-between font-mono text-[13px] tabular-nums">
                <span className={pct >= 50 ? 'font-semibold text-status-rose-ink' : 'text-text-primary'}>
                  {formatEpss(row.epss_score)}
                </span>
                {row.epss_percentile !== null && (
                  <span className="text-xs text-text-tertiary">
                    p{Math.round(row.epss_percentile * 100)}
                  </span>
                )}
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-background-tertiary-default">
                <div
                  className={`h-full rounded-full transition-all ${
                    pct >= 50 ? 'bg-rose-500' : pct >= 15 ? 'bg-amber-500' : 'bg-accent-solid'
                  }`}
                  style={{ width: `${row.epss_score !== null ? Math.max(4, pct) : 0}%` }}
                />
              </div>
            </div>
          )
        },
      }),
      columnHelper.accessor('poc_count', {
        header: 'Exploits / PoC',
        cell: (info) => {
          const row = info.row.original
          if (!row.has_poc) {
            return <span className="text-[13px] text-text-tertiary">—</span>
          }
          return (
            <div className="space-y-1 whitespace-nowrap">
              <Chip variant="caption" color="lime" className="gap-1 rounded-full px-2.5 py-0.5 font-mono font-medium">
                <Bug aria-hidden="true" className="size-3 shrink-0" /> {row.poc_count}
              </Chip>
              <div className="flex gap-1.5 pl-1 font-mono text-[11px] text-text-tertiary">
                {row.has_nuclei && <span className="text-accent-ink">Nuclei</span>}
                {row.has_exploitdb && <span className="text-status-amber-ink">EDB</span>}
              </div>
            </div>
          )
        },
      }),
      columnHelper.accessor('published_at', {
        header: 'Published / Fix Date',
        cell: (info) => {
          const row = info.row.original
          return (
            <div className="space-y-1 whitespace-nowrap font-mono tabular-nums">
              <div className="text-[13px] font-medium text-text-primary">
                Pub: {formatShortDate(row.published_at)}
              </div>
              {row.patched_at ? (
                <div
                  title="Verified vendor advisory / patch release date"
                  className="inline-flex items-center gap-1 text-xs font-semibold text-status-emerald-ink"
                >
                  <CalendarCheck2 aria-hidden="true" className="size-3 shrink-0" />
                  Fix: {formatShortDate(row.patched_at)}
                </div>
              ) : (
                <div
                  title="CVE record metadata modification date (not a verified vendor patch date)"
                  className="text-xs text-text-tertiary"
                >
                  Mod: {formatShortDate(row.modified_at)}
                </div>
              )}
              {row.remediation_status && row.remediation_status !== 'Unpatched' && (
                <div>
                  <Chip
                    variant="caption"
                    color={
                      row.remediation_status === 'Backported'
                        ? 'rose'
                        : row.remediation_status === 'Fixed' || row.remediation_status === 'Patched'
                          ? 'lime'
                          : row.remediation_status === 'Fixed in a Different Release' ||
                              row.remediation_status === 'Affected'
                            ? 'orange'
                            : row.remediation_status === 'Not Affected'
                              ? 'neutral'
                              : 'blue'
                    }
                    className="gap-0.5 rounded-full px-2 py-0.5 font-medium"
                  >
                    {row.remediation_status === 'Backported' && (
                      <GitBranch aria-hidden="true" className="size-2.5 shrink-0" />
                    )}
                    {row.remediation_status}
                  </Chip>
                </div>
              )}
            </div>
          )
        },
      }),
    ],
    []
  )

  const table = useReactTable({
    data: data?.items ?? [],
    columns,
    getCoreRowModel: getCoreRowModel(),
  })

  if (!loading && data && data.total === 0) {
    return (
      <div className="glass-card flex flex-col items-center justify-center rounded-2xl px-6 py-16 text-center">
        <div className="mars-icon-box flex size-12 items-center justify-center">
          <ShieldAlert aria-hidden="true" className="size-5 text-accent-solid" />
        </div>
        <h3 className="mt-4 font-display text-title-3-semibold text-text-primary">
          No CVEs match your current view
        </h3>
        <p className="mt-1.5 max-w-md text-body-regular leading-relaxed text-text-secondary">
          Try relaxing your active filters, searching an exact CVE ID (`CVE-YYYY-NNNN`) for live
          hydration, or syncing upstream feeds.
        </p>
        <Button variant="primary" size="small" onClick={onOpenSync} className="mt-5 px-5">
          Sync Live Intelligence Feeds
        </Button>
      </div>
    )
  }

  return (
    <section className="relative z-10 overflow-visible rounded-2xl border border-border-button-default bg-background-primary-default shadow-card">
      <div className="glass-scroll overflow-x-auto rounded-t-2xl">
        <table className="w-full border-collapse text-left">
          <thead>
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id} className="border-b border-border-table bg-background-secondary-default">
                {hg.headers.map((header) => (
                  <th
                    key={header.id}
                    className="whitespace-nowrap px-4 py-3.5 text-caption-2-semibold uppercase tracking-[0.04em] text-text-secondary"
                  >
                    {flexRender(header.column.columnDef.header, header.getContext())}
                  </th>
                ))}
              </tr>
            ))}
          </thead>
          <tbody className="divide-y divide-border-table/80">
            {table.getRowModel().rows.map((row) => {
              const isSelected = row.original.cve_id === selectedCveId
              return (
                <tr
                  key={row.id}
                  tabIndex={0}
                  aria-selected={isSelected}
                  onClick={() => onSelectCve(row.original.cve_id)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault()
                      onSelectCve(row.original.cve_id)
                    }
                  }}
                  className={cx(
                    'cursor-pointer transition-colors',
                    isSelected
                      ? 'bg-accent-400/[0.07] shadow-[inset_2px_0_0_var(--color-accent-400)]'
                      : 'hover:bg-background-tertiary-default/85',
                  )}
                >
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id} className="px-4 py-4 align-top text-body-2-regular">
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-b-2xl border-t border-separator-border bg-background-secondary-default px-5 py-3.5 text-body-2-regular text-text-secondary">
        <div className="font-mono tabular-nums">
          {!data
            ? 'Loading...'
            : data.total === 0
              ? 'Showing 0 of 0 CVEs'
              : `Showing ${(data.page - 1) * data.page_size + 1}–${Math.min(
                  data.page * data.page_size,
                  data.total,
                )} of ${data.total.toLocaleString()} CVEs`}
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2">
            <span className="text-text-tertiary">Rows:</span>
            <GlassSelect
              value={String(data?.page_size ?? 25)}
              options={[
                { value: '25', label: '25' },
                { value: '50', label: '50' },
                { value: '100', label: '100' },
              ]}
              onChange={(v) => onPageSizeChange(Number(v))}
              ariaLabel="Rows per page"
              align="right"
              dropUp
              mono
              menuClassName="min-w-[84px]"
            />
          </div>

          <div className="flex items-center gap-1.5">
            <Button
              variant="secondary"
              size="small"
              iconOnly
              leadingIcon={ChevronLeft}
              aria-label="Previous page"
              disabled={!data || data.page <= 1}
              onClick={() => data && onPageChange(data.page - 1)}
              className="size-8 rounded-lg"
            />
            {data && data.total_pages > 1 ? (
              <ul className="hidden items-center gap-0.5 sm:flex" aria-label="Page numbers">
                {buildPageNumbers(data.page, data.total_pages, 1).map((item, idx) =>
                  item === 'dots' ? (
                    <li
                      key={`dots-${idx}`}
                      aria-hidden="true"
                      className="flex size-8 items-center justify-center font-mono text-body-2-regular text-text-tertiary"
                    >
                      …
                    </li>
                  ) : (
                    <li key={item}>
                      <button
                        type="button"
                        aria-label={`Go to page ${item}`}
                        aria-current={item === data.page ? 'page' : undefined}
                        onClick={() => onPageChange(item)}
                        className={cx(
                          'flex h-8 min-w-8 items-center justify-center rounded-lg px-2 font-mono text-body-2-medium tabular-nums transition-colors',
                          item === data.page
                            ? 'border border-border-button-hover bg-segmented-control-selected-background font-semibold text-text-primary shadow-xs'
                            : 'text-text-secondary hover:bg-background-tertiary-default hover:text-text-primary',
                        )}
                      >
                        {item}
                      </button>
                    </li>
                  ),
                )}
              </ul>
            ) : null}
            <span
              className={cx(
                'px-2 font-mono text-text-primary tabular-nums',
                data && data.total_pages > 1 && 'sm:hidden',
              )}
            >
              {data ? `${data.page} / ${data.total_pages}` : '1 / 1'}
            </span>
            <Button
              variant="secondary"
              size="small"
              iconOnly
              leadingIcon={ChevronRight}
              aria-label="Next page"
              disabled={!data || data.page >= data.total_pages}
              onClick={() => data && onPageChange(data.page + 1)}
              className="size-8 rounded-lg"
            />
          </div>
        </div>
      </div>
    </section>
  )
}
