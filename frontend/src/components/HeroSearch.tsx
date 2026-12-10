import { useState, type RefObject } from 'react'
import {
  Bug,
  ChevronsRight,
  Flame,
  RotateCcw,
  Search,
  ShieldAlert,
  Skull,
  TrendingUp,
  X,
  Zap,
} from 'lucide-react'
import { Button } from '@/components/boardui/base/buttons/button'
import { Chip } from '@/components/boardui/base/badges/chip'
import { InputBase } from '@/components/boardui/base/input/input'
import { Kbd } from '@/components/boardui/base/kbd/kbd'
import { SpinnerGlyph } from '@/components/boardui/base/spinner/spinner'
import { cx } from '@/utils/cx'
import type { FilterState, KpiStats } from '../types/cve'
import { extractCveIds, hasAnyActiveFilter } from '../utils/format'

interface HeroSearchProps {
  filters: FilterState
  totalCount: number | null
  kpi: KpiStats | null
  loading: boolean
  onChange: (patch: Partial<FilterState>) => void
  onReset: () => void
  onOpenCommandPalette: () => void
  searchInputRef?: RefObject<HTMLInputElement | null>
}

export function HeroSearch({
  filters,
  totalCount,
  kpi,
  loading,
  onChange,
  onReset,
  onOpenCommandPalette,
  searchInputRef,
}: HeroSearchProps) {
  const [insightIdx, setInsightIdx] = useState(0)
  const detectedCveIds = extractCveIds(filters.q)
  const anyActive = hasAnyActiveFilter(filters)

  const insights = [
    {
      label: 'Fix Coverage',
      prefix: kpi ? `${kpi.advisory_count.toLocaleString()} CVEs` : 'Verified Fixes',
      body: kpi
        ? `with vendor fixes (${kpi.backported_count.toLocaleString()} backported).`
        : 'with vendor advisories and verified builds.',
      actionLabel: 'Patched Only',
      onAction: () => onChange({ remediationStatus: 'patched_or_backported' }),
    },
    {
      label: 'Active Exploits',
      prefix: kpi ? `${kpi.kev_count.toLocaleString()} KEV` : 'CISA KEV',
      body: kpi
        ? `confirmed exploited (${kpi.ransomware_kev_count.toLocaleString()} ransomware).`
        : 'flaws with confirmed real-world exploitation.',
      actionLabel: 'Filter KEV',
      onAction: () => onChange({ kev: true }),
    },
    {
      label: 'High Risk',
      prefix: kpi ? `${(kpi.critical_count + kpi.high_count).toLocaleString()} Crit/High` : 'Crit + High',
      body: kpi
        ? `flaws (${kpi.poc_count.toLocaleString()} PoCs · ${kpi.nuclei_count.toLocaleString()} Nuclei).`
        : 'critical & high severity vulnerabilities.',
      actionLabel: 'High Impact',
      onAction: () => onChange({ severities: ['CRITICAL', 'HIGH'] }),
    },
  ]
  const currentInsight = insights[insightIdx % insights.length]

  const quickChips = [
    {
      label: 'KEV',
      icon: Flame,
      active: filters.kev === true,
      activeStyle: 'border-amber-500/55 bg-status-orange-background text-status-amber-ink',
      onClick: () => onChange({ kev: filters.kev === true ? null : true }),
    },
    {
      label: 'Ransomware',
      icon: Skull,
      active: filters.ransomware,
      activeStyle: 'border-rose-500/55 bg-status-rose-background text-status-rose-ink',
      onClick: () => onChange({ ransomware: !filters.ransomware }),
    },
    {
      label: 'EPSS >= 50%',
      icon: TrendingUp,
      active: filters.minEpss === 0.5,
      activeStyle: 'border-sky-500/55 bg-status-blue-background text-status-sky-ink',
      onClick: () =>
        onChange({
          minEpss: filters.minEpss === 0.5 ? null : 0.5,
          sort: filters.minEpss === 0.5 ? 'published_desc' : 'epss_desc',
        }),
    },
    {
      label: 'PoC',
      icon: Bug,
      active: filters.hasPoc === true,
      activeStyle: 'border-emerald-500/55 bg-status-lime-background text-status-emerald-ink',
      onClick: () => onChange({ hasPoc: filters.hasPoc === true ? null : true }),
    },
    {
      label: 'SSVC: Act',
      icon: ShieldAlert,
      active: filters.ssvc.toLowerCase() === 'act',
      activeStyle: 'border-accent-solid/60 bg-status-cyan-background text-accent-ink',
      onClick: () => onChange({ ssvc: filters.ssvc.toLowerCase() === 'act' ? '' : 'Act' }),
    },
  ]

  return (
    <section
      id="hero-search"
      aria-labelledby="hero-title"
      className="glass-card relative scroll-mt-24 rounded-2xl p-4 sm:p-6"
    >
      <div className="grid grid-cols-1 items-stretch gap-5 lg:grid-cols-[1.25fr_0.75fr]">
        <div className="flex min-w-0 flex-col justify-between space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="inline-flex items-center gap-2 text-caption-2-medium uppercase tracking-[0.12em] text-text-tertiary">
                <span aria-hidden="true" className="size-1.5 rounded-full bg-accent-400" />
                Live CVE Radar
              </p>
              <div className="mt-1 flex flex-wrap items-center gap-2.5">
                <h1
                  id="hero-title"
                  className="font-display text-title-2-semibold tracking-[-0.02em] text-text-primary sm:text-title-1-semibold"
                >
                  CVE Overview
                </h1>
                {totalCount !== null && (
                  <Chip
                    aria-live="polite"
                    variant="caption"
                    color="neutral"
                    className="gap-1.5 rounded-full border border-border-button-default px-2.5 py-0.5 font-mono tabular-nums"
                  >
                    <span aria-hidden="true" className="size-1.5 rounded-full bg-accent-400" />
                    {totalCount.toLocaleString()} CVEs
                  </Chip>
                )}
              </div>
            </div>
          </div>

          <div className="min-w-0">
            <label htmlFor="hero-cve-search" className="sr-only">
              Search CVE ID or multiple CVE IDs, vendor, product, or CWE
            </label>
            <InputBase
              id="hero-cve-search"
              ref={searchInputRef}
              type="text"
              value={filters.q}
              onChange={(e) => onChange({ q: e.target.value })}
              placeholder="CVE, vendor, product, or CWE..."
              fieldClassName="rounded-lg border border-border-button-default bg-background-secondary-default px-2.5"
              className="px-0 text-body-2-regular text-text-primary"
              leadingAddon={<Search aria-hidden="true" className="ms-1 size-4 shrink-0 text-text-tertiary" />}
              trailingAddon={
                <div className="flex shrink-0 items-center gap-1.5">
                  {detectedCveIds.length > 1 && (
                    <Chip
                      aria-live="polite"
                      variant="caption"
                      color="cyan"
                      className="rounded-full border border-accent-400/40 px-2.5 py-0.5 font-mono font-semibold tabular-nums"
                    >
                      {detectedCveIds.length} CVEs
                    </Chip>
                  )}
                  {loading && (
                    <SpinnerGlyph aria-label="Searching CVEs" size="xs" className="me-1 text-accent-solid" />
                  )}
                  {filters.q && (
                    <button
                      type="button"
                      onClick={() => onChange({ q: '' })}
                      aria-label="Clear search"
                      className="rounded-md p-1 text-text-secondary transition-colors hover:bg-background-tertiary-default hover:text-text-primary"
                    >
                      <X aria-hidden="true" className="size-4" />
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={onOpenCommandPalette}
                    aria-label="Open quick jump command palette"
                    className="hidden sm:inline-flex"
                  >
                    <Kbd className="px-2 py-0.5 font-mono text-[11px] hover:text-text-primary">
                      Ctrl+K
                    </Kbd>
                  </button>
                </div>
              }
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {quickChips.map((chip) => {
              const Icon = chip.icon
              return (
                <button
                  key={chip.label}
                  type="button"
                  aria-pressed={chip.active}
                  onClick={chip.onClick}
                  className={cx(
                    'inline-flex h-8 items-center gap-1.5 whitespace-nowrap rounded-lg border px-3 text-caption-1-medium transition-colors',
                    chip.active
                      ? chip.activeStyle
                      : 'border-border-button-default bg-background-secondary-default text-text-secondary hover:border-border-button-hover hover:bg-background-tertiary-default hover:text-text-primary',
                  )}
                >
                  <Icon aria-hidden="true" className="size-3.5 shrink-0" />
                  <span>{chip.label}</span>
                </button>
              )
            })}
            {anyActive && (
              <Button
                variant="ghost"
                size="xs"
                onClick={onReset}
                aria-label="Clear All Filters"
                className="h-8 rounded-lg border border-accent-solid/45 bg-status-cyan-background px-3 text-caption-1-medium text-accent-ink hover:opacity-90"
              >
                <span className="inline-flex items-center gap-1.5">
                  <RotateCcw aria-hidden="true" className="size-3.5 shrink-0" />
                  Clear All Filters
                </span>
              </Button>
            )}
          </div>
        </div>

        <div className="ember-spotlight relative flex min-w-0 flex-col justify-between rounded-xl p-4 sm:p-5">
          <div aria-hidden="true" className="pointer-events-none absolute inset-0 overflow-hidden rounded-xl">
            <div className="radar-orbit absolute right-0 top-0 size-36 translate-x-10 -translate-y-10 opacity-45">
              <span className="absolute left-3 top-7 size-2 rounded-full bg-accent-solid shadow-[0_0_8px_2px_rgba(34,211,238,0.55)]" />
            </div>
            <div className="radar-orbit-inner absolute right-0 top-0 size-20 translate-x-4 -translate-y-4 opacity-40" />
          </div>

          <div className="relative z-10 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-2 text-caption-1-semibold uppercase tracking-[0.08em] text-accent-ink">
                <span className="mars-icon-box flex size-7 items-center justify-center">
                  <Zap aria-hidden="true" className="size-3.5 text-accent-solid" />
                </span>
                Insights · {currentInsight.label}
              </span>
              <button
                type="button"
                onClick={() => setInsightIdx((idx) => (idx + 1) % insights.length)}
                aria-label="Cycle live radar insight"
                title="Next radar insight"
                className="inline-flex size-7 items-center justify-center rounded-lg border border-border-button-default bg-background-secondary-default text-accent-ink transition hover:border-accent-solid/50 hover:bg-background-tertiary-default"
              >
                <ChevronsRight aria-hidden="true" className="size-3.5" />
              </button>
            </div>

            <p className="text-body-2-regular leading-relaxed text-text-prose">
              <span className="font-mono font-semibold text-accent-ink tabular-nums">
                {currentInsight.prefix}
              </span>{' '}
              {currentInsight.body}
            </p>
          </div>

          <div className="relative z-10 mt-4 flex items-center justify-between gap-2 border-t border-separator-border/75 pt-3">
            <div className="flex items-center gap-1.5">
              {insights.map((ins, i) => (
                <button
                  key={ins.label}
                  type="button"
                  aria-label={`Show ${ins.label} insight`}
                  aria-pressed={insightIdx === i}
                  onClick={() => setInsightIdx(i)}
                  className={cx(
                    'h-1.5 rounded-full transition-all',
                    insightIdx === i ? 'w-5 bg-accent-solid' : 'w-2 bg-border-button-hover hover:bg-text-tertiary',
                  )}
                />
              ))}
            </div>
            <Button
              variant="ghost"
              size="xs"
              onClick={currentInsight.onAction}
              className="h-7 rounded-lg border border-accent-solid/40 bg-status-cyan-background px-3 text-caption-1-semibold text-accent-ink hover:bg-accent-700 hover:text-text-white"
            >
              {currentInsight.actionLabel}
            </Button>
          </div>
        </div>
      </div>
    </section>
  )
}
