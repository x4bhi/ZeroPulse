import { useState } from 'react'
import { ChevronDown, Download, RotateCcw, SlidersHorizontal } from 'lucide-react'
import { Button, ButtonLink } from '@/components/boardui/base/buttons/button'
import { Counter } from '@/components/boardui/base/badges/counter'
import { cx } from '@/utils/cx'
import type { FacetsResponse, FilterState, Severity, SortField } from '../types/cve'
import { api } from '../api/client'
import { hasAnyActiveFilter } from '../utils/format'
import { GlassCombobox, GlassSelect } from './GlassDropdown'

interface FilterBarProps {
  filters: FilterState
  facets: FacetsResponse | null
  onChange: (patch: Partial<FilterState>) => void
  onReset: () => void
}

const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']

const SORT_OPTIONS = [
  { value: 'published_desc', label: 'Newest Published' },
  { value: 'patched_desc', label: 'Vendor Patched Latest' },
  { value: 'remediation_status_asc', label: 'Fix Status Priority' },
  { value: 'modified_desc', label: 'Recently Modified' },
  { value: 'epss_desc', label: 'Highest EPSS %' },
  { value: 'cvss_desc', label: 'Highest CVSS' },
  { value: 'kev_date_desc', label: 'CISA KEV Latest' },
  { value: 'published_asc', label: 'Oldest Published' },
]

const EPSS_OPTIONS = [
  { value: '', label: 'Any' },
  { value: '0.05', label: '>= 5%' },
  { value: '0.1', label: '>= 10%' },
  { value: '0.25', label: '>= 25%' },
  { value: '0.5', label: '>= 50%' },
  { value: '0.75', label: '>= 75%' },
]

const CVSS_OPTIONS = [
  { value: '', label: 'Any' },
  { value: '4', label: '>= 4.0' },
  { value: '7', label: '>= 7.0' },
  { value: '9', label: '>= 9.0' },
]

const SSVC_OPTIONS = [
  { value: '', label: 'Any' },
  { value: 'Act', label: 'Act' },
  { value: 'Attend', label: 'Attend' },
  { value: 'Track*', label: 'Track*' },
  { value: 'Track', label: 'Track' },
]

const DATE_FIELD_OPTIONS = [
  { value: 'published', label: 'Pub' },
  { value: 'patched', label: 'Patched' },
  { value: 'modified', label: 'Mod' },
]

const REMEDIATION_OPTIONS = [
  { value: '', label: 'All Fix States' },
  { value: 'patched_or_backported', label: 'Fixed / Backported' },
  { value: 'Fixed', label: 'Fixed' },
  { value: 'Backported', label: 'Backported' },
  { value: 'Fixed in a Different Release', label: 'Fixed in a Different Release' },
  { value: 'Affected', label: 'Affected' },
  { value: 'Not Affected', label: 'Not Affected' },
  { value: 'Advisory Available', label: 'Advisory Available' },
  { value: 'Will Not Fix', label: 'Will Not Fix' },
  { value: 'Fix Deferred', label: 'Fix Deferred' },
  { value: 'Out of Support Scope', label: 'Out of Support Scope' },
  { value: 'Under Investigation', label: 'Under Investigation' },
  { value: 'unpatched', label: 'Unpatched / No Data' },
]

const VENDOR_CATEGORY_OPTIONS = [
  { value: '', label: 'All Vendor Groups' },
  { value: 'Red Hat', label: 'Red Hat' },
  { value: 'OS', label: 'OS Vendors' },
  { value: 'HPE', label: 'HPE Hardware/FW' },
  { value: 'Dell', label: 'Dell Hardware/FW' },
  { value: 'Other', label: 'Other Vendors' },
]

export function FilterBar({ filters, facets, onChange, onReset }: FilterBarProps) {
  const advancedCount = [
    filters.minEpss !== null,
    filters.minCvss !== null,
    Boolean(filters.vendor),
    Boolean(filters.product),
    Boolean(filters.ecosystem),
    Boolean(filters.cwe),
    Boolean(filters.ssvc),
    Boolean(filters.country),
    Boolean(filters.remediationStatus),
    Boolean(filters.advisoryType),
    Boolean(filters.vendorCategory),
    Boolean(filters.dateFrom),
    Boolean(filters.dateTo),
    filters.hasNuclei,
  ].filter(Boolean).length

  const [showAdvanced, setShowAdvanced] = useState(true)

  const toggleSeverity = (sev: Severity) => {
    const exists = filters.severities.includes(sev)
    const next = exists
      ? filters.severities.filter((s) => s !== sev)
      : [...filters.severities, sev]
    onChange({ severities: next })
  }

  const hasActiveFilters = hasAnyActiveFilter(filters)

  const capFirst = (s: string) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s)

  const ecosystemOptions = [
    { value: '', label: 'All Ecosystems' },
    ...(facets?.ecosystems ?? []).map((e) => ({
      value: e.name,
      label: capFirst(e.name),
      count: e.count,
    })),
  ]

  const vendorOptions = (facets?.vendors ?? []).map((v) => ({
    value: capFirst(v.name),
    label: capFirst(v.name),
    count: v.count,
  }))

  const productOptions = (facets?.products ?? []).map((p) => ({
    value: capFirst(p.name),
    label: capFirst(p.name),
    count: p.count,
  }))

  const cweOptions = (facets?.cwes ?? []).map((c) => ({
    value: c.name.toUpperCase(),
    label: c.name.toUpperCase(),
    count: c.count,
  }))

  const advisoryTypeOptions = [
    { value: '', label: 'All Advisory Types' },
    ...(facets?.advisory_types ?? []).map((a) => ({
      value: a.name,
      label: a.name,
      count: a.count,
    })),
  ]

  return (
    <section
      aria-label="Vulnerability filters"
      className="glass-card relative z-20 rounded-2xl p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div role="group" aria-label="Filter by severity" className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1.5 text-caption-2-semibold uppercase tracking-[0.08em] text-text-tertiary">
            Severity
          </span>
          {SEVERITIES.map((sev) => {
            const active = filters.severities.includes(sev)
            const activeStyles: Record<Severity, string> = {
              CRITICAL: 'border-rose-400/60 bg-status-rose-background text-status-rose-ink',
              HIGH: 'border-amber-400/60 bg-status-orange-background text-status-amber-ink',
              MEDIUM: 'border-sky-400/60 bg-status-blue-background text-status-blue-text',
              LOW: 'border-accent-solid/50 bg-status-cyan-background text-accent-ink',
              NONE: 'border-border-button-hover bg-background-tertiary-hover text-text-primary',
              UNKNOWN: 'border-border-button-hover bg-background-tertiary-hover text-text-primary',
            }
            return (
              <button
                key={sev}
                type="button"
                aria-pressed={active}
                onClick={() => toggleSeverity(sev)}
                className={cx(
                  'inline-flex h-8 items-center whitespace-nowrap rounded-lg border px-3 font-mono text-caption-1-medium transition-colors',
                  active
                    ? activeStyles[sev]
                    : 'border-border-button-default bg-background-secondary-default text-text-secondary hover:border-border-button-hover hover:bg-background-tertiary-default hover:text-text-primary',
                )}
              >
                {sev}
              </button>
            )
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="small"
            aria-expanded={showAdvanced}
            onClick={() => setShowAdvanced((v) => !v)}
            className={cx(
              'h-8 rounded-lg px-3',
              (showAdvanced || advancedCount > 0) && 'border-accent-solid/50 text-accent-ink',
            )}
          >
            <span className="inline-flex items-center gap-1.5">
              <SlidersHorizontal aria-hidden="true" className="size-3.5 shrink-0" />
              <span>Filters</span>
              {advancedCount > 0 && (
                <Counter className="rounded-full bg-accent-solid/15 px-1.5 font-mono text-accent-ink">
                  {advancedCount}
                </Counter>
              )}
              <ChevronDown
                aria-hidden="true"
                className={cx('size-3.5 shrink-0 transition-transform', showAdvanced && 'rotate-180')}
              />
            </span>
          </Button>

          <GlassSelect
            value={filters.sort}
            options={SORT_OPTIONS}
            onChange={(val) => onChange({ sort: val as SortField })}
            prefix="Sort:"
            ariaLabel="Sort CVEs"
            align="right"
            menuClassName="min-w-[196px]"
          />

          <ButtonLink
            variant="secondary"
            size="small"
            href={api.getExportUrl(filters, 'csv')}
            className="h-8 rounded-lg px-3"
          >
            <span className="inline-flex items-center gap-1.5">
              <Download aria-hidden="true" className="size-3.5 shrink-0 text-text-tertiary" />
              CSV
            </span>
          </ButtonLink>
          <ButtonLink
            variant="secondary"
            size="small"
            href={api.getExportUrl(filters, 'json')}
            className="h-8 rounded-lg px-3"
          >
            <span className="inline-flex items-center gap-1.5">
              <Download aria-hidden="true" className="size-3.5 shrink-0 text-text-tertiary" />
              JSON
            </span>
          </ButtonLink>

          <Button
            variant={hasActiveFilters ? 'ghost' : 'secondary'}
            size="small"
            onClick={onReset}
            disabled={!hasActiveFilters}
            aria-label="Clear All Filters"
            className={cx(
              'h-8 rounded-lg px-3',
              hasActiveFilters &&
                'border border-accent-solid/45 bg-accent-solid/15 text-accent-ink hover:bg-accent-solid/25 hover:text-text-primary',
            )}
          >
            <span className="inline-flex items-center gap-1.5">
              <RotateCcw aria-hidden="true" className="size-3.5 shrink-0" />
              Clear All Filters
            </span>
          </Button>
        </div>
      </div>

      {showAdvanced && (
        <div className="mt-3.5 grid grid-cols-1 gap-2 border-t border-separator-border/75 pt-3.5 min-[460px]:grid-cols-2 md:grid-cols-3 lg:grid-cols-4 xl:flex xl:flex-wrap xl:items-center">
          <button
            type="button"
            aria-pressed={filters.hasNuclei}
            onClick={() => onChange({ hasNuclei: !filters.hasNuclei })}
            className={cx(
              'inline-flex h-8 items-center justify-center whitespace-nowrap rounded-lg border px-3 text-body-2-medium transition-colors',
              filters.hasNuclei
                ? 'border-accent-solid/55 bg-accent-solid/15 text-accent-ink'
                : 'border-border-button-default bg-background-secondary-default text-text-secondary hover:border-border-button-hover hover:bg-background-tertiary-default hover:text-text-primary',
            )}
          >
            Nuclei Template
          </button>

          <GlassSelect
            value={filters.minEpss === null ? '' : String(filters.minEpss)}
            options={EPSS_OPTIONS}
            onChange={(v) => onChange({ minEpss: v === '' ? null : Number(v) })}
            prefix="EPSS:"
            ariaLabel="Minimum EPSS"
            mono
            menuClassName="min-w-[136px]"
          />

          <GlassSelect
            value={filters.minCvss === null ? '' : String(filters.minCvss)}
            options={CVSS_OPTIONS}
            onChange={(v) => onChange({ minCvss: v === '' ? null : Number(v) })}
            prefix="CVSS:"
            ariaLabel="Minimum CVSS"
            mono
            menuClassName="min-w-[136px]"
          />

          <GlassSelect
            value={filters.ssvc}
            options={SSVC_OPTIONS}
            onChange={(v) => onChange({ ssvc: v })}
            prefix="SSVC:"
            ariaLabel="Filter by SSVC"
            mono
            menuClassName="min-w-[136px]"
          />

          <GlassSelect
            value={filters.ecosystem}
            options={ecosystemOptions}
            onChange={(v) => onChange({ ecosystem: v })}
            placeholder="All Ecosystems"
            ariaLabel="Filter by Ecosystem"
            menuClassName="min-w-[190px]"
          />

          <GlassCombobox
            value={filters.vendor}
            options={vendorOptions}
            onChange={(v) => onChange({ vendor: v })}
            placeholder="Vendor..."
            ariaLabel="Filter by Vendor"
            widthClassName="w-full xl:w-36"
          />

          <GlassCombobox
            value={filters.product}
            options={productOptions}
            onChange={(v) => onChange({ product: v })}
            placeholder="Product / Pkg..."
            ariaLabel="Filter by Product"
            widthClassName="w-full xl:w-40"
          />

          <GlassCombobox
            value={filters.cwe}
            options={cweOptions}
            onChange={(v) => onChange({ cwe: v })}
            placeholder="CWE-79..."
            ariaLabel="Filter by CWE"
            mono
            widthClassName="w-full xl:w-32"
          />

          <GlassSelect
            value={filters.vendorCategory}
            options={VENDOR_CATEGORY_OPTIONS}
            onChange={(v) => onChange({ vendorCategory: v })}
            placeholder="All Vendor Groups"
            ariaLabel="Filter by Vendor Category"
            menuClassName="min-w-[170px]"
          />

          <GlassSelect
            value={filters.advisoryType}
            options={advisoryTypeOptions}
            onChange={(v) => onChange({ advisoryType: v })}
            placeholder="All Advisory Types"
            ariaLabel="Filter by Advisory Type"
            menuClassName="min-w-[180px]"
          />

          <GlassSelect
            value={filters.remediationStatus}
            options={REMEDIATION_OPTIONS}
            onChange={(v) => onChange({ remediationStatus: v })}
            placeholder="All Fix States"
            ariaLabel="Filter by Remediation Status"
            menuClassName="min-w-[210px]"
          />

          <div className="flex max-w-full flex-wrap items-center gap-1.5 min-[460px]:col-span-2 md:col-span-3 lg:col-span-2 xl:col-span-1">
            <GlassSelect
              value={filters.dateField}
              options={DATE_FIELD_OPTIONS}
              onChange={(v) => onChange({ dateField: v as 'published' | 'modified' | 'patched' })}
              ariaLabel="Date Field"
              menuClassName="min-w-[96px]"
            />
            <div className="glass-input flex min-h-8 max-w-full flex-wrap items-center gap-1.5 rounded-lg px-2.5 py-0.5 sm:px-3">
              <input
                type="date"
                value={filters.dateFrom}
                onChange={(e) => onChange({ dateFrom: e.target.value })}
                aria-label="Date from"
                className="min-w-0 bg-transparent font-mono text-[13px] text-text-primary focus:outline-none"
              />
              <span className="text-text-tertiary">–</span>
              <input
                type="date"
                value={filters.dateTo}
                onChange={(e) => onChange({ dateTo: e.target.value })}
                aria-label="Date to"
                className="min-w-0 bg-transparent font-mono text-[13px] text-text-primary focus:outline-none"
              />
            </div>
          </div>
        </div>
      )}
    </section>
  )
}
