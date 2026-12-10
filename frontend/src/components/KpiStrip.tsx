import { Activity, Bug, Flame, ShieldAlert, TrendingUp } from 'lucide-react'
import { cx } from '@/utils/cx'
import type { KpiStats } from '../types/cve'
import { InfoTip } from './InfoTip'

interface KpiStripProps {
  kpi: KpiStats | null
  loading: boolean
  onQuickFilter: (kind: 'all' | 'critical' | 'kev' | 'high_epss' | 'poc') => void
}

export function KpiStrip({ kpi, loading, onQuickFilter }: KpiStripProps) {
  const cards = [
    {
      key: 'all' as const,
      label: 'Total CVEs',
      tip: 'All matching vulnerability records. Shows how many have vendor advisories or backported OS fixes linked.',
      value: kpi ? kpi.total_cves.toLocaleString() : '—',
      sub: kpi
        ? `${kpi.advisory_count.toLocaleString()} w/ Advisories · ${kpi.backported_count.toLocaleString()} Backported`
        : 'All tracked vendor flaws',
      icon: Activity,
      dot: 'bg-accent-solid',
      hover: 'hover:border-accent-solid/50',
      iconBox: 'border-accent-solid/25 bg-accent-solid/10 text-accent-solid',
    },
    {
      key: 'critical' as const,
      label: 'Crit + High',
      tip: 'Flaws rated Critical (9.0–10.0) or High (7.0–8.9) — high potential impact if exploited.',
      value: kpi ? (kpi.critical_count + kpi.high_count).toLocaleString() : '—',
      sub: kpi
        ? `${kpi.critical_count.toLocaleString()} Crit · ${kpi.high_count.toLocaleString()} High impact`
        : 'CVSS >= 7.0',
      icon: ShieldAlert,
      dot: 'bg-rose-400',
      hover: 'hover:border-rose-400/50',
      iconBox: 'border-rose-500/25 bg-rose-500/12 text-status-rose-ink',
    },
    {
      key: 'kev' as const,
      label: 'CISA KEV',
      tip: 'Official US CISA list of flaws confirmed to be actively attacked in the real world.',
      value: kpi ? kpi.kev_count.toLocaleString() : '—',
      sub: kpi
        ? `${kpi.ransomware_kev_count.toLocaleString()} Ransomware · Active attacks`
        : 'Active exploits',
      icon: Flame,
      dot: 'bg-amber-400',
      hover: 'hover:border-amber-400/50',
      iconBox: 'border-amber-500/25 bg-amber-500/12 text-status-amber-ink',
    },
    {
      key: 'high_epss' as const,
      label: 'EPSS >= 50%',
      tip: 'Probability (>= 50%) that attackers will try to exploit the flaw within the next 30 days.',
      value: kpi ? kpi.high_epss_count.toLocaleString() : '—',
      sub: 'High 30d exploit likelihood',
      icon: TrendingUp,
      dot: 'bg-sky-400',
      hover: 'hover:border-sky-400/50',
      iconBox: 'border-sky-500/25 bg-sky-500/12 text-status-sky-ink',
    },
    {
      key: 'poc' as const,
      label: 'Public PoCs',
      tip: 'Vulnerabilities with public Proof-of-Concept exploit scripts or automated Nuclei detection checks.',
      value: kpi ? kpi.poc_count.toLocaleString() : '—',
      sub: kpi ? `${kpi.nuclei_count.toLocaleString()} Nuclei checks available` : 'PoCs & templates',
      icon: Bug,
      dot: 'bg-emerald-400',
      hover: 'hover:border-emerald-400/50',
      iconBox: 'border-emerald-500/25 bg-emerald-500/12 text-status-emerald-ink',
    },
  ]

  return (
    <section
      aria-label="Key vulnerability metrics"
      className="grid grid-cols-1 gap-4 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-5"
    >
      {cards.map((c) => {
        const Icon = c.icon
        return (
          <div
            key={c.key}
            className={cx(
              'group relative flex min-w-0 flex-col justify-between rounded-2xl border border-border-button-default bg-background-primary-default p-4 text-left shadow-card transition-all duration-150 hover:bg-background-primary-hover motion-safe:hover:-translate-y-0.5 lg:p-3.5 xl:p-5',
              c.hover,
              loading && 'opacity-75',
            )}
          >
            <button
              type="button"
              aria-label={`Filter by ${c.label}`}
              onClick={() => onQuickFilter(c.key)}
              className="absolute inset-0 z-0 rounded-2xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400"
            />
            <div className="pointer-events-none relative z-10 flex min-w-0 items-center justify-between gap-1.5">
              <div className="flex min-w-0 items-center gap-2">
                <span className={cx('flex size-8 shrink-0 items-center justify-center rounded-lg border lg:size-7 xl:size-9', c.iconBox)}>
                  <Icon aria-hidden="true" className="size-4 shrink-0 lg:size-3.5 xl:size-4" />
                </span>
                <span className="truncate text-body-2-medium text-text-secondary group-hover:text-text-primary lg:text-caption-1-semibold xl:text-body-2-medium">
                  {c.label}
                </span>
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <span aria-hidden="true" className={cx('hidden size-1.5 rounded-full xl:inline-block', c.dot)} />
                <span className="pointer-events-auto relative z-20 inline-flex items-center">
                  <InfoTip label={c.label} text={c.tip} />
                </span>
              </div>
            </div>
            <div
              aria-live="polite"
              className="pointer-events-none relative z-10 mt-3.5 truncate font-mono text-2xl font-semibold tracking-tight text-text-primary tabular-nums sm:text-[28px]"
            >
              {c.value}
            </div>
            <div className="pointer-events-none relative z-10 mt-2.5 border-t border-separator-border/75 pt-2.5 break-words text-caption-1-regular leading-snug text-text-tertiary group-hover:text-text-secondary">
              {c.sub}
            </div>
          </div>
        )
      })}
    </section>
  )
}
