import { useMemo } from 'react'
import { BarChart3, Building2, Crosshair } from 'lucide-react'
import { useThemeMode } from '@/components/boardui/application/theme/theme-toggle'
import type { AnalyticsResponse } from '../types/cve'
import { EChartBox } from './EChartBox'
import { severityBarColor, summarizeCompleteSentences } from '../utils/format'

interface AnalyticsRowProps {
  analytics: AnalyticsResponse | null
  onSelectCve: (cveId: string) => void
  onFilterVendor: (vendor: string) => void
  onFilterCwe: (cwe: string) => void
}

export function AnalyticsRow({
  analytics,
  onSelectCve,
  onFilterVendor,
  onFilterCwe,
}: AnalyticsRowProps) {
  const theme = useThemeMode()
  const isDark = theme === 'dark'

  const volumeTotal = useMemo(() => {
    const series = analytics?.volume_series ?? []
    return series.reduce((acc, s) => acc + s.total, 0)
  }, [analytics])

  const volumeOption = useMemo(() => {
    const series = analytics?.volume_series ?? []
    return {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'axis',
        axisPointer: { type: 'shadow' },
        backgroundColor: isDark ? '#1f1f1f' : '#ffffff',
        borderColor: isDark ? '#515151' : '#cbd5e1',
        textStyle: { color: isDark ? '#f5f4ef' : '#0f172a', fontSize: 12 },
      },
      legend: {
        top: 0,
        right: 0,
        textStyle: { color: isDark ? '#d8d6d0' : '#334155', fontSize: 11.5 },
        itemWidth: 10,
        itemHeight: 10,
      },
      grid: { left: 40, right: 10, top: 30, bottom: 20 },
      xAxis: {
        type: 'category',
        data: series.map((s) => s.bucket),
        axisLabel: { color: isDark ? '#b0b0ac' : '#475569', fontSize: 11.5 },
        axisLine: { lineStyle: { color: isDark ? '#383838' : '#cbd5e1' } },
      },
      yAxis: {
        type: 'value',
        axisLabel: { color: isDark ? '#b0b0ac' : '#475569', fontSize: 11.5 },
        splitLine: { lineStyle: { color: isDark ? '#2b2b2b' : '#e2e8f0', type: 'dashed' } },
      },
      series: [
        { name: 'Critical', type: 'bar', stack: 'sev', barMaxWidth: 26, itemStyle: { color: '#f43f5e' }, data: series.map((s) => s.critical) },
        { name: 'High', type: 'bar', stack: 'sev', barMaxWidth: 26, itemStyle: { color: '#f59e0b' }, data: series.map((s) => s.high) },
        { name: 'Medium', type: 'bar', stack: 'sev', barMaxWidth: 26, itemStyle: { color: '#38bdf8' }, data: series.map((s) => s.medium) },
        { name: 'Low', type: 'bar', stack: 'sev', barMaxWidth: 26, itemStyle: { color: '#10b981' }, data: series.map((s) => s.low) },
        {
          name: 'Unknown',
          type: 'bar',
          stack: 'sev',
          barMaxWidth: 26,
          itemStyle: { color: '#52525b', borderRadius: [3, 3, 0, 0] },
          data: series.map((s) => s.unknown),
        },
      ],
    }
  }, [analytics, isDark])

  const scatterOption = useMemo(() => {
    const pts = analytics?.cvss_epss_scatter ?? []
    return {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'item',
        backgroundColor: isDark ? '#1f1f1f' : '#ffffff',
        borderColor: isDark ? '#515151' : '#cbd5e1',
        textStyle: { color: isDark ? '#f5f4ef' : '#0f172a', fontSize: 12 },
        formatter: (p: { data?: { raw?: { cve_id: string; cvss_score: number; epss_score: number; is_kev: boolean; title: string } } }) => {
          const r = p.data?.raw
          if (!r) return ''
          const kevClr = isDark ? '#22d3ee' : '#0e7490'
          const subClr = isDark ? '#e5e4de' : '#334155'
          return `<div style="max-width:260px;white-space:normal"><b>${r.cve_id}</b>${
            r.is_kev ? ` <span style="color:${kevClr}">[KEV]</span>` : ''
          }<br/>CVSS: <b>${r.cvss_score}</b> · EPSS: <b>${(r.epss_score * 100).toFixed(2)}%</b><br/><span style="color:${subClr}">${summarizeCompleteSentences(r.title, 110, 145)}</span></div>`
        },
      },
      grid: { left: 44, right: 16, top: 28, bottom: 34 },
      xAxis: {
        name: 'CVSS',
        nameLocation: 'middle',
        nameGap: 20,
        nameTextStyle: { color: isDark ? '#b0b0ac' : '#475569', fontSize: 11.5 },
        min: 0,
        max: 10,
        axisLabel: { color: isDark ? '#b0b0ac' : '#475569', fontSize: 11.5 },
        axisLine: { lineStyle: { color: isDark ? '#383838' : '#cbd5e1' } },
        splitLine: { lineStyle: { color: isDark ? '#2b2b2b' : '#e2e8f0', type: 'dashed' } },
      },
      yAxis: {
        name: 'EPSS %',
        nameGap: 14,
        nameTextStyle: { color: isDark ? '#b0b0ac' : '#475569', fontSize: 11.5 },
        min: 0,
        max: 100,
        axisLabel: { color: isDark ? '#b0b0ac' : '#475569', fontSize: 11.5 },
        axisLine: { lineStyle: { color: isDark ? '#383838' : '#cbd5e1' } },
        splitLine: { lineStyle: { color: isDark ? '#2b2b2b' : '#e2e8f0', type: 'dashed' } },
      },
      series: [
        {
          type: 'scatter',
          symbolSize: (val: number[]) => (val[2] ? 11 : 7),
          data: pts.map((pt) => ({
            value: [pt.cvss_score, Number((pt.epss_score * 100).toFixed(2)), pt.is_kev ? 1 : 0],
            raw: pt,
            itemStyle: {
              color: pt.is_kev ? (isDark ? '#22d3ee' : '#0e7490') : severityBarColor(pt.severity),
              borderColor: pt.is_kev ? (isDark ? '#cffafe' : '#164e63') : 'transparent',
              borderWidth: pt.is_kev ? 1.5 : 0,
              opacity: 0.88,
            },
          })),
        },
      ],
    }
  }, [analytics, isDark])

  const vendors = analytics?.top_vendors ?? []
  const cwes = analytics?.top_cwes ?? []
  const maxVendor = vendors[0]?.count || 1
  const maxCwe = cwes[0]?.count || 1

  return (
    <section
      aria-label="Vulnerability telemetry and facet analytics"
      className="space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
        <div className="flex items-center gap-2.5">
          <h2 className="font-display text-lg font-semibold tracking-[-0.02em] text-text-primary">
            Threat Intelligence
          </h2>
          <span className="text-xs text-text-tertiary">45-day trend &amp; risk vectors</span>
        </div>
        <span className="rounded-full border border-border-button-default bg-background-tertiary-default px-2.5 py-0.5 font-mono text-[11px] text-text-secondary tabular-nums">
          {(analytics?.cvss_epss_scatter ?? []).length.toLocaleString()} plotted vectors
        </span>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="glass-card flex min-w-0 flex-col overflow-hidden rounded-2xl p-6 hover:border-border-button-hover xl:col-span-5">
          <div className="mb-3 flex shrink-0 items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-3">
              <span className="mars-icon-box flex h-9 w-9 shrink-0 items-center justify-center">
                <BarChart3 aria-hidden="true" className="h-4 w-4 text-accent-solid" />
              </span>
              <div className="min-w-0">
                <h3 className="truncate font-display text-[15px] font-semibold text-text-primary">
                  CVE Volume
                </h3>
                <p className="text-xs text-text-tertiary">Daily disclosure severity split</p>
              </div>
            </div>
            <div className="text-right">
              <div className="text-[11px] text-text-tertiary">45d Window</div>
              <div className="font-mono text-sm font-semibold text-text-primary tabular-nums">
                {volumeTotal.toLocaleString()}
              </div>
            </div>
          </div>
          <EChartBox option={volumeOption} className="h-60 w-full xl:h-auto xl:min-h-[250px] xl:flex-1" />
        </div>

        <div className="glass-card flex min-w-0 flex-col overflow-hidden rounded-2xl p-6 hover:border-border-button-hover xl:col-span-4">
          <div className="mb-3 flex shrink-0 items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-3">
              <span className="mars-icon-box flex h-9 w-9 shrink-0 items-center justify-center">
                <Crosshair aria-hidden="true" className="h-4 w-4 text-accent-solid" />
              </span>
              <div className="min-w-0">
                <h3 className="truncate font-display text-[15px] font-semibold text-text-primary">
                  CVSS × EPSS Breakdown
                </h3>
                <p className="text-xs text-text-tertiary">Severity vs. 30d exploit odds</p>
              </div>
            </div>
            <span className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-accent-solid/35 bg-status-cyan-background px-2.5 py-0.5 text-[11px] font-medium text-accent-ink">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-accent-solid" />
              Cyan = KEV
            </span>
          </div>
          <EChartBox
            option={scatterOption}
            className="h-60 w-full xl:h-auto xl:min-h-[250px] xl:flex-1"
            onPointClick={(params: unknown) => {
              const cveId = (params as { data?: { raw?: { cve_id?: string } } })?.data?.raw?.cve_id
              if (cveId) onSelectCve(cveId)
            }}
          />
        </div>

        <div className="glass-card grid min-w-0 grid-cols-1 gap-5 rounded-2xl p-6 hover:border-border-button-hover sm:grid-cols-2 xl:col-span-3 xl:grid-cols-1">
          <div className="min-w-0">
            <div className="mb-3 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="mars-icon-box flex h-8 w-8 shrink-0 items-center justify-center">
                  <Building2 aria-hidden="true" className="h-3.5 w-3.5 text-accent-solid" />
                </span>
                <h3 className="font-display text-sm font-semibold text-text-primary">
                  Top Vendors
                </h3>
              </div>
              <span className="font-mono text-[11px] text-text-tertiary">Click to filter</span>
            </div>
            <div className="space-y-2.5">
              {vendors.slice(0, 5).map((v) => (
                <button
                  key={v.name}
                  type="button"
                  onClick={() => onFilterVendor(v.name)}
                  className="group flex w-full min-w-0 items-center gap-2 rounded-md text-left text-[13px] transition-colors hover:text-accent-ink"
                >
                  <span className="w-28 shrink-0 truncate font-mono text-xs capitalize text-text-secondary group-hover:text-accent-ink">
                    {v.name}
                  </span>
                  <div className="h-1.5 min-w-0 flex-1 overflow-hidden rounded-full bg-background-tertiary-default">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-[#0891b2] to-[#22d3ee] transition-all"
                      style={{ width: `${Math.max(8, (v.count / maxVendor) * 100)}%` }}
                    />
                  </div>
                  <span className="min-w-[2.75rem] shrink-0 text-right font-mono text-xs text-text-secondary tabular-nums">
                    {v.count.toLocaleString()}
                  </span>
                </button>
              ))}
              {vendors.length === 0 && <p className="text-[13px] text-text-tertiary">No vendor facets yet.</p>}
            </div>
          </div>

          <div className="min-w-0 border-t border-separator-border/80 pt-4 sm:border-t-0 sm:pt-0 xl:border-t xl:pt-4">
            <div className="mb-3 flex items-center justify-between gap-2">
              <h3 className="font-display text-sm font-semibold text-text-primary">
                Top CWEs
              </h3>
              <span className="font-mono text-[11px] text-text-tertiary">Weakness class</span>
            </div>
            <div className="space-y-2.5">
              {cwes.slice(0, 5).map((c) => (
                <button
                  key={c.name}
                  type="button"
                  onClick={() => onFilterCwe(c.name)}
                  className="group flex w-full min-w-0 items-center gap-2 rounded-md text-left text-[13px] transition-colors hover:text-status-sky-ink"
                >
                  <span className="w-28 shrink-0 truncate font-mono text-xs text-text-secondary group-hover:text-status-sky-ink">
                    {c.name}
                  </span>
                  <div className="h-1.5 min-w-0 flex-1 overflow-hidden rounded-full bg-background-tertiary-default">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-sky-500 to-sky-400 transition-all"
                      style={{ width: `${Math.max(8, (c.count / maxCwe) * 100)}%` }}
                    />
                  </div>
                  <span className="min-w-[2.75rem] shrink-0 text-right font-mono text-xs text-text-secondary tabular-nums">
                    {c.count.toLocaleString()}
                  </span>
                </button>
              ))}
              {cwes.length === 0 && <p className="text-[13px] text-text-tertiary">No CWE facets yet.</p>}
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
