import { useRef, useState, type FormEvent } from 'react'
import { Bell, CheckCircle2, Flame, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { Chip } from '@/components/boardui/base/badges/chip'
import { Button } from '@/components/boardui/base/buttons/button'
import { Checkbox } from '@/components/boardui/base/checkbox/checkbox'
import { InputBase } from '@/components/boardui/base/input/input'
import { cx } from '@/utils/cx'
import type { WatchlistAlertItem, WatchlistItem } from '../types/cve'
import { api } from '../api/client'
import { formatEpss, formatShortDate, severityBadgeClass, summarizeCompleteSentences } from '../utils/format'

interface WatchlistPanelProps {
  watchlists: WatchlistItem[]
  alerts: WatchlistAlertItem[]
  onRefresh: () => void | Promise<void>
  onSelectCve: (cveId: string) => void
}

export function WatchlistPanel({
  watchlists,
  alerts,
  onRefresh,
  onSelectCve,
}: WatchlistPanelProps) {
  const [name, setName] = useState('')
  const [vendor, setVendor] = useState('')
  const [product, setProduct] = useState('')
  const [cpePrefix, setCpePrefix] = useState('')
  const [keyword, setKeyword] = useState('')
  const [minCvss, setMinCvss] = useState('')
  const [minEpss, setMinEpss] = useState('')
  const [kevOnly, setKevOnly] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [evaluating, setEvaluating] = useState(false)
  const [deletingId, setDeletingId] = useState<number | null>(null)
  const [ackingId, setAckingId] = useState<number | null>(null)
  const [error, setError] = useState('')
  const submittingRef = useRef(false)
  const evaluatingRef = useRef(false)
  const deletingIdsRef = useRef<Set<number>>(new Set())
  const ackingIdsRef = useRef<Set<number>>(new Set())

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (submittingRef.current || !name.trim()) return
    submittingRef.current = true
    setError('')
    setSubmitting(true)
    try {
      await api.createWatchlist({
        name: name.trim(),
        vendor: vendor.trim(),
        product: product.trim(),
        cpe_prefix: cpePrefix.trim(),
        keyword: keyword.trim(),
        min_cvss: minCvss ? Number(minCvss) : null,
        min_epss: minEpss ? Number(minEpss) : null,
        kev_only: kevOnly,
        enabled: true,
      })
      setName('')
      setVendor('')
      setProduct('')
      setCpePrefix('')
      setKeyword('')
      setMinCvss('')
      setMinEpss('')
      setKevOnly(false)
      await onRefresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create watchlist')
    } finally {
      submittingRef.current = false
      setSubmitting(false)
    }
  }

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
      <div className="space-y-4 lg:col-span-5">
        <form
          onSubmit={handleSubmit}
          className="space-y-3 rounded-2xl border border-border-button-default bg-background-primary-default p-6 shadow-card"
        >
          <div className="flex items-center justify-between">
            <h2 className="font-display text-title-3-semibold text-text-primary">Create Stack Watchlist</h2>
            <span className="mars-icon-box flex size-9 items-center justify-center">
              <Bell aria-hidden="true" className="size-4 text-accent-solid" />
            </span>
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-border-error-default/40 bg-background-tertiary-error px-3 py-2 text-body-2-regular text-text-error-primary"
            >
              {error}
            </div>
          )}

          <div>
            <label htmlFor="wl-name" className="sr-only">Rule Name</label>
            <InputBase
              id="wl-name"
              size="small"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Rule name (e.g. Prod Nginx)"
              fieldClassName="border border-border-button-default bg-background-secondary-default"
              className="text-body-2-regular text-text-primary"
            />
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div>
              <label htmlFor="wl-vendor" className="sr-only">Vendor</label>
              <InputBase
                id="wl-vendor"
                size="small"
                value={vendor}
                onChange={(e) => setVendor(e.target.value)}
                placeholder="Vendor (e.g. f5, microsoft)"
                fieldClassName="border border-border-button-default bg-background-secondary-default"
                className="text-body-2-regular text-text-primary"
              />
            </div>
            <div>
              <label htmlFor="wl-product" className="sr-only">Product or Package</label>
              <InputBase
                id="wl-product"
                size="small"
                value={product}
                onChange={(e) => setProduct(e.target.value)}
                placeholder="Product / Pkg (e.g. nginx)"
                fieldClassName="border border-border-button-default bg-background-secondary-default"
                className="text-body-2-regular text-text-primary"
              />
            </div>
          </div>

          <div>
            <label htmlFor="wl-cpe" className="sr-only">CPE Prefix</label>
            <InputBase
              id="wl-cpe"
              size="small"
              value={cpePrefix}
              onChange={(e) => setCpePrefix(e.target.value)}
              placeholder="CPE prefix (e.g. cpe:2.3:a:nginx)"
              fieldClassName="border border-border-button-default bg-background-secondary-default"
              className="font-mono text-body-2-regular text-text-primary"
            />
          </div>

          <div>
            <label htmlFor="wl-keyword" className="sr-only">Keyword or FTS query</label>
            <InputBase
              id="wl-keyword"
              size="small"
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              placeholder="Keyword / FTS query"
              fieldClassName="border border-border-button-default bg-background-secondary-default"
              className="text-body-2-regular text-text-primary"
            />
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <div>
              <label htmlFor="wl-cvss" className="sr-only">Minimum CVSS score</label>
              <InputBase
                id="wl-cvss"
                size="small"
                type="number"
                step="0.1"
                min="0"
                max="10"
                value={minCvss}
                onChange={(e) => setMinCvss(e.target.value)}
                placeholder="Min CVSS (0-10)"
                fieldClassName="border border-border-button-default bg-background-secondary-default"
                className="text-body-2-regular text-text-primary"
              />
            </div>
            <div>
              <label htmlFor="wl-epss" className="sr-only">Minimum EPSS score</label>
              <InputBase
                id="wl-epss"
                size="small"
                type="number"
                step="0.01"
                min="0"
                max="1"
                value={minEpss}
                onChange={(e) => setMinEpss(e.target.value)}
                placeholder="Min EPSS (0.0-1.0)"
                fieldClassName="border border-border-button-default bg-background-secondary-default"
                className="text-body-2-regular text-text-primary"
              />
            </div>
          </div>

          <Checkbox
            size="sm"
            isSelected={kevOnly}
            onChange={setKevOnly}
            className="pt-0.5 text-body-2-regular text-text-secondary"
          >
            Trigger only for CISA KEV active exploits
          </Checkbox>

          <Button type="submit" variant="primary" size="medium" disabled={submitting} className="w-full rounded-lg">
            <span className="inline-flex items-center gap-1.5">
              <Plus aria-hidden="true" className="size-4" />
              {submitting ? 'Saving & Evaluating...' : 'Save Watchlist Rule'}
            </span>
          </Button>
        </form>

        <div className="min-w-0 space-y-3 rounded-2xl border border-border-button-default bg-background-primary-default p-6 shadow-card">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-display text-body-semibold text-text-primary">
              Configured Watchlists ({watchlists.length})
            </h3>
            <Button
              variant="secondary"
              size="xs"
              disabled={evaluating}
              onClick={async () => {
                if (evaluatingRef.current) return
                evaluatingRef.current = true
                setError('')
                setEvaluating(true)
                try {
                  await api.evaluateWatchlists()
                  await onRefresh()
                } catch (err) {
                  setError(err instanceof Error ? err.message : 'Failed to evaluate watchlists')
                } finally {
                  evaluatingRef.current = false
                  setEvaluating(false)
                }
              }}
              className="h-7 rounded-lg px-2.5 text-accent-ink"
            >
              <span className="inline-flex items-center gap-1.5">
                <RefreshCw aria-hidden="true" className={cx('size-3 shrink-0', evaluating && 'animate-spin')} />
                {evaluating ? 'Evaluating...' : 'Re-evaluate'}
              </span>
            </Button>
          </div>

          {watchlists.length === 0 ? (
            <p className="py-4 text-body-2-regular text-text-tertiary">No watchlists defined yet.</p>
          ) : (
            <div className="space-y-2.5">
              {watchlists.map((w) => (
                <div
                  key={w.id}
                  className="flex items-start justify-between gap-3 rounded-xl border border-border-button-default bg-background-secondary-default p-3.5 transition-colors hover:border-border-button-hover hover:bg-background-tertiary-default"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="break-words text-body-medium font-semibold text-text-primary">{w.name}</span>
                      <Chip variant="caption" color="cyan" className="rounded-full px-2 py-0.5 font-mono">
                        {w.match_count} matches
                      </Chip>
                    </div>
                    <div className="flex flex-wrap gap-1.5 font-mono text-caption-1-regular text-text-tertiary">
                      {w.vendor && <span className="break-all">vendor:{w.vendor}</span>}
                      {w.product && <span className="break-all">product:{w.product}</span>}
                      {w.cpe_prefix && <span className="break-all">cpe:{w.cpe_prefix}</span>}
                      {w.keyword && <span className="break-words">q:{w.keyword}</span>}
                      {w.min_cvss !== null && <span>cvss&gt;={w.min_cvss}</span>}
                      {w.min_epss !== null && <span>epss&gt;={w.min_epss}</span>}
                      {w.kev_only && <span className="text-status-amber-ink">KEV</span>}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={deletingId === w.id}
                    aria-label={`Delete watchlist rule ${w.name}`}
                    onClick={async () => {
                      if (deletingIdsRef.current.has(w.id)) return
                      deletingIdsRef.current.add(w.id)
                      setError('')
                      setDeletingId(w.id)
                      try {
                        await api.deleteWatchlist(w.id)
                        await onRefresh()
                      } catch (err) {
                        setError(err instanceof Error ? err.message : 'Failed to delete watchlist')
                      } finally {
                        deletingIdsRef.current.delete(w.id)
                        setDeletingId(null)
                      }
                    }}
                    className="shrink-0 rounded-lg p-1.5 text-text-tertiary transition hover:bg-background-tertiary-hover hover:text-status-rose-text disabled:opacity-40"
                  >
                    <Trash2 aria-hidden="true" className="size-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="min-w-0 rounded-2xl border border-border-button-default bg-background-primary-default p-6 shadow-card lg:col-span-7">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-title-3-semibold text-text-primary">
            Triggered Watchlist Alerts ({alerts.length})
          </h2>
          <span className="text-body-2-regular text-text-tertiary">Sorted by KEV &amp; EPSS risk</span>
        </div>

        {alerts.length === 0 ? (
          <div className="rounded-xl border border-dashed border-border-button-default bg-background-secondary-default py-14 text-center text-body-2-regular text-text-tertiary">
            No watchlist matches triggered yet. Create a rule or sync CVE feeds.
          </div>
        ) : (
          <div className="space-y-2.5">
            {alerts.map((al) => (
              <div
                key={al.id}
                className={cx(
                  'flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border-button-default bg-background-secondary-default p-3.5 transition hover:border-border-button-hover hover:bg-background-tertiary-default',
                  al.acknowledged && 'opacity-65',
                )}
              >
                <button
                  type="button"
                  onClick={() => onSelectCve(al.cve_id)}
                  className="min-w-0 flex-1 space-y-1 text-left"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="whitespace-nowrap rounded border border-border-button-default bg-background-tertiary-default px-2 py-0.5 font-mono text-body-2-semibold text-accent-ink">
                      {al.cve_id}
                    </span>
                    <span
                      className={cx(
                        'whitespace-nowrap rounded-full border px-2 py-0.5 font-mono text-caption-1-regular',
                        severityBadgeClass(al.severity),
                      )}
                    >
                      {al.cvss_score !== null ? al.cvss_score.toFixed(1) : '—'} · {al.severity}
                    </span>
                    {al.is_kev && (
                      <Chip variant="caption" color="orange" className="gap-0.5 rounded-full px-2 py-0.5 font-mono">
                        <Flame aria-hidden="true" className="size-2.5 shrink-0" /> KEV
                      </Chip>
                    )}
                    <span className="whitespace-nowrap font-mono text-caption-1-regular text-status-amber-ink">
                      EPSS {formatEpss(al.epss_score)}
                    </span>
                  </div>
                  <p className="break-words text-body-2-regular leading-snug text-text-primary">
                    {summarizeCompleteSentences(al.title, 95, 130)}
                  </p>
                  <div className="break-words text-caption-1-regular text-text-prose">
                    Rule: <b className="text-text-primary">{al.watchlist_name}</b> ({al.match_reason}) ·{' '}
                    {formatShortDate(al.created_at)}
                  </div>
                </button>

                {!al.acknowledged && (
                  <Button
                    variant="secondary"
                    size="xs"
                    disabled={ackingId === al.id}
                    onClick={async () => {
                      if (ackingIdsRef.current.has(al.id)) return
                      ackingIdsRef.current.add(al.id)
                      setError('')
                      setAckingId(al.id)
                      try {
                        await api.ackAlert(al.id)
                        await onRefresh()
                      } catch (err) {
                        setError(err instanceof Error ? err.message : 'Failed to acknowledge alert')
                      } finally {
                        ackingIdsRef.current.delete(al.id)
                        setAckingId(null)
                      }
                    }}
                    className="h-7 shrink-0 rounded-lg border-status-lime-text/40 bg-status-lime-background px-2.5 text-status-lime-text"
                  >
                    <span className="inline-flex items-center gap-1">
                      <CheckCircle2 aria-hidden="true" className="size-3.5 shrink-0" /> Ack
                    </span>
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
