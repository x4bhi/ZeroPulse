/**
 * ZeroPulse CVE Intelligence — Primary Navigation Header
 * Author: @x4bhi (https://github.com/x4bhi)
 * Copyright (c) 2026 x4bhi.
 */
import {
  Bell,
  BookOpen,
  CheckCircle2,
  DatabaseZap,
  FileScan,
  RefreshCw,
  Search,
  ServerCog,
  ShieldCheck,
} from 'lucide-react'
import { Button } from '@/components/boardui/base/buttons/button'
import { Counter } from '@/components/boardui/base/badges/counter'
import { Kbd } from '@/components/boardui/base/kbd/kbd'
import { cx } from '@/utils/cx'
import type { SyncStatusResponse } from '../types/cve'
import { formatRelativeTime, latestIsoTimestamp } from '../utils/format'
import { SkyThemeSwitch } from './SkyThemeSwitch'

export type ActiveTab = 'cves' | 'redhat' | 'remediation' | 'watchlists' | 'scanner'

interface HeaderProps {
  activeTab: ActiveTab
  onTabChange: (tab: ActiveTab) => void
  onLogoClick: () => void
  syncStatus: SyncStatusResponse | null
  syncCompletedState?: 'none' | 'success' | 'error'
  unackAlerts: number
  onOpenSyncModal: () => void
  onOpenCommandPalette: () => void
  onOpenGlossary: () => void
}

export function Header({
  activeTab,
  onTabChange,
  onLogoClick,
  syncStatus,
  syncCompletedState = 'none',
  unackAlerts,
  onOpenSyncModal,
  onOpenCommandPalette,
  onOpenGlossary,
}: HeaderProps) {
  const latestFeedSync = latestIsoTimestamp(syncStatus?.feeds.map((f) => f.last_success_at) ?? [])

  const navItems: {
    id: ActiveTab
    label: string
    icon: typeof DatabaseZap
    badge?: number
  }[] = [
    { id: 'cves', label: 'CVE Feed', icon: DatabaseZap },
    { id: 'redhat', label: 'Red Hat / RHEL', icon: ServerCog },
    { id: 'remediation', label: 'Remediation & Audits', icon: ShieldCheck },
    {
      id: 'watchlists',
      label: 'Watchlists',
      icon: Bell,
      badge: unackAlerts,
    },
    { id: 'scanner', label: 'Scan Triage', icon: FileScan },
  ]

  const syncChipVariant =
    syncCompletedState === 'success' && !syncStatus?.is_running
      ? 'lime'
      : syncCompletedState === 'error' && !syncStatus?.is_running
        ? 'rose'
        : null

  return (
    <header className="sticky top-0 z-40 border-b border-separator-border/80 bg-background-full/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1560px] flex-wrap items-center justify-between gap-x-2 gap-y-2 px-3 py-2.5 sm:gap-x-4 sm:gap-y-2.5 sm:px-6 xl:min-h-[64px] xl:flex-nowrap xl:py-0">
        <button
          type="button"
          onClick={onLogoClick}
          aria-label="ZeroPulse home — jump to top search"
          title="Jump to top search"
          className="group order-1 flex shrink-0 cursor-pointer items-center gap-2 rounded-lg text-left transition sm:gap-2.5"
        >
          <span className="flex size-7 shrink-0 items-center justify-center rounded-full border border-border-button-default bg-background-primary-default p-1 shadow-[0_0_12px_rgba(34,211,238,0.22)] transition-colors group-hover:border-accent-400/50 sm:size-9">
            <img
              src="/logo.png"
              alt=""
              aria-hidden="true"
              className="h-full w-full object-contain transition-opacity duration-150 group-hover:opacity-95"
            />
          </span>
          <span className="whitespace-nowrap font-display text-body-bold font-bold tracking-[-0.02em] text-text-primary sm:text-title-3-semibold">
            ZeroPulse
          </span>
        </button>

        <nav
          aria-label="Primary sections"
          className="order-3 -mx-3 flex w-[calc(100%+1.5rem)] items-center overflow-x-auto [scrollbar-width:none] [&::-webkit-scrollbar]:hidden border-t border-separator-border bg-background-primary-default px-3 py-2 sm:-mx-6 sm:w-[calc(100%+3rem)] sm:px-6 xl:order-2 xl:mx-0 xl:w-auto xl:border-t-0 xl:bg-transparent xl:px-0 xl:py-0"
        >
          <div
            role="tablist"
            aria-label="Workspace views"
            className="flex shrink-0 items-center gap-1"
          >
            {navItems.map((item) => {
              const Icon = item.icon
              const active = activeTab === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => onTabChange(item.id)}
                  className={cx(
                    'flex h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 text-body-2-regular transition-colors xl:px-3',
                    active
                      ? 'border-border-button-hover bg-segmented-control-selected-background font-semibold text-text-primary shadow-xs'
                      : 'border-transparent font-medium text-text-secondary hover:bg-background-tertiary-default hover:text-text-primary',
                  )}
                >
                  <Icon
                    aria-hidden="true"
                    className={cx('size-3.5 shrink-0', active ? 'text-accent-solid' : 'text-text-tertiary')}
                  />
                  <span>{item.label}</span>
                  {item.badge !== undefined && item.badge > 0 && (
                    <Counter
                      aria-label={`${item.badge} unacknowledged alerts`}
                      className={cx(
                        'rounded-full px-1.5 py-0.5 font-mono text-[10.5px] leading-none',
                        active
                          ? 'bg-accent-solid/15 text-accent-ink'
                          : 'bg-status-rose-background text-status-rose-text',
                      )}
                    >
                      {item.badge}
                    </Counter>
                  )}
                </button>
              )
            })}
          </div>
        </nav>

        <div className="order-2 flex shrink-0 items-center gap-2 xl:order-3">
          <SkyThemeSwitch />

          <Button
            variant="secondary"
            size="small"
            onClick={onOpenGlossary}
            aria-label="Open metrics and terminology guide"
            title="Plain-English guide for CVSS, EPSS, KEV, RHSA & Backports"
            className="hidden h-9 rounded-lg px-3 md:inline-flex"
          >
            <span className="inline-flex items-center gap-1.5">
              <BookOpen aria-hidden="true" className="size-3.5 shrink-0 text-accent-solid" />
              <span>Guide</span>
            </span>
          </Button>

          <Button
            variant="secondary"
            size="small"
            onClick={onOpenCommandPalette}
            aria-label="Open quick jump command palette"
            title="Quick Jump (Ctrl+K)"
            className="hidden h-9 rounded-lg px-3 sm:inline-flex"
          >
            <span className="inline-flex items-center gap-2">
              <Search aria-hidden="true" className="size-3.5 shrink-0 text-text-tertiary" />
              <span className="hidden min-[1520px]:inline">Quick Jump</span>
              <Kbd className="px-1.5 font-mono text-[10px]">
                Ctrl+K
              </Kbd>
            </span>
          </Button>

          <Button
            variant={syncChipVariant ? 'secondary' : 'primary'}
            size="small"
            onClick={onOpenSyncModal}
            aria-live="polite"
            className={cx(
              'h-8 rounded-lg px-2.5 text-caption-1-semibold font-semibold sm:h-9 sm:px-3.5 sm:text-body-medium',
              syncChipVariant === 'lime' &&
                'border-status-lime-text/45 bg-status-lime-background text-status-lime-text hover:bg-status-lime-background/90',
              syncChipVariant === 'rose' &&
                'border-status-rose-text/45 bg-status-rose-background text-status-rose-text hover:bg-status-rose-background/90',
            )}
          >
            <span className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className={cx(
                  'size-1.5 shrink-0 rounded-full',
                  syncStatus?.is_running
                    ? 'animate-pulse bg-text-white'
                    : syncCompletedState === 'error'
                      ? 'bg-status-rose-text'
                      : syncCompletedState === 'success'
                        ? 'bg-status-lime-text'
                        : 'bg-text-white/80',
                )}
              />
              {syncCompletedState === 'success' && !syncStatus?.is_running ? (
                <CheckCircle2 aria-hidden="true" className="size-3.5 shrink-0" />
              ) : (
                <RefreshCw
                  aria-hidden="true"
                  className={cx('size-3.5 shrink-0', syncStatus?.is_running && 'animate-spin')}
                />
              )}
              <span>
                {syncStatus?.is_running
                  ? 'Syncing...'
                  : syncCompletedState === 'success'
                    ? 'Sync Completed'
                    : syncCompletedState === 'error'
                      ? 'Sync Errors'
                      : 'Sync Feeds'}
              </span>
              {syncCompletedState === 'none' && (
                <span className="hidden font-mono text-[11px] font-medium opacity-85 min-[1520px]:inline">
                  · {formatRelativeTime(latestFeedSync)}
                </span>
              )}
            </span>
          </Button>
        </div>
      </div>
    </header>
  )
}
