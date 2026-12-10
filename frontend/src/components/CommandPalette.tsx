import { useEffect, useState, type FormEvent } from 'react'
import { RiBookOpenLine, RiCommandLine, RiSearchLine } from '@remixicon/react'
import { CloseButton } from '@/components/boardui/base/buttons/close-button'
import { InputBase } from '@/components/boardui/base/input/input'
import { Kbd } from '@/components/boardui/base/kbd/kbd'
import { Modal } from '@/components/boardui/base/modal/modal'
import { cx } from '@/utils/cx'
import { extractCveIds } from '../utils/format'

interface CommandPaletteProps {
  open: boolean
  onClose: () => void
  onOpenGlossary?: () => void
  onSearchQuery: (query: string) => void
  onOpenCve: (cveId: string) => void
  onApplyPreset: (preset: 'kev' | 'ransomware' | 'epss50' | 'poc') => void
}

const PRESETS: { id: 'kev' | 'ransomware' | 'epss50' | 'poc'; label: string }[] = [
  { id: 'kev', label: 'Filter: CISA KEV Actively Exploited' },
  { id: 'ransomware', label: 'Filter: Known Ransomware Campaigns' },
  { id: 'epss50', label: 'Filter: High EPSS (>= 50%)' },
  { id: 'poc', label: 'Filter: Public PoC / Nuclei Available' },
]

export function CommandPalette({
  open,
  onClose,
  onOpenGlossary,
  onSearchQuery,
  onOpenCve,
  onApplyPreset,
}: CommandPaletteProps) {
  const [input, setInput] = useState('')

  useEffect(() => {
    if (!open) setInput('')
  }, [open])

  const trimmed = input.trim()
  const detectedCves = extractCveIds(trimmed)
  const isSingleCve = detectedCves.length === 1
  const isMultiCve = detectedCves.length > 1

  const runQueryAction = () => {
    if (!trimmed) return
    if (isSingleCve) {
      onOpenCve(detectedCves[0])
    } else if (isMultiCve) {
      onSearchQuery(detectedCves.join(','))
    } else {
      onSearchQuery(trimmed)
    }
    onClose()
  }

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault()
    runQueryAction()
  }

  return (
    <Modal
      isOpen={open}
      onOpenChange={(next) => {
        if (!next) onClose()
      }}
      size="lg"
      aria-label="Quick jump and filter palette"
      overlayClassName="items-start pt-[12vh]"
      className="gap-0 overflow-hidden rounded-2xl border-border-button-default bg-background-primary-default py-0 shadow-waitlist"
    >
      <form
        onSubmit={handleSubmit}
        className="flex min-w-0 items-center gap-2 border-b border-separator-border px-3 py-2.5"
      >
        <label htmlFor="cmd-palette-input" className="sr-only">
          Jump to CVE ID or search query
        </label>
        <InputBase
          id="cmd-palette-input"
          autoFocus
          size="small"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Search CVE ID, vendor, or keyword..."
          fieldClassName="flex-1 border-0 bg-transparent ring-0 shadow-none"
          className="px-0 text-body-2-regular text-text-primary"
          leadingAddon={<RiSearchLine aria-hidden className="ms-1 size-4 shrink-0 text-accent-solid" />}
        />
        <CloseButton size="sm" aria-label="Close quick jump palette" onClick={onClose} />
      </form>

      <div className="space-y-1 p-2.5 text-body-2-regular">
        {trimmed && (
          <button
            type="button"
            onClick={runQueryAction}
            className="flex w-full min-w-0 items-center justify-between gap-2 rounded-lg border border-accent-solid/40 bg-accent-solid/15 px-3 py-2 text-left text-body-2-medium text-accent-ink transition-colors hover:bg-accent-solid/25"
          >
            <span className="min-w-0 truncate">
              {isSingleCve
                ? `Open detail drawer for ${detectedCves[0]}`
                : isMultiCve
                  ? `Filter table by ${detectedCves.length} CVE IDs`
                  : `Filter table by "${trimmed}"`}
            </span>
            <RiCommandLine aria-hidden className="size-3.5 shrink-0" />
          </button>
        )}

        <div className="px-3 py-1.5 text-caption-2-semibold uppercase tracking-[0.1em] text-text-tertiary">
          Quick Views
        </div>

        {PRESETS.map((p) => (
          <button
            key={p.id}
            type="button"
            onClick={() => {
              onApplyPreset(p.id)
              onClose()
            }}
            className={cx(
              'flex w-full items-center rounded-lg px-3 py-2 text-left text-body-2-regular text-text-secondary',
              'transition-colors hover:bg-background-tertiary-default hover:text-text-primary',
            )}
          >
            {p.label}
          </button>
        ))}

        {onOpenGlossary && (
          <button
            type="button"
            onClick={() => {
              onClose()
              onOpenGlossary()
            }}
            className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-body-2-medium text-accent-ink transition-colors hover:bg-background-tertiary-default hover:text-text-primary"
          >
            <RiBookOpenLine aria-hidden className="size-4 shrink-0 text-accent-solid" />
            <span>Open Metrics, Statuses &amp; Auditor Evidence Guide</span>
          </button>
        )}
      </div>

      <div className="flex items-center justify-between border-t border-separator-border bg-background-secondary-default px-4 py-2 text-caption-1-regular text-text-tertiary">
        <span>Type a CVE ID or vendor keyword and press Enter</span>
        <div className="hidden items-center gap-1.5 sm:flex">
          <Kbd className="px-1.5">Enter</Kbd>
          <span>Run</span>
          <Kbd className="px-1.5">Esc</Kbd>
          <span>Close</span>
        </div>
      </div>
    </Modal>
  )
}
