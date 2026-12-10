import { useState } from 'react'
import { HelpCircle } from 'lucide-react'

interface InfoTipProps {
  label: string
  text: string
  className?: string
}

export function InfoTip({ label, text, className = '' }: InfoTipProps) {
  const [open, setOpen] = useState(false)

  return (
    <span
      className={`relative inline-flex items-center ${className}`}
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        aria-label={`Explain ${label}`}
        onClick={(e) => {
          e.stopPropagation()
          setOpen((v) => !v)
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        className="inline-flex h-4 w-4 items-center justify-center rounded-full text-text-tertiary transition-colors hover:text-accent-solid focus:text-accent-solid"
      >
        <HelpCircle aria-hidden="true" className="h-3.5 w-3.5" />
      </button>
      {open && (
        <span
          role="tooltip"
          onClick={(e) => e.stopPropagation()}
          className="pointer-events-none absolute bottom-full left-0 z-50 mb-2 w-60 max-w-[calc(100vw-2rem)] rounded-xl border border-border-button-hover bg-background-primary-default px-3.5 py-2.5 text-left text-xs font-normal normal-case leading-relaxed tracking-normal text-text-prose shadow-2xl sm:left-1/2 sm:-translate-x-1/2"
        >
          <span className="mb-0.5 block font-semibold text-text-primary">{label}</span>
          {text}
        </span>
      )}
    </span>
  )
}
