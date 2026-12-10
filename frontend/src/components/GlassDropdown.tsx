import { useMemo, useRef, useState } from 'react'
import { RiCheckLine, RiCloseLine } from '@remixicon/react'
import { InputBase } from '@/components/boardui/base/input/input'
import {
  MENU_ITEM,
  MENU_ITEM_ACTIVE,
  MENU_ITEM_COMPACT,
  MENU_ITEMS_CONTAINER,
  MENU_POPOVER_COMPACT,
  MENU_POPOVER_SURFACE,
} from '@/components/boardui/base/dropdown/menu-styles'
import { Select, SelectItem } from '@/components/boardui/base/select/select'
import { ChevronDownSmall } from '@/components/boardui/foundations/icons/chevrons'
import { cx } from '@/utils/cx'
import { useDismissOnOutsidePress } from '@/utils/use-dismiss-on-outside-press'

export interface DropdownOption {
  value: string
  label: string
  count?: number
}

const EMPTY_VALUE_KEY = '__BOARDUI_EMPTY__'

interface GlassSelectProps {
  value: string
  options: DropdownOption[]
  onChange: (value: string) => void
  prefix?: string
  placeholder?: string
  ariaLabel?: string
  align?: 'left' | 'right'
  dropUp?: boolean
  mono?: boolean
  triggerClassName?: string
  menuClassName?: string
}

export function GlassSelect({
  value,
  options,
  onChange,
  prefix,
  placeholder = 'Select...',
  ariaLabel,
  align = 'left',
  dropUp = false,
  mono = false,
  triggerClassName = '',
  menuClassName = 'min-w-[168px]',
}: GlassSelectProps) {
  const selectedKey = value === '' ? EMPTY_VALUE_KEY : value
  const selected = options.find((o) => o.value === value)
  const placement =
    dropUp && align === 'right'
      ? 'top end'
      : dropUp
        ? 'top start'
        : align === 'right'
          ? 'bottom end'
          : 'bottom start'

  return (
    <Select
      aria-label={ariaLabel ?? placeholder}
      placeholder={placeholder}
      selectedKey={selectedKey}
      onSelectionChange={(key) => {
        if (key === null) return
        const next = String(key)
        onChange(next === EMPTY_VALUE_KEY ? '' : next)
      }}
      placement={placement}
      size="sm"
      variant="compact"
      triggerClassName={cx(
        'h-8 rounded-lg border-border-button-default bg-background-secondary-default px-2.5 text-body-2-medium text-text-primary hover:bg-background-tertiary-default',
        triggerClassName,
      )}
      popoverClassName={cx(menuClassName)}
      renderValue={() => (
        <span className="flex min-w-0 items-center gap-1.5 truncate">
          {prefix && <span className="shrink-0 text-caption-1-regular text-text-tertiary">{prefix}</span>}
          <span className={cx('truncate text-text-primary', mono && 'font-mono')}>
            {selected ? selected.label : placeholder}
          </span>
        </span>
      )}
    >
      {options.map((opt) => {
        const key = opt.value === '' ? EMPTY_VALUE_KEY : opt.value
        const active = opt.value === value
        return (
          <SelectItem
            key={key}
            id={key}
            textValue={opt.label}
            className={cx(
              'justify-between gap-3 rounded-lg px-2.5 py-1.5 text-body-2-medium',
              active ? 'bg-accent-solid/15 text-accent-ink' : 'text-text-secondary hover:text-text-primary',
            )}
          >
            <span className={cx('truncate', mono && 'font-mono')}>{opt.label}</span>
            <span className="flex shrink-0 items-center gap-1.5">
              {opt.count !== undefined && (
                <span className="font-mono text-caption-1-regular text-text-tertiary tabular-nums">
                  {opt.count.toLocaleString()}
                </span>
              )}
              {active && <RiCheckLine aria-hidden className="size-3.5 text-accent-solid" />}
            </span>
          </SelectItem>
        )
      })}
    </Select>
  )
}

interface GlassComboboxProps {
  value: string
  options: DropdownOption[]
  onChange: (value: string) => void
  placeholder: string
  ariaLabel?: string
  mono?: boolean
  widthClassName?: string
}

export function GlassCombobox({
  value,
  options,
  onChange,
  placeholder,
  ariaLabel,
  mono = false,
  widthClassName = 'w-36',
}: GlassComboboxProps) {
  const [open, setOpen] = useState(false)
  const rootRef = useRef<HTMLDivElement | null>(null)
  const popoverRef = useRef<HTMLDivElement | null>(null)
  useDismissOnOutsidePress(open, () => setOpen(false), [rootRef, popoverRef])

  const filtered = useMemo(() => {
    const q = value.trim().toLowerCase()
    if (!q) return options.slice(0, 40)
    return options
      .filter((opt) => opt.label.toLowerCase().includes(q) || opt.value.toLowerCase().includes(q))
      .slice(0, 40)
  }, [options, value])

  return (
    <div ref={rootRef} className={cx('relative inline-block max-w-full', widthClassName)}>
      <InputBase
        type="text"
        size="small"
        aria-label={ariaLabel || placeholder}
        value={value}
        placeholder={placeholder}
        onFocus={() => setOpen(true)}
        onChange={(e) => {
          onChange(e.target.value)
          if (!open) setOpen(true)
        }}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            setOpen(false)
          } else if (e.key === 'Enter' && open && filtered.length > 0 && value.trim()) {
            const exact = filtered.find(
              (o) => o.value.toLowerCase() === value.trim().toLowerCase(),
            )
            if (!exact && filtered.length === 1) {
              onChange(filtered[0].value)
            }
            setOpen(false)
          }
        }}
        fieldClassName={cx(
          'rounded-lg border border-border-button-default bg-background-secondary-default',
          open && 'border-accent-solid/55 ring-accent-solid/25',
        )}
        className={cx('px-0 text-body-2-regular text-text-primary', mono && 'font-mono')}
        trailingAddon={
          value ? (
            <button
              type="button"
              aria-label={`Clear ${placeholder}`}
              onClick={() => {
                onChange('')
                setOpen(false)
              }}
              className="shrink-0 rounded p-0.5 text-text-secondary transition-colors hover:bg-background-tertiary-default hover:text-text-primary"
            >
              <RiCloseLine aria-hidden className="size-3.5" />
            </button>
          ) : (
            <button
              type="button"
              aria-label={`Toggle ${placeholder} suggestions`}
              onClick={() => setOpen((v) => !v)}
              className="shrink-0 text-text-tertiary transition-colors hover:text-text-primary"
            >
              <ChevronDownSmall
                className={cx(
                  'size-3.5 transition-transform duration-150',
                  open && 'rotate-180 text-accent-solid',
                )}
              />
            </button>
          )
        }
      />

      {open && (
        <div
          ref={popoverRef}
          className={cx(
            MENU_POPOVER_SURFACE,
            MENU_POPOVER_COMPACT,
            'absolute left-0 top-full mt-1.5 w-56 shadow-dropdown',
          )}
        >
          <div role="listbox" className={cx(MENU_ITEMS_CONTAINER, 'glass-scroll max-h-60 overflow-y-auto')}>
            {filtered.length > 0 ? (
              filtered.map((opt) => {
                const active = opt.value.toLowerCase() === value.trim().toLowerCase()
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onClick={() => {
                      onChange(opt.value)
                      setOpen(false)
                    }}
                    className={cx(
                      MENU_ITEM,
                      MENU_ITEM_COMPACT,
                      'justify-between gap-2 rounded-lg text-body-2-regular',
                      active
                        ? cx(MENU_ITEM_ACTIVE, 'bg-accent-solid/15 font-medium text-accent-ink')
                        : 'text-text-secondary hover:bg-dropdown-item-hover-background hover:text-text-primary',
                    )}
                  >
                    <span className={cx('truncate', mono && 'font-mono')}>{opt.label}</span>
                    <span className="flex shrink-0 items-center gap-1.5">
                      {opt.count !== undefined && (
                        <span className="font-mono text-caption-1-regular text-text-tertiary tabular-nums">
                          {opt.count.toLocaleString()}
                        </span>
                      )}
                      {active && <RiCheckLine aria-hidden className="size-3.5 text-accent-solid" />}
                    </span>
                  </button>
                )
              })
            ) : (
              <div className="px-2.5 py-2 text-body-2-regular text-text-secondary">
                Press Enter or keep typing to filter by &ldquo;{value}&rdquo;
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
