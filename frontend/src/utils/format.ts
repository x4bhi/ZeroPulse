import type { FilterState, Severity } from '../types/cve'

const CVE_TOKEN_REGEX = /CVE-\d{4}-\d{4,}/gi
const CVE_SEPARATORS_ONLY_REGEX = /^[\s,;:|/&+\-\[\]()\"']*$/

export function extractCveIds(rawQuery: string): string[] {
  const trimmed = rawQuery.trim()
  if (!trimmed) return []
  const matches = trimmed.match(CVE_TOKEN_REGEX)
  if (!matches || matches.length === 0) return []
  const leftover = trimmed.replace(CVE_TOKEN_REGEX, '')
  if (!CVE_SEPARATORS_ONLY_REGEX.test(leftover)) return []
  const seen = new Set<string>()
  for (const token of matches) {
    seen.add(token.toUpperCase())
  }
  return Array.from(seen)
}

export function hasAnyActiveFilter(filters: FilterState): boolean {
  return (
    Boolean(filters.q.trim()) ||
    filters.severities.length > 0 ||
    filters.kev !== null ||
    filters.ransomware ||
    filters.hasPoc !== null ||
    filters.hasNuclei ||
    filters.minCvss !== null ||
    filters.minEpss !== null ||
    Boolean(filters.vendor) ||
    Boolean(filters.product) ||
    Boolean(filters.ecosystem) ||
    Boolean(filters.cwe) ||
    Boolean(filters.ssvc) ||
    Boolean(filters.country) ||
    Boolean(filters.remediationStatus) ||
    Boolean(filters.advisoryType) ||
    Boolean(filters.vendorCategory) ||
    Boolean(filters.dateFrom) ||
    Boolean(filters.dateTo) ||
    filters.includeRejected
  )
}

export function severityBadgeClass(severity: Severity | string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
      return 'bg-rose-50 text-rose-900 border-rose-200 dark:bg-[#7f1d1d]/75 dark:text-[#fca5a5] dark:border-[#ef4444]/40'
    case 'HIGH':
      return 'bg-amber-50 text-amber-900 border-amber-200 dark:bg-[#78350f]/75 dark:text-[#fcd34d] dark:border-[#f59e0b]/45'
    case 'MEDIUM':
      return 'bg-sky-50 text-sky-900 border-sky-200 dark:bg-[#1e3a5f]/80 dark:text-[#93c5fd] dark:border-[#38bdf8]/40'
    case 'LOW':
      return 'bg-cyan-50 text-cyan-900 border-cyan-200 dark:bg-cyan-500/15 dark:text-[#67e8f9] dark:border-[#22d3ee]/40'
    case 'NONE':
      return 'bg-background-tertiary-default text-text-secondary border-border-button-default'
    default:
      return 'bg-background-tertiary-default text-text-tertiary border-border-button-default'
  }
}

export function severityBarColor(severity: Severity | string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
      return '#f43f5e'
    case 'HIGH':
      return '#f59e0b'
    case 'MEDIUM':
      return '#38bdf8'
    case 'LOW':
      return '#10b981'
    default:
      return '#71717a'
  }
}

const DATE_FORMATTER = new Intl.DateTimeFormat('en-US', {
  month: 'short',
  day: '2-digit',
  year: 'numeric',
  timeZone: 'UTC',
})

export function formatShortDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  const raw = iso.trim()
  // Ensure bare YYYY-MM-DD parses as UTC midnight reliably
  const normalized = /^\d{4}-\d{2}-\d{2}$/.test(raw) ? `${raw}T00:00:00Z` : raw
  const d = new Date(normalized)
  if (Number.isNaN(d.getTime())) return raw.slice(0, 10)
  return DATE_FORMATTER.format(d)
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return 'Never'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const diffMs = Date.now() - d.getTime()
  const mins = Math.floor(diffMs / 60000)
  if (mins < 1) return 'Just now'
  if (mins < 60) return `${mins}m ago`
  const hrs = Math.floor(mins / 60)
  if (hrs < 24) return `${hrs}h ago`
  const days = Math.floor(hrs / 24)
  return `${days}d ago`
}

export function formatEpss(score: number | null | undefined): string {
  if (score === null || score === undefined) return '—'
  return `${(score * 100).toFixed(2)}%`
}

export function latestIsoTimestamp(isos: (string | null | undefined)[]): string | null {
  let bestIso: string | null = null
  let bestMs = -Infinity
  for (const raw of isos) {
    if (!raw) continue
    const ms = Date.parse(raw)
    if (!Number.isNaN(ms) && ms > bestMs) {
      bestMs = ms
      bestIso = raw
    }
  }
  return bestIso
}

export function safeExternalUrl(raw: string | null | undefined): string | null {
  const val = (raw || '').trim()
  if (!val) return null
  if (/^https?:\/\//i.test(val)) return val
  return null
}

/**
 * Summarize multi-sentence technical text to whole sentences without cutting off mid-sentence
 * inside fixed-height grid cards. Never truncates words with dangling ellipses when complete
 * sentence or clause boundaries fit within the budget.
 */
export function summarizeCompleteSentences(
  raw: string | null | undefined,
  softMaxChars = 190,
  hardFirstMaxChars = 255
): string {
  if (!raw) return ''

  // Collapse formatting rules/code fences cleanly while keeping multi-line workaround steps separable
  const rawLines = raw
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !/^[=~`-]{3,}$/.test(l) && !/^\/\//.test(l))

  const cleanLines: string[] = []
  for (let idx = 0; idx < rawLines.length; idx++) {
    const line = rawLines[idx]
    if (/^`{3}/.test(line) || (line.includes(';') && line.includes('~'))) break
    // Merge short list lead-ins like "Any of the following:" with the first step instead of emitting a bare label
    const prev = cleanLines[cleanLines.length - 1]
    if (prev && /:\s*$/.test(prev)) {
      cleanLines[cleanLines.length - 1] = `${prev} ${line}`
      continue
    }
    if (cleanLines.length > 0 && /^(?:\d+[.)]|[-*])\s+/.test(line)) {
      break
    }
    cleanLines.push(line)
  }

  // Add missing sentence boundaries for multi-line steps while keeping wrapped lowercase continuations smooth
  const joined = cleanLines
    .map((l, idx) => {
      if (/[:.!?]$/.test(l)) return l
      const nextLine = cleanLines[idx + 1]
      if (!nextLine) return /[a-zA-Z0-9)]$/.test(l) ? `${l}.` : l
      if (/^[a-z]/.test(nextLine) || /[,;\-(]$/.test(l)) return l
      return `${l}.`
    })
    .join(' ')
    .replace(/([a-z]{2,}\.)([A-Z][a-z]+)/g, '$1 $2')
    .replace(/\s+/g, ' ')
    .trim()
  if (!joined) return ''
  if (joined.length <= softMaxChars) return joined

  // Split at real sentence boundaries while skipping abbreviations & numbered list prefixes ("1.")
  const abbrev = /\b(?:e\.g|i\.e|etc|vs|fig|no|approx)\.\s*$/i
  const listMarker = /(?:^|:\s+)\d+\.\s*$/
  const sentences: string[] = []
  let start = 0
  for (let i = 0; i < joined.length; i++) {
    const ch = joined[i]
    if (ch !== '.' && ch !== '!' && ch !== '?') continue

    let end = i + 1
    while (end < joined.length && (joined[end] === '"' || joined[end] === "'" || joined[end] === ')')) {
      end++
    }
    if (end < joined.length && !/\s/.test(joined[end])) continue

    const rest = joined.slice(end).trimStart()
    const nextChar = rest[0]
    if (!nextChar || !/[A-Z0-9("'[]/.test(nextChar)) continue
    const prefix = joined.slice(0, i + 1)
    if (ch === '.' && (abbrev.test(prefix) || listMarker.test(prefix))) continue

    sentences.push(joined.slice(start, end).trim())
    start = end + (joined.slice(end).length - rest.length)
    i = start - 1
  }
  if (start < joined.length) {
    const rem = joined.slice(start).trim()
    if (rem) sentences.push(rem)
  }

  if (sentences.length > 1) {
    let acc = ''
    for (const s of sentences) {
      const candidate = acc ? `${acc} ${s}` : s
      if (candidate.length <= softMaxChars) {
        acc = candidate
      } else {
        break
      }
    }
    if (acc) return acc
  }

  let first = sentences[0] || joined
  if (first.length <= hardFirstMaxChars) return first

  // Remove parenthetical example/aka asides when first sentence exceeds budget
  const noParens = first
    .replace(/\s*\((?:for example|example|e\.g\.|see|note)[^)]{10,}\)/gi, '')
    .replace(/,?\s*aka\s+"[^"]+"/gi, '')
    .replace(/\s+/g, ' ')
    .trim()
  if (noParens.length >= 60 && noParens.length <= hardFirstMaxChars) {
    return /[.!?]$/.test(noParens) ? noParens : `${noParens}.`
  }
  if (noParens.length < first.length) first = noParens

  // Cut only at clean independent-clause boundaries (never leave dangling "and." / "to.")
  const bounded = first.slice(0, hardFirstMaxChars)
  for (const sep of [' · ', '; ', ' — ', ', resulting in ', ', which ', ', where ', ', allowing ', ', as ']) {
    const idx = bounded.lastIndexOf(sep)
    if (idx >= 65) {
      const clause = bounded
        .slice(0, idx)
        .replace(/[,;:\s—-]+$/, '')
        .trim()
      return /[.!?]$/.test(clause) ? clause : `${clause}.`
    }
  }

  // Final word boundary fallback trims dangling prepositions/conjunctions and appends ellipsis
  let sp = bounded.lastIndexOf(' ')
  let trimmed = (sp >= 50 ? bounded.slice(0, sp) : bounded).replace(/[,;:\s—-]+$/, '').trim()
  const trailingFiller = /\s+\b(?:a|an|the|and|or|but|of|in|on|at|to|for|with|by|from|as|is|are|was|were|can|could|may|might|would|should|that|which|this|these|those|into|within)$/i
  while (trailingFiller.test(trimmed) && trimmed.length > 55) {
    trimmed = trimmed.replace(trailingFiller, '').replace(/[,;:\s—-]+$/, '').trim()
  }
  return /[.!?]$/.test(trimmed) ? trimmed : `${trimmed}…`
}
