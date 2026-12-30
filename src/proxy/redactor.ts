const REDACTED_MARKER = '[REDACTED]'

const SENSITIVE_KEY_PATTERN =
  /^(?:.*[-_])?(?:api[-_]?key|apikey|access[-_]?token|auth[-_]?token|refresh[-_]?token|id[-_]?token|token|password|passwd|pwd|client[-_]?secret|private[-_]?key|secret|authorization|credentials?)s?$/i

const SECRET_TOKEN_PATTERNS: RegExp[] = [
  /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{8,}/g,
  /(?<![A-Za-z0-9_-])(?:pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}/g,
  /(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,})/g,
  /(?<![A-Za-z0-9_-])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])/g,
  /(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,}/g,
  /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{20,}/g
]

const BEARER_PATTERN = /\b(Bearer\s+)[A-Za-z0-9._~+/-]{12,}=*/gi
const URL_CREDENTIAL_PATTERN = /([a-z][a-z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi
const KEY_VALUE_ASSIGNMENT_PATTERN =
  /(?<![A-Za-z0-9_])((?:api[-_]?key|apikey|access[-_]?token|auth[-_]?token|refresh[-_]?token|token|password|passwd|pwd|client[-_]?secret|private[-_]?key|secret)\s*[:=]\s*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s,;'"`}\]]+))/gi

export function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEY_PATTERN.test(key)
}

function redactPlainText(input: string): string {
  let result = input
  for (const pattern of SECRET_TOKEN_PATTERNS) {
    result = result.replace(pattern, REDACTED_MARKER)
  }
  result = result.replace(BEARER_PATTERN, `$1${REDACTED_MARKER}`)
  result = result.replace(URL_CREDENTIAL_PATTERN, `$1${REDACTED_MARKER}$3`)
  result = result.replace(
    KEY_VALUE_ASSIGNMENT_PATTERN,
    (
      _match: string,
      prefix: string,
      doubleQuoted: string | undefined,
      singleQuoted: string | undefined
    ) => {
      if (doubleQuoted !== undefined) {
        return `${prefix}"${REDACTED_MARKER}"`
      }
      if (singleQuoted !== undefined) {
        return `${prefix}'${REDACTED_MARKER}'`
      }
      return `${prefix}${REDACTED_MARKER}`
    }
  )
  return result
}

function tryRedactEmbeddedJson(input: string): string | null {
  const trimmed = input.trim()
  if (
    (!trimmed.startsWith('{') || !trimmed.endsWith('}')) &&
    (!trimmed.startsWith('[') || !trimmed.endsWith(']'))
  ) {
    return null
  }
  try {
    const parsed: unknown = JSON.parse(input)
    if (typeof parsed !== 'object' || parsed === null) {
      return null
    }
    const redacted = redactValue(parsed)
    const indent = input.includes('\n') ? 2 : undefined
    const trailingNewline = input.endsWith('\n') ? '\n' : ''
    return JSON.stringify(redacted, null, indent) + trailingNewline
  } catch {
    return null
  }
}

export function redactText(input: string): string {
  const embeddedJson = tryRedactEmbeddedJson(input)
  if (embeddedJson !== null) {
    return embeddedJson
  }
  return redactPlainText(input)
}

export function redactValue<T>(value: T): T {
  if (typeof value === 'string') {
    return redactText(value) as T
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item)) as T
  }
  if (typeof value === 'object' && value !== null) {
    const source = value as Record<string, unknown>
    const result: Record<string, unknown> = {}
    for (const [key, entryValue] of Object.entries(source)) {
      if (isSensitiveKey(key) && typeof entryValue === 'string' && entryValue.length > 0) {
        result[key] = REDACTED_MARKER
      } else {
        result[key] = redactValue(entryValue)
      }
    }
    return result as T
  }
  return value
}
