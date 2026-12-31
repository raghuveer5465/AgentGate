import { existsSync, lstatSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import path from 'node:path'

export type RuleAction = 'allow' | 'ask' | 'block'

export interface FirewallRule {
  id: string
  action: RuleAction
  toolName?: string | RegExp
  argumentRegex?: RegExp
  pathRegex?: RegExp
}

export interface SerializedPolicyRule {
  id: string
  action: RuleAction
  toolName: string | null
  argumentRegex: string | null
  pathRegex: string | null
  enabled: boolean
  sortOrder?: number
}

export type RulesLoadResult =
  | {
      ok: true
      rules: FirewallRule[]
    }
  | {
      ok: false
      reason: string
    }

export interface PathResolutionResult {
  ok: true
  resolvedPath: string
}

export interface PathRejectionResult {
  ok: false
  reason: string
}

export type PathCheckResult = PathResolutionResult | PathRejectionResult

export interface RuleEvaluationResult {
  allowed: boolean
  effectiveAction: 'allow' | 'block'
  matchedAction: RuleAction
  ruleId: string
  reason: string
  resolvedPaths: string[]
}

const ACTION_PRECEDENCE: Record<RuleAction, number> = {
  block: 3,
  ask: 2,
  allow: 1
}

const WINDOWS_DRIVE_PREFIX = /^(?:\\\\[?.]\\)?[A-Za-z]:/
const WINDOWS_UNC_ROOT = /^(?:\\\\[?.]\\UNC\\|\\\\(?![?.]\\))[^\\/]+[\\/][^\\/]+/i
const WINDOWS_DEVICE_NAME = /^(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]) *(?:\..*)?$/is
const PATH_ARGUMENT_KEYS = ['path', 'source', 'destination'] as const
const READ_ONLY_TOOL_NAMES = new Set([
  'read_file',
  'read_text_file',
  'read_media_file',
  'read_multiple_files',
  'list_directory',
  'list_directory_with_sizes',
  'directory_tree',
  'search_files',
  'get_file_info',
  'list_allowed_directories'
])
const REDACTED_MARKER = '[REDACTED]'

export const DEFAULT_RULES: FirewallRule[] = [
  {
    id: 'block-env-path',
    action: 'block',
    pathRegex: /(?:^|[\\/])\.env(?:\.[^\\/]*)?$/i
  },
  {
    id: 'block-env-argument',
    action: 'block',
    argumentRegex: /(?:^|[\\/"'])\.env(?:\.[^\\/"']*)?(?:$|[\\/"'])/i
  },
  {
    id: 'ask-mutating-filesystem-tools',
    action: 'ask',
    toolName:
      /^(?:write_file|append_file|edit_file|create_directory|move_file|copy_file|delete_file|delete_directory)$/
  },
  {
    id: 'allow-readonly-filesystem-tools',
    action: 'allow',
    toolName:
      /^(?:read_file|read_text_file|read_media_file|read_multiple_files|list_directory|list_directory_with_sizes|directory_tree|search_files|get_file_info|list_allowed_directories)$/
  }
]

function normalizeForComparison(targetPath: string): string {
  const normalized = path.normalize(targetPath)
  return process.platform === 'win32' ? normalized.toLowerCase() : normalized
}

function hasUnsafeWindowsPathForm(targetPath: string): string | null {
  if (process.platform !== 'win32') {
    return null
  }
  const drive = WINDOWS_DRIVE_PREFIX.exec(targetPath)
  const afterDrive = drive ? targetPath.slice(drive[0].length) : targetPath
  if (afterDrive.includes(':')) {
    return 'NTFS alternate data streams are not allowed'
  }
  const components = targetPath
    .replace(WINDOWS_UNC_ROOT, '')
    .split(/[\\/]/)
    .filter((part) => part !== '' && part !== '.' && part !== '..')
  for (const component of components) {
    if (WINDOWS_DEVICE_NAME.test(component)) {
      return 'Windows reserved device names are not allowed'
    }
    if (component.endsWith('.') || component.endsWith(' ')) {
      return 'Trailing dots or spaces in Windows path components are not allowed'
    }
  }
  return null
}

function resolveWithSymlinkContainment(candidatePath: string): PathCheckResult {
  try {
    return { ok: true, resolvedPath: realpathSync.native(candidatePath) }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code !== 'ENOENT') {
      return { ok: false, reason: 'Unreadable or unresolvable target path' }
    }
  }

  try {
    lstatSync(candidatePath)
    return { ok: false, reason: 'Dangling symlink paths are not allowed' }
  } catch {
    const segments: string[] = []
    let current = candidatePath
    while (!existsSync(current)) {
      const parent = path.dirname(current)
      if (parent === current) {
        return { ok: false, reason: 'No existing ancestor directory found for path' }
      }
      segments.unshift(path.basename(current))
      current = parent
    }
    try {
      const resolvedAncestor = realpathSync.native(current)
      return { ok: true, resolvedPath: path.join(resolvedAncestor, ...segments) }
    } catch {
      return { ok: false, reason: 'Unreadable ancestor directory for path' }
    }
  }
}

export function resolveAllowedRoots(roots: string[]): string[] {
  const resolved: string[] = []
  for (const root of roots) {
    if (typeof root !== 'string' || root.trim().length === 0 || root.includes('\0')) {
      continue
    }
    try {
      const absolute = path.resolve(root)
      const real = realpathSync.native(absolute)
      if (statSync(real).isDirectory()) {
        resolved.push(real)
      }
    } catch {
      continue
    }
  }
  return resolved
}

export function isPathWithinRoots(resolvedPath: string, resolvedRoots: string[]): boolean {
  const candidate = normalizeForComparison(resolvedPath)
  for (const root of resolvedRoots) {
    const normalizedRoot = normalizeForComparison(root)
    if (candidate === normalizedRoot) {
      return true
    }
    const rootWithSep = normalizedRoot.endsWith(path.sep)
      ? normalizedRoot
      : normalizedRoot + path.sep
    if (candidate.startsWith(rootWithSep)) {
      return true
    }
  }
  return false
}

export function resolveContainedPath(rawPath: string, resolvedRoots: string[]): PathCheckResult {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0 || rawPath.includes('\0')) {
    return { ok: false, reason: 'Invalid or empty path argument' }
  }
  if (resolvedRoots.length === 0) {
    return { ok: false, reason: 'No allowed root directories configured' }
  }

  const rawUnsafe = hasUnsafeWindowsPathForm(rawPath)
  if (rawUnsafe) {
    return { ok: false, reason: rawUnsafe }
  }

  const baseRoot = resolvedRoots[0]
  const candidate = path.isAbsolute(rawPath)
    ? path.resolve(rawPath)
    : path.resolve(baseRoot, rawPath)

  const candidateUnsafe = hasUnsafeWindowsPathForm(candidate)
  if (candidateUnsafe) {
    return { ok: false, reason: candidateUnsafe }
  }

  const resolved = resolveWithSymlinkContainment(candidate)
  if (!resolved.ok) {
    return resolved
  }

  if (!isPathWithinRoots(resolved.resolvedPath, resolvedRoots)) {
    return { ok: false, reason: `Blocked: path "${rawPath}" escapes allowed root directory` }
  }

  return resolved
}

function testRegexSafely(pattern: RegExp, value: string): boolean {
  const flags = pattern.flags.replace('g', '')
  return new RegExp(pattern.source, flags).test(value)
}

function extractRawPathArguments(args: Record<string, unknown>):
  | {
      ok: true
      paths: string[]
    }
  | {
      ok: false
      reason: string
    } {
  const extracted: string[] = []
  for (const key of PATH_ARGUMENT_KEYS) {
    if (key in args) {
      const value = args[key]
      if (typeof value !== 'string') {
        return { ok: false, reason: `Argument "${key}" must be a string` }
      }
      extracted.push(value)
    }
  }
  if ('paths' in args) {
    const value = args.paths
    if (!Array.isArray(value) || value.length === 0) {
      return { ok: false, reason: 'Argument "paths" must be a non-empty array of strings' }
    }
    for (const item of value) {
      if (typeof item !== 'string') {
        return { ok: false, reason: 'Every entry in "paths" must be a string' }
      }
      extracted.push(item)
    }
  }
  return { ok: true, paths: extracted }
}

function ruleMatches(
  rule: FirewallRule,
  toolName: string,
  serializedArgs: string,
  resolvedPaths: string[]
): boolean {
  if (rule.toolName !== undefined) {
    if (typeof rule.toolName === 'string') {
      if (rule.toolName !== '*' && rule.toolName !== toolName) {
        return false
      }
    } else if (!testRegexSafely(rule.toolName, toolName)) {
      return false
    }
  }

  if (rule.argumentRegex !== undefined && !testRegexSafely(rule.argumentRegex, serializedArgs)) {
    return false
  }

  if (rule.pathRegex !== undefined) {
    if (resolvedPaths.length === 0) {
      return false
    }
    const matchesAnyPath = resolvedPaths.some((resolvedPath) =>
      testRegexSafely(rule.pathRegex!, resolvedPath)
    )
    if (!matchesAnyPath) {
      return false
    }
  }

  return true
}

export function evaluateToolCall(
  toolName: string,
  args: Record<string, unknown>,
  rules: FirewallRule[],
  resolvedRoots: string[]
): RuleEvaluationResult {
  const extracted = extractRawPathArguments(args)
  if (!extracted.ok) {
    return {
      allowed: false,
      effectiveAction: 'block',
      matchedAction: 'block',
      ruleId: 'invalid-path-arguments',
      reason: extracted.reason,
      resolvedPaths: []
    }
  }

  const resolvedPaths: string[] = []
  for (const rawPath of extracted.paths) {
    const check = resolveContainedPath(rawPath, resolvedRoots)
    if (!check.ok) {
      return {
        allowed: false,
        effectiveAction: 'block',
        matchedAction: 'block',
        ruleId: 'path-containment',
        reason: check.reason,
        resolvedPaths: []
      }
    }
    resolvedPaths.push(check.resolvedPath)
  }

  const serializedArgs = JSON.stringify(args)
  if (!READ_ONLY_TOOL_NAMES.has(toolName) && serializedArgs.includes(REDACTED_MARKER)) {
    return {
      allowed: false,
      effectiveAction: 'block',
      matchedAction: 'block',
      ruleId: 'block-redacted-write',
      reason: `Blocked: refusing "${toolName}" because arguments contain [REDACTED] placeholder`,
      resolvedPaths
    }
  }

  const matchingRules = rules.filter((rule) =>
    ruleMatches(rule, toolName, serializedArgs, resolvedPaths)
  )

  if (matchingRules.length === 0) {
    return {
      allowed: false,
      effectiveAction: 'block',
      matchedAction: 'ask',
      ruleId: 'default-ask',
      reason: `No rule matched tool "${toolName}" (approval required)`,
      resolvedPaths
    }
  }

  let winningRule = matchingRules[0]
  for (let i = 1; i < matchingRules.length; i += 1) {
    const candidate = matchingRules[i]
    if (ACTION_PRECEDENCE[candidate.action] > ACTION_PRECEDENCE[winningRule.action]) {
      winningRule = candidate
    }
  }

  if (winningRule.action === 'allow') {
    return {
      allowed: true,
      effectiveAction: 'allow',
      matchedAction: 'allow',
      ruleId: winningRule.id,
      reason: `Allowed by rule "${winningRule.id}"`,
      resolvedPaths
    }
  }

  const suffix = winningRule.action === 'ask' ? ' (ask treated as block)' : ''
  return {
    allowed: false,
    effectiveAction: 'block',
    matchedAction: winningRule.action,
    ruleId: winningRule.id,
    reason: `Blocked by rule "${winningRule.id}"${suffix}`,
    resolvedPaths
  }
}

export function deriveAllowedRootsFromArgs(args: string[]): string[] {
  const candidateDirs: string[] = []
  for (const arg of args) {
    if (arg.startsWith('-')) {
      continue
    }
    try {
      const absolute = path.resolve(arg)
      if (existsSync(absolute) && statSync(absolute).isDirectory()) {
        candidateDirs.push(absolute)
      }
    } catch {
      continue
    }
  }
  return resolveAllowedRoots(candidateDirs)
}

export function getDefaultRulesFilePath(): string {
  return process.env.AGENTGATE_RULES_PATH || path.join(homedir(), '.agentgate', 'rules.json')
}

function compileToolMatcher(toolName: string | null): string | RegExp | undefined {
  if (toolName === null || toolName.trim().length === 0) {
    return undefined
  }
  if (toolName === '*') {
    return '*'
  }
  if (/[\\^$.*+?()[\]{}|]/.test(toolName)) {
    return new RegExp(toolName)
  }
  return toolName
}

export function compilePolicyRules(rawRules: unknown): RulesLoadResult {
  if (!Array.isArray(rawRules)) {
    return { ok: false, reason: 'Rules configuration must be a JSON array' }
  }

  const normalized = [...rawRules].sort((left, right) => {
    const leftOrder =
      typeof left === 'object' &&
      left !== null &&
      typeof (left as SerializedPolicyRule).sortOrder === 'number'
        ? (left as SerializedPolicyRule).sortOrder!
        : 0
    const rightOrder =
      typeof right === 'object' &&
      right !== null &&
      typeof (right as SerializedPolicyRule).sortOrder === 'number'
        ? (right as SerializedPolicyRule).sortOrder!
        : 0
    return leftOrder - rightOrder
  })

  const compiled: FirewallRule[] = []
  for (const entry of normalized) {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      return { ok: false, reason: 'Every rule entry must be an object' }
    }
    const record = entry as Record<string, unknown>
    if (
      typeof record.id !== 'string' ||
      record.id.trim().length === 0 ||
      (record.action !== 'allow' && record.action !== 'ask' && record.action !== 'block') ||
      typeof record.enabled !== 'boolean'
    ) {
      return { ok: false, reason: 'Rule entry has invalid id, action, or enabled flag' }
    }
    if (!record.enabled) {
      continue
    }
    try {
      const toolName =
        record.toolName === null || record.toolName === undefined
          ? undefined
          : typeof record.toolName === 'string'
            ? compileToolMatcher(record.toolName)
            : (() => {
                throw new Error('Invalid toolName')
              })()
      const argumentRegex =
        record.argumentRegex === null || record.argumentRegex === undefined
          ? undefined
          : typeof record.argumentRegex === 'string' && record.argumentRegex.length > 0
            ? new RegExp(record.argumentRegex, 'i')
            : typeof record.argumentRegex === 'string'
              ? undefined
              : (() => {
                  throw new Error('Invalid argumentRegex')
                })()
      const pathRegex =
        record.pathRegex === null || record.pathRegex === undefined
          ? undefined
          : typeof record.pathRegex === 'string' && record.pathRegex.length > 0
            ? new RegExp(record.pathRegex, 'i')
            : typeof record.pathRegex === 'string'
              ? undefined
              : (() => {
                  throw new Error('Invalid pathRegex')
                })()

      compiled.push({
        id: record.id,
        action: record.action,
        toolName,
        argumentRegex,
        pathRegex
      })
    } catch {
      return { ok: false, reason: `Rule "${record.id}" contains an invalid regular expression` }
    }
  }

  return { ok: true, rules: compiled }
}

export function loadSavedRules(rulesPath: string = getDefaultRulesFilePath()): RulesLoadResult {
  if (!existsSync(rulesPath)) {
    return { ok: true, rules: DEFAULT_RULES }
  }
  try {
    const parsed: unknown = JSON.parse(readFileSync(rulesPath, 'utf8'))
    return compilePolicyRules(parsed)
  } catch {
    return { ok: false, reason: `Blocked: corrupt or unreadable rules file at ${rulesPath}` }
  }
}
