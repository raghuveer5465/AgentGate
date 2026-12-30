import { pathToFileURL } from 'node:url'
import { logStderr, startStdioProxy } from './proxy.ts'

export interface ParsedCliArgs {
  command: string
  args: string[]
  allowedRoots?: string[]
}

export function parseProxyCliArgs(argv: string[]): ParsedCliArgs | null {
  const allowedRoots: string[] = []
  let index = 0
  while (index < argv.length) {
    const token = argv[index]
    if (token === '--') {
      index += 1
      break
    }
    if (token === '--root' && index + 1 < argv.length) {
      allowedRoots.push(argv[index + 1])
      index += 2
      continue
    }
    break
  }

  const remaining = argv.slice(index)
  if (remaining.length === 0) {
    return null
  }
  const [command, ...args] = remaining
  if (!command) {
    return null
  }
  return allowedRoots.length > 0 ? { command, args, allowedRoots } : { command, args }
}

export async function runCli(argv: string[] = process.argv.slice(2)): Promise<number> {
  const parsed = parseProxyCliArgs(argv)
  if (!parsed) {
    logStderr(process.stderr, 'usage_error', {
      usage: 'node src/proxy/cli.ts -- <server-command> [server-args...]'
    })
    return 1
  }
  return startStdioProxy(parsed)
}

const isEntrypoint =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href

if (isEntrypoint) {
  runCli().then((code) => {
    process.exitCode = code
  })
}
