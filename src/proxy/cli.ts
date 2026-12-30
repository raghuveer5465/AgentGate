import { pathToFileURL } from 'node:url'
import { logStderr, startStdioProxy } from './proxy.ts'

export interface ParsedCliArgs {
  command: string
  args: string[]
}

export function parseProxyCliArgs(argv: string[]): ParsedCliArgs | null {
  const cleaned = argv[0] === '--' ? argv.slice(1) : argv
  if (cleaned.length === 0) {
    return null
  }
  const [command, ...args] = cleaned
  if (!command) {
    return null
  }
  return { command, args }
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
