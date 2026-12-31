import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import path from 'node:path'

export function resolveNodeExecutablePath(): string {
  const npmNodePath = process.env.npm_node_execpath
  if (npmNodePath && existsSync(npmNodePath) && /node(?:\.exe)?$/i.test(npmNodePath)) {
    return path.resolve(npmNodePath)
  }

  if (!process.versions.electron && existsSync(process.execPath)) {
    return path.resolve(process.execPath)
  }

  const lookupCommand = process.platform === 'win32' ? 'where.exe' : 'which'
  try {
    const output = execFileSync(lookupCommand, ['node'], {
      encoding: 'utf8',
      windowsHide: true
    })
    const candidates = output
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && existsSync(line))
    if (candidates.length > 0) {
      return path.resolve(candidates[0])
    }
  } catch {
    if (process.platform === 'win32') {
      const defaultWindowsNode = 'C:\\Program Files\\nodejs\\node.exe'
      if (existsSync(defaultWindowsNode)) {
        return defaultWindowsNode
      }
    }
  }

  return path.resolve(process.execPath)
}

export function resolveProjectRoot(candidates: string[] = []): string {
  const searchPaths = [...candidates, process.cwd(), path.resolve(__dirname, '../..')]
  for (const candidate of searchPaths) {
    if (!candidate) {
      continue
    }
    const resolved = path.resolve(candidate)
    if (existsSync(path.join(resolved, 'src', 'proxy', 'cli.ts'))) {
      return resolved
    }
  }
  return path.resolve(process.cwd())
}

export function buildMcpServerConfigJson(
  options: {
    projectRoot?: string
    nodePath?: string
  } = {}
): string {
  const projectRoot = options.projectRoot ? path.resolve(options.projectRoot) : resolveProjectRoot()
  const nodePath = options.nodePath ? path.resolve(options.nodePath) : resolveNodeExecutablePath()
  const cliPath = path.resolve(projectRoot, 'src', 'proxy', 'cli.ts')
  const serverPath = path.resolve(
    projectRoot,
    'node_modules',
    '@modelcontextprotocol',
    'server-filesystem',
    'dist',
    'index.js'
  )
  const sandboxPath = path.resolve(projectRoot, 'sandbox')

  const config = {
    mcpServers: {
      'agentgate-filesystem': {
        command: nodePath,
        args: [cliPath, '--', nodePath, serverPath, sandboxPath]
      }
    }
  }

  return JSON.stringify(config, null, 2) + '\n'
}
