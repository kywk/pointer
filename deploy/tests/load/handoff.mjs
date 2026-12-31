import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

export function handoff({ origin, ca, sessions, minutes, runId, stage }, remote) {
  const { port } = new URL(origin)
  if (!port || origin !== 'https://127.0.0.1:' + port) throw Error('expected loopback HTTPS')
  const input = JSON.stringify({ origin, ca, sessions, minutes, runId, stage })
  const env = {}
  for (const key of ['HOME', 'PATH', 'TMPDIR', 'XDG_CACHE_HOME', 'SSH_AUTH_SOCK', 'LANG', 'DISPLAY', 'XAUTHORITY']) {
    if (process.env[key]) env[key] = process.env[key]
  }
  if (!remote) return { command: process.execPath, args: [fileURLToPath(new URL('reader.mjs', import.meta.url))], env, input }
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(remote) || stage === 'queue') throw Error('invalid reader alias or stage')
  // The same loopback port keeps Host, browser origin and certificate SAN intact.
  const args = ['-T', '-a', '-x', '-oBatchMode=yes', '-oStrictHostKeyChecking=yes', '-oExitOnForwardFailure=yes',
    '-R', `127.0.0.1:${port}:127.0.0.1:${port}`, remote,
    'cd "$HOME/workspace/tests/pointer/load24/client" && export TMPDIR="$PWD/tmp" XDG_CACHE_HOME="$PWD/tmp" && exec node reader.mjs']
  return { command: 'ssh', args, env, input }
}

export async function startReader(config, remote, inject) {
  const { command, args, env, input } = handoff(config, remote)
  const child = spawn(command, args, { env, timeout: ((config.minutes ?? 3) + 3) * 60000, stdio: ['pipe', 'pipe', 'inherit'] })
  const closed = once(child, 'close')
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]()
  child.stdin.on('error', () => child.kill())
  child.stdin.end(input)
  async function collect() {
    if (inject && (await lines.next()).value !== 'ready') throw Error('reader did not start')
    const pending = inject?.(Date.now())
    const read = async () => {
      const { value } = await lines.next()
      if (!value || !(await lines.next()).done) throw Error('invalid reader output')
      if (Object.values(config.sessions).some(cookie => value.includes(cookie))) throw Error('reader returned session data')
      try { return JSON.parse(value) } catch { throw Error('invalid reader JSON') }
    }
    const [result] = await Promise.all([read(), pending])
    return result
  }
  try {
    const [result, [code]] = await Promise.all([collect(), closed])
    if (code !== 0) throw Error('reader failed')
    return result
  } finally {
    child.kill()
  }
}
