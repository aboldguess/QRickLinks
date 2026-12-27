import net from 'node:net'
import os from 'node:os'
import { serve } from '@hono/node-server'
import { HELP, loadEnvFile, readConfig, type Config } from './src/config.ts'

// Node's built-in SQLite prints a notice on every start. It is the only warning silenced.
const emit = process.emitWarning.bind(process)
process.emitWarning = ((w: string | Error, ...rest: any[]) => { if (!String(w).includes('SQLite')) emit(w, ...rest) }) as typeof process.emitWarning

let config: Config
try {
  loadEnvFile()
  const c = readConfig(process.argv.slice(2))
  if (c === 'help') { console.log(HELP); process.exit(0) }
  config = c
} catch (e) { console.error(`${(e as Error).message}\nRun with --help to see the options.`); process.exit(2) }

const { openDb, closeDb, run, now } = await import('./src/db.ts')
const { createApp } = await import('./src/app.ts')
const { needsSetup, setupKey } = await import('./src/routes/account.ts')
const { noteAddress, setting } = await import('./src/lib/settings.ts')
const { monitorLinks } = await import('./src/lib/health.ts')
const { syncOverdue } = await import('./src/lib/billing.ts')
const { startGeo, updateCitiesIfDue } = await import('./src/lib/geo.ts')
const { purgeOldVisits } = await import('./src/lib/visits.ts')

openDb(config.dataDir); startGeo(config.dataDir); noteAddress()

/** Something may be listening on only 127.0.0.1, which some systems let us share by accident. So knock first. */
const busy = (port: number) => new Promise<boolean>((resolve) => {
  const s = net.connect({ port, host: '127.0.0.1' })
  s.setTimeout(400, () => { s.destroy(); resolve(false) }); s.once('connect', () => { s.destroy(); resolve(true) }); s.once('error', () => resolve(false))
})
const app = createApp(config)
const listen = (port: number, hostname?: string) => new Promise<ReturnType<typeof serve>>((resolve, reject) => {
  const server = serve({ fetch: app.fetch, port, hostname }, () => { server.off('error', reject); resolve(server) })
  server.once('error', reject)
})
async function start() {
  for (let port = config.port; port < Math.min(config.port + 100, 65536); port++) {
    if (await busy(port)) continue
    try { return { port, server: await listen(port, config.access === 'local' ? '127.0.0.1' : undefined) } } catch (e: any) {
      if (e.code === 'EAFNOSUPPORT') return { port, server: await listen(port, '0.0.0.0') }
      if (e.code === 'EACCES' && port < 1024) throw new Error(`Port ${port} needs administrator rights. Use a port above 1023 and put a proxy in front, or see the README.`)
      if (e.code !== 'EADDRINUSE' && e.code !== 'EACCES') throw e
    }
  }
  throw new Error(`Ports ${config.port} to ${config.port + 99} are all busy.`)
}
const { port, server } = await start().catch((e) => { console.error(e.message); process.exit(1) })

const lan = Object.values(os.networkInterfaces()).flat().filter((a) => a && !a.internal && a.family === 'IPv4').map((a) => `http://${a!.address}:${port}`)
const lines = [`\n${setting('site_name')} is running.`]
if (port !== config.port) lines.push(`  Port ${config.port} was busy, so it is using ${port}.`)
lines.push(`  This computer:  http://localhost:${port}`)
if (config.access !== 'local') lines.push(...lan.map((u) => `  Your network:   ${u}`))
lines.push(config.access === 'public' ? `  The internet:   forward port ${port} on your router to this computer, or use a tunnel (see README)` : config.access === 'lan' ? '  Only devices on your own network are let in.' : '  Only this computer is let in.')
if (setting('public_url')) lines.push(`  Codes point to: ${setting('public_url')}`)
if (needsSetup()) lines.push('', '  First time? Open this link to create the owner account:', `  http://localhost:${port}/setup?key=${setupKey()}`, ...(setting('public_url') ? [`  or ${setting('public_url')}/setup?key=${setupKey()}`] : config.access !== 'local' && lan[0] ? [`  or from another device: ${lan[0]}/setup?key=${setupKey()}`] : []))
console.log(lines.join('\n') + '\n')

let working = false
async function chores() {
  updateCitiesIfDue().catch((e) => console.error('City database:', e)) // A slow download must not hold up the rest.
  if (working) return
  working = true
  try {
    run('DELETE FROM sessions WHERE expires_at < ?', now()); run('DELETE FROM tokens WHERE expires_at < ?', now()); run('DELETE FROM invites WHERE expires_at < ?', now()); purgeOldVisits()
    await syncOverdue(); await monitorLinks()
  } catch (e) { console.error('Background work failed:', e) } finally { working = false }
}
setTimeout(chores, 15_000).unref(); setInterval(chores, 10 * 60_000).unref()

let stopping = false
function stop() {
  if (stopping) process.exit(0)
  stopping = true
  const end = () => { closeDb(); process.exit(0) }
  server.close(end); setTimeout(end, 3000).unref()
}
process.on('SIGINT', stop); process.on('SIGTERM', stop)
