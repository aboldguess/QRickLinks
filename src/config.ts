import fs from 'node:fs'
import path from 'node:path'
import { parseArgs } from 'node:util'

export type Access = 'public' | 'lan' | 'local'
export interface Config { port: number; access: Access; dataDir: string; trustProxy: boolean }

export const HELP = `
QRickLinks: short links and QR codes you can change after they are printed.

  npm start -- [options]       (or: node server.ts [options])

  -p, --port <number>   Port to use. If it is busy, the next free one is taken. (default 8080)
      --public          Accept visitors from anywhere (default; forward the port on your router)
      --lan             Only accept devices on your own network
      --local           Only accept this computer
      --data <folder>   Where the database lives (default ./data)
      --trust-proxy     Believe X-Forwarded-* headers from any proxy, not just one on this computer
  -h, --help            Show this message

Every option can also be set in a .env file. See .env.example.
`

export function loadEnvFile(file = path.resolve('.env')) {
  if (fs.existsSync(file)) process.loadEnvFile(file)
}

export function readConfig(argv: string[], env = process.env): Config | 'help' {
  const { values: v } = parseArgs({
    args: argv,
    options: {
      port: { type: 'string', short: 'p' }, public: { type: 'boolean' }, lan: { type: 'boolean' }, local: { type: 'boolean' },
      data: { type: 'string' }, 'trust-proxy': { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
    },
  })
  if (v.help) return 'help'
  if ([v.public, v.lan, v.local].filter(Boolean).length > 1) throw new Error('Choose only one of --public, --lan and --local.')
  const port = Number(v.port ?? env.PORT ?? 8080)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`"${v.port ?? env.PORT}" is not a valid port. Use a number from 1 to 65535.`)
  const access = v.local ? 'local' : v.lan ? 'lan' : v.public ? 'public' : (env.ACCESS || 'public')
  if (access !== 'public' && access !== 'lan' && access !== 'local') throw new Error('ACCESS must be public, lan or local.')
  return { port, access, dataDir: path.resolve(v.data ?? env.DATA_DIR ?? 'data'), trustProxy: Boolean(v['trust-proxy']) || env.TRUST_PROXY === '1' }
}
