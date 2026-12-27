import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

export const PUBLIC = fileURLToPath(new URL('../../public/', import.meta.url))
export const VENDOR = createRequire(import.meta.url).resolve('qrcode-generator').replace(/qrcode\.[a-z]+$/, 'qrcode.mjs')

/** Changes whenever a file the browser loads changes. It is part of every address, because Cloudflare and others tell browsers to keep files for hours whatever we say. */
export const VERSION = (() => {
  const h = crypto.createHash('sha256').update(fs.readFileSync(VENDOR))
  for (const f of fs.readdirSync(PUBLIC).filter((n) => /\.(js|css)$/.test(n)).sort()) h.update(f).update(fs.readFileSync(path.join(PUBLIC, f)))
  return 'v-' + h.digest('hex').slice(0, 12)
})()
export const asset = (name: string) => `/assets/${VERSION}/${name}`
