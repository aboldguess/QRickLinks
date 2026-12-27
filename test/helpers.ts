import type { DatabaseSync } from 'node:sqlite'
import { createApp } from '../src/app.ts'
import { get, openDb, run } from '../src/db.ts'
import { resetLimits } from '../src/lib/auth.ts'
import { forgetSettings } from '../src/lib/settings.ts'
import { setupKey } from '../src/routes/account.ts'

process.emitWarning = (() => {}) as typeof process.emitWarning
export const PHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1'
export const HOST = 'http://links.test'
let app: ReturnType<typeof createApp>

export function fresh() { openDb(':memory:'); forgetSettings(); resetLimits(); app = createApp({ access: 'public', trustProxy: false }) }

/** A tiny browser: keeps cookies and sends the headers a real one would. */
export class Browser {
  jar = new Map<string, string>()
  async go(path: string, init: RequestInit = {}) {
    const url = path.startsWith('http') ? path : HOST + path
    const headers = new Headers(init.headers)
    if (!headers.has('host')) headers.set('host', new URL(url).host)
    if (!headers.has('user-agent')) headers.set('user-agent', PHONE)
    if (this.jar.size) headers.set('cookie', [...this.jar].map(([k, v]) => `${k}=${v}`).join('; '))
    const res = await app.request(url, { ...init, headers })
    for (const c of res.headers.getSetCookie()) { const [k, v] = c.split(';')[0].split(/=(.*)/s); if (/max-age=0/i.test(c)) this.jar.delete(k); else this.jar.set(k, v) }
    return res
  }
  post(path: string, data: Record<string, string> | FormData = {}, headers: Record<string, string> = {}) {
    const body = data instanceof FormData ? data : new URLSearchParams(data)
    return this.go(path, { method: 'POST', body, headers: { 'sec-fetch-site': 'same-origin', referer: HOST + path, ...headers } })
  }
  async text(path: string) { return (await this.go(path)).text() }
  get flash(): string { try { return JSON.parse(decodeURIComponent(this.jar.get('flash') ?? '')).text } catch { return '' } }
}
export async function owner() {
  const b = new Browser()
  const r = await b.post('/setup', { key: setupKey(), email: 'phil@site.test', password: 'a-long-password', url: HOST })
  if (r.headers.get('location') !== '/admin') throw new Error('setup failed: ' + (await r.text()))
  return b
}
export async function member(email = 'cafe@shop.test', plan = 'Free') {
  const b = new Browser()
  const r = await b.post('/signup', { email, password: 'another-password' })
  if (r.status !== 302) throw new Error('signup failed: ' + (await r.text()))
  if (plan !== 'Free') run("UPDATE users SET plan_id = (SELECT id FROM plans WHERE name = ?), plan_source = 'manual' WHERE email = ?", plan, email)
  return b
}
export const newest = () => get('SELECT * FROM links ORDER BY id DESC LIMIT 1')!
/** Takes a database back to how it was before the December 2026 plans, so that upgrading it can be tested. */
export const undoNewer = (db: DatabaseSync) => db.exec(`ALTER TABLE users DROP COLUMN kept_terms; ALTER TABLE links DROP COLUMN page; ALTER TABLE links DROP COLUMN rules; ALTER TABLE links DROP COLUMN preview_icon; ALTER TABLE links DROP COLUMN preview_tried; ALTER TABLE sessions DROP COLUMN account_id;
  DROP TABLE taps; DROP TABLE members; DROP TABLE invites; UPDATE plans SET limits = json_remove(limits, '$.total_links', '$.pages', '$.seats', '$.routing', '$.unbranded')`)
