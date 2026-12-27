import type { MiddlewareHandler } from 'hono'
import { setCookie } from 'hono/cookie'
import { startSession, type User } from '../lib/auth.ts'
import { teamsOf, workIn } from '../lib/team.ts'
import { get } from '../db.ts'
import { InputError } from '../lib/links.ts'
import { oldHosts } from '../lib/settings.ts'
import type { Ctx, Env } from '../views/layout.ts'

export function flash(c: Ctx, text: string, kind: 'good' | 'warn' | 'bad' = 'good', upgrade = false) {
  setCookie(c, 'flash', JSON.stringify({ text: text.slice(0, 600), kind, upgrade }), { path: '/', httpOnly: true, sameSite: 'Lax', secure: c.get('secure'), maxAge: 60 })
}
/** The page the form was on, or the links page. Only ever a path on this site. */
export function back(c: Ctx, fallback = '/links') {
  try { const r = new URL(c.req.header('referer') ?? ''); if (r.host === c.req.header('host')) return r.pathname + r.search } catch { /* no referer */ }
  return fallback
}
export const localPath = (p: string | undefined) => (p && /^\/(?![/\\])[^\s\\]*$/.test(p) ? p : '/links')
export function login(c: Ctx, user: Pick<User, 'id'>) {
  const s = startSession(user.id)
  // Someone who only ever works in another person's account goes straight there.
  const team = teamsOf(user.id)[0]
  if (team && !get('SELECT 1 FROM links WHERE user_id = ?', user.id)) workIn(s.token, team.account.id)
  setCookie(c, 'session', s.token, { path: '/', httpOnly: true, sameSite: 'Lax', secure: c.get('secure'), maxAge: s.maxAge })
}
export const needUser: MiddlewareHandler<Env> = async (c, next) => {
  if (!c.get('user')) { const u = new URL(c.req.url); return c.redirect(`/login?next=${encodeURIComponent(c.req.method === 'GET' ? u.pathname + u.search : '/links')}`) }
  await next()
}
/** For the pages about links: works on the team's account when one is chosen, within what the person's role allows. */
export const asTeam: MiddlewareHandler<Env> = async (c, next) => {
  const team = c.get('team')
  if (team) {
    c.set('user', team.account)
    const reading = c.req.method === 'GET' || c.req.method === 'HEAD'
    if (c.req.path.startsWith('/domains')) { if (reading) return c.redirect('/links'); throw new InputError('Only the owner of the account can change its web addresses.') }
    if (team.role === 'viewer') {
      if (!reading) throw new InputError('You can look at results in this account, but not change anything.')
      if (/^\/(styles|bulk)|\/(page|settings|style)$/.test(c.req.path)) return c.redirect(c.req.path.match(/^\/links\/\d+/)?.[0] ?? '/links')
    }
  }
  await next()
}
export const needAdmin: MiddlewareHandler<Env> = async (c, next) => {
  if (!c.get('user')) return c.redirect(`/login?next=${encodeURIComponent(c.req.path)}`)
  if (!c.get('user')!.is_admin) return c.notFound()
  await next()
}
export async function form(c: Ctx) {
  const b = await c.req.parseBody()
  const text = (k: string) => (typeof b[k] === 'string' ? (b[k] as string) : '')
  return { text, has: (k: string) => k in b, on: (k: string) => text(k) !== '', file: (k: string) => { const f = b[k]; return f instanceof File && f.size ? f : undefined } }
}
/** Hosts that belong to us, so links cannot point back at themselves. */
export const ourHosts = (c: Ctx) => [new URL(c.get('base')).host, c.req.header('host') ?? '', ...oldHosts()]

export function csv(rows: (string | number)[][]) {
  // A leading apostrophe stops spreadsheets running text that looks like a formula.
  const cell = (v: string | number) => { const s = typeof v === 'string' && /^[=+\-@\t\r]/.test(v) ? "'" + v : String(v); return /[",\r\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s }
  return '\ufeff' + rows.map((r) => r.map(cell).join(',')).join('\r\n') + '\r\n'
}
export function parseCsv(text: string) {
  const rows: string[][] = [[]]; let cell = '', quoted = false
  const t = text.replace(/^\ufeff/, '')
  const sep = (t.split('\n')[0].match(/;/g)?.length ?? 0) > (t.split('\n')[0].match(/,/g)?.length ?? 0) ? ';' : ','
  for (let i = 0; i < t.length; i++) {
    const ch = t[i]
    if (quoted) { if (ch === '"') { if (t[i + 1] === '"') { cell += '"'; i++ } else quoted = false } else cell += ch }
    else if (ch === '"') quoted = true
    else if (ch === sep) { rows.at(-1)!.push(cell); cell = '' }
    else if (ch === '\n') { rows.at(-1)!.push(cell.replace(/\r$/, '')); cell = ''; rows.push([]) }
    else cell += ch
  }
  rows.at(-1)!.push(cell.replace(/\r$/, ''))
  return rows.filter((r) => r.some((x) => x.trim()))
}
