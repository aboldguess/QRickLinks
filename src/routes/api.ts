import { Hono, type MiddlewareHandler } from 'hono'
import { get, now, run } from '../db.ts'
import { sha256, tooMany, userById } from '../lib/auth.ts'
import { CREDIT_TEXT } from '../lib/geo.ts'
import { createLink, deleteLink, InputError, listLinks, ownLink, updateLink, type Link, type LinkInput } from '../lib/links.ts'
import { limitsFor, requireFlag } from '../lib/plans.ts'
import { stats, taps } from '../lib/visits.ts'
import { linkBase } from '../views/app.ts'
import type { Ctx, Env } from '../views/layout.ts'
import { ourHosts } from './helpers.ts'
import { checkSoon, sendCode } from './links.ts'

export const apiRoutes = new Hono<Env>()
const r = apiRoutes
const auth: MiddlewareHandler<Env> = async (c, next) => {
  const key = c.req.header('authorization')?.match(/^Bearer (qrl_\S+)$/)?.[1]
  const row = key && get('SELECT id, user_id FROM api_keys WHERE hash = ?', sha256(key)), user = row && userById(row.user_id)
  if (!user || user.suspended_at) return c.json({ error: 'Send a valid API key as "Authorization: Bearer qrl_...".' }, 401)
  requireFlag(user, 'api')
  if (tooMany(`api:${user.id}`, 300, 1)) { c.header('Retry-After', '60'); return c.json({ error: 'The limit is 300 requests a minute.' }, 429) }
  run('UPDATE api_keys SET used_at = ? WHERE id = ?', now(), row.id); c.set('user', user)
  await next()
}
r.use('/api/v1/*', auth)

const show = (c: Ctx, l: Link) => { const b = linkBase(l, c.get('base')); return { id: l.id, url: l.url, link: `${b}/${l.slug}`, code_link: `${b}/${l.code}`, slug: l.slug, code: l.code, title: l.title, tags: l.tags ? l.tags.split(',') : [], paused: Boolean(l.paused), blocked: Boolean(l.blocked_reason), expires_at: l.expires_at, expired_url: l.expired_url, has_password: Boolean(l.password_hash), utm: l.utm, gtin: l.gtin, page: l.page, rules: l.rules, design: l.design, scans: l.scans, clicks: l.clicks, destination: { state: l.health, note: l.health_note, checked_at: l.checked_at }, created_at: l.created_at } }
async function input(c: Ctx): Promise<LinkInput> {
  let b: any
  try { b = await c.req.json() } catch { throw new InputError('The body has to be JSON.') }
  if (!b || typeof b !== 'object' || Array.isArray(b)) throw new InputError('The body has to be a JSON object.')
  const out: Record<string, unknown> = {}
  for (const k of ['url', 'slug', 'title', 'expired_url', 'gtin']) if (b[k] !== undefined) { if (typeof b[k] !== 'string') throw new InputError(`"${k}" has to be text.`); out[k] = b[k] }
  if (b.tags !== undefined) out.tags = Array.isArray(b.tags) ? b.tags.join(',') : String(b.tags)
  if (b.paused !== undefined) { if (typeof b.paused !== 'boolean') throw new InputError('"paused" has to be true or false.'); out.paused = b.paused }
  for (const k of ['expires_at', 'password']) if (b[k] !== undefined) { if (b[k] !== null && typeof b[k] !== 'string') throw new InputError(`"${k}" has to be text or null.`); out[k] = b[k] || null }
  if (b.rules !== undefined) out.rules = b.rules
  for (const k of ['utm', 'design', 'page']) if (b[k] !== undefined) { if (!b[k] || typeof b[k] !== 'object') throw new InputError(`"${k}" has to be an object.`); out[k] = b[k] }
  return out as LinkInput
}
const mine = (c: Ctx) => ownLink(c.get('user')!, Number(c.req.param('id')))
const missing = (c: Ctx) => c.json({ error: 'There is no link with that id.' }, 404)

r.get('/api/v1/links', (c) => {
  const p = Math.max(1, Math.trunc(Number(c.req.query('page'))) || 1), { links, total } = listLinks(c.get('user')!, { q: c.req.query('q'), tag: c.req.query('tag'), limit: 100, offset: (p - 1) * 100 })
  return c.json({ total, page: p, pages: Math.ceil(total / 100), links: links.map((l) => show(c, l)) })
})
r.post('/api/v1/links', async (c) => { const l = await createLink(c.get('user')!, await input(c), ourHosts(c)); checkSoon(l); return c.json(show(c, l), 201) })
r.get('/api/v1/links/:id{[0-9]+}', (c) => { const l = mine(c); return l ? c.json(show(c, l)) : missing(c) })
r.patch('/api/v1/links/:id{[0-9]+}', async (c) => { const l = mine(c); if (!l) return missing(c); const s = await updateLink(c.get('user')!, l, await input(c), ourHosts(c)); if (s.url !== l.url) checkSoon(s); return c.json(show(c, s)) })
r.delete('/api/v1/links/:id{[0-9]+}', (c) => { const l = mine(c); if (!l) return missing(c); deleteLink(l); return c.body(null, 204) })
r.get('/api/v1/links/:id{[0-9]+}/stats', (c) => { const l = mine(c); if (!l) return missing(c); const L = limitsFor(c.get('user')!); const s = stats({ linkId: l.id }, Math.min(L.stats_days, Math.max(1, Math.trunc(Number(c.req.query('days'))) || 30)), L.cities), days = s.days, pressed = l.page ? { page_links: taps(l, days) } : {}; return c.json({ ...s, ...pressed, ...(s.cities.length ? { cities_credit: CREDIT_TEXT } : {}) }) })
r.get('/api/v1/links/:id{[0-9]+}/code.svg', (c) => { const l = mine(c); return l ? sendCode(c, l, 'svg') : missing(c) })
r.get('/api/v1/links/:id{[0-9]+}/code.png', (c) => { const l = mine(c); return l ? sendCode(c, l, 'png') : missing(c) })
r.all('/api/*', (c) => c.json({ error: 'There is nothing at that address.' }, 404))
