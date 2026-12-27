import { Hono } from 'hono'
import { html } from 'hono/html'
import { get, now, run } from '../db.ts'
import { checkPassword, tooMany } from '../lib/auth.ts'
import { destination, findLink, InputError, type Link } from '../lib/links.ts'
import { countryOf } from '../lib/geo.ts'
import { isBot, readAgent, recordTap, recordVisit } from '../lib/visits.ts'
import { field, page, type Ctx, type Env } from '../views/layout.ts'
import { linkPage, message, notFound } from '../views/public.ts'
import { form, ourHosts } from './helpers.ts'

/** True when someone opened a link from our own pages about links, which should not count as a visit. Other addresses of ours only pass on the site, not the page. */
function fromList(c: Ctx) {
  try { const r = new URL(c.req.header('referer') ?? ''); return ourHosts(c).includes(r.host) && /^\/(links(\/|$)|$)/.test(r.pathname) } catch { return false }
}
function send(c: Ctx, link: Link, kind: 'scan' | 'click') {
  const ua = c.req.header('user-agent') ?? '', early = /prefetch|preview/i.test(c.req.header('sec-purpose') ?? c.req.header('purpose') ?? '')
  if (c.req.method !== 'HEAD' && !isBot(ua) && !early && !fromList(c)) {
    // Being counted must never get in the way of being sent on.
    try { recordVisit(link, kind, { ip: c.get('ip'), ua, referrer: c.req.header('referer') ?? '' }) } catch (e) { console.error('Could not record a visit:', (e as Error).message) }
  }
  c.header('Cache-Control', 'no-store'); c.header('Referrer-Policy', 'no-referrer-when-downgrade')
  const to = destination(link, () => ({ ...readAgent(ua), country: countryOf(c.get('ip')) }))
  return to ? c.redirect(to, 302) : linkPage(c, link)
}
const ask = (c: Ctx, wrong = '') => {
  // The answer is a redirect to another site, which form-action would block.
  c.header('Content-Security-Policy', "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
  return page(c, { title: 'Password needed', bare: true, status: wrong ? 422 : 200, body: html`<div class="narrow" style="padding-top:12vh"><h1>This link needs a password</h1><p>The person who shared it can tell you what it is.</p>${wrong ? html`<div class="note bad" role="alert"><p>${wrong}</p></div>` : ''}<form method="post">${field('Password', 'password', '', { type: 'password', required: true, attrs: 'autofocus autocomplete="off"' })}<button class="button">Continue</button></form></div>` })
}
const stop = (c: Ctx, title: string, text: string, status: number) => page(c, { title, bare: true, status, body: html`<div class="narrow" style="padding-top:12vh"><h1>${title}</h1><p>${text}</p></div>` })

function gate(c: Ctx, link: Link) {
  if (link.blocked_reason || get('SELECT 1 FROM users WHERE id = ? AND suspended_at IS NOT NULL', link.user_id)) return stop(c, 'This link has been blocked', 'It was reported or broke our rules, so we have stopped it to keep people safe.', 410)
  if (link.paused) return stop(c, 'Not available right now', 'The owner has paused this link. Try again later.', 404)
  if (link.expires_at && link.expires_at < now()) return link.expired_url ? c.redirect(link.expired_url, 302) : stop(c, 'This link has ended', 'The owner set it to stop on a date that has passed.', 410)
}

/** With a host, only links belonging to that host's owner are served. */
export function redirectRoutes(host?: string) {
  const r = new Hono<Env>()
  if (host) r.use(async (c, next) => { // This app is reached before the main one has set things up.
    const o = c.env as unknown as { shared?: Env['Variables'] }
    if (o?.shared) for (const [k, v] of Object.entries(o.shared)) c.set(k as 'ip', v as string)
    await next()
  })
  const find = (c: Ctx) => {
    const hit = findLink(c.req.param('key')!)
    if (!hit || (c.req.param('gtin') !== undefined && hit.link.gtin !== c.req.param('gtin'))) return
    if (host && !get('SELECT 1 FROM domains WHERE host = ? AND user_id = ? AND verified_at IS NOT NULL', host, hit.link.user_id)) return
    return hit
  }
  for (const p of ['/:key', '/:key/01/:gtin']) {
    r.get(p, (c) => { const h = find(c); return h ? gate(c, h.link) ?? (h.link.password_hash ? ask(c) : send(c, h.link, h.kind)) : notFound(c) })
    r.post(p, async (c) => {
      const h = find(c); if (!h) return notFound(c)
      const stopped = gate(c, h.link); if (stopped) return stopped
      if (h.link.password_hash) {
        if (tooMany(`gate:${h.link.id}:${c.get('ip')}`, 10, 15)) return ask(c, 'Too many tries. Wait 15 minutes.')
        if (!(await checkPassword((await form(c)).text('password'), h.link.password_hash))) return ask(c, 'That password is not right.')
      }
      return send(c, h.link, h.kind)
    })
  }
  // A link on a page. It comes through here so that it can be counted.
  r.on(['GET', 'POST'], '/:key/go/:item', (c) => {
    const h = find(c), item = h?.link.page?.items.find((i) => i.id === c.req.param('item')); if (!h || !item) return notFound(c)
    const stopped = gate(c, h.link); if (stopped) return stopped
    if (h.link.password_hash) return c.redirect('/' + c.req.param('key'))
    if (c.req.method !== 'HEAD' && !isBot(c.req.header('user-agent') ?? '')) try { recordTap(h.link.id, item.id) } catch (e) { console.error('Could not count a press:', (e as Error).message) }
    c.header('Cache-Control', 'no-store'); c.header('Referrer-Policy', 'no-referrer-when-downgrade')
    return c.req.method === 'POST' ? c.body(null, 204) : c.redirect(item.url, 302)
  })
  return r
}

export const reportRoutes = new Hono<Env>()
reportRoutes.get('/report', (c) => page(c, { title: 'Report a link', body: html`<div class="narrow"><h1>Report a link</h1><p>Tell us about a link that is unsafe, misleading or illegal. We look at every report.</p><form method="post">${field('The link', 'link', c.req.query('link'), { required: true })}${field('What is wrong with it?', 'reason', '', { required: true, attrs: 'maxlength="500"' })}${field('Your email, if you want a reply', 'email', '', { type: 'email' })}<button class="button">Send report</button></form></div>` }))
reportRoutes.post('/report', async (c) => {
  const f = await form(c)
  if (tooMany(`report:${c.get('ip')}`, 10, 60)) throw new InputError('You have sent several reports. Try again in an hour.')
  const key = f.text('link').trim().replace(/^https?:\/\//, '').replace(/[?#].*$/, '').split('/').filter(Boolean)
  const hit = findLink(key.length > 1 ? key[1] : key[0] ?? '')
  if (!hit) return message(c, 'We could not find that link', 'Copy the whole address, including the part after the slash, and try again.', 404, html`<a class="button" href="/report">Try again</a>`)
  run('INSERT INTO reports (link_id, reason, email, at) VALUES (?,?,?,?)', hit.link.id, f.text('reason').slice(0, 500), f.text('email').slice(0, 200), now())
  return message(c, 'Thank you', 'We have your report and will look at the link.')
})
