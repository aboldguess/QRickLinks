import fs from 'node:fs'
import path from 'node:path'
import { Hono } from 'hono'
import { bodyLimit } from 'hono/body-limit'
import { compress } from 'hono/compress'
import { getCookie } from 'hono/cookie'
import { html } from 'hono/html'
import { getConnInfo } from '@hono/node-server/conninfo'
import type { Config } from './config.ts'
import { get } from './db.ts'
import { PUBLIC, VENDOR, VERSION } from './lib/assets.ts'
import { sessionUser } from './lib/auth.ts'
import { InputError } from './lib/links.ts'
import { LimitError } from './lib/plans.ts'
import { sessionTeam } from './lib/team.ts'
import { oldHosts, setting } from './lib/settings.ts'
import net from 'node:net'
import { isCloudflare, isLan } from './lib/web.ts'
import { back, flash } from './routes/helpers.ts'
import { accountRoutes } from './routes/account.ts'
import { adminRoutes } from './routes/admin.ts'
import { apiRoutes } from './routes/api.ts'
import { billingRoutes } from './routes/billing.ts'
import { linkRoutes } from './routes/links.ts'
import { redirectRoutes, reportRoutes } from './routes/redirect.ts'
import { guidePage, guidesPage, home, legalPage, message, notFound, pricingPage } from './views/public.ts'
import { GUIDES } from './views/guides.ts'
import type { Env } from './views/layout.ts'

const TYPES: Record<string, string> = { '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8' }

export function createApp(config: Pick<Config, 'access' | 'trustProxy'>) {
  const app = new Hono<Env>()

  app.use(async (c, next) => {
    let peer = '127.0.0.1'
    try { peer = getConnInfo(c).remote.address ?? peer } catch { /* no socket in tests */ }
    if (config.access === 'lan' && !isLan(peer)) return c.text('This server only accepts devices on its own network.', 403)
    // A proxy on this machine (Caddy, nginx, a tunnel) is believed. Others need --trust-proxy.
    const trusted = config.trustProxy || /^(::1|(::ffff:)?127\.)/.test(peer)
    const fwd = trusted ? c.req.header('x-forwarded-for')?.split(',').at(-1)?.trim() : ''
    const proto = (trusted && c.req.header('x-forwarded-proto')?.split(',')[0].trim()) || new URL(c.req.url).protocol.replace(':', '')
    const host = c.req.header('host') ?? new URL(c.req.url).host
    // A second proxy, such as Caddy or nginx, often passes on Cloudflare's address in place of the visitor's.
    // Cloudflare always sets this header itself, so it is believed only when the visit came through Cloudflare.
    const near = fwd || peer, real = isCloudflare(near) ? c.req.header('cf-connecting-ip')?.trim() ?? '' : ''
    c.set('ip', net.isIP(real) ? real : near); c.set('secure', proto === 'https')
    c.set('base', (setting('public_url') || `${proto}://${host}`).replace(/\/+$/, ''))

    c.header('X-Content-Type-Options', 'nosniff'); c.header('Referrer-Policy', 'strict-origin-when-cross-origin'); c.header('X-Frame-Options', 'DENY')
    if (proto === 'https') c.header('Strict-Transport-Security', 'max-age=31536000')

    // A customer's own web address only ever serves links, never the app itself.
    const name = host.replace(/:\d+$/, '').toLowerCase()
    if (name !== new URL(c.get('base')).hostname && get('SELECT 1 FROM domains WHERE host = ? AND verified_at IS NOT NULL', name)) {
      if (c.req.path === '/') return c.redirect(c.get('base'))
      if (!c.req.path.startsWith('/assets/') && c.req.path !== '/favicon.svg') return redirectRoutes(name).fetch(c.req.raw, { ...(c.env as object), shared: { ...c.var } })
    }
    await next()
  })
  app.use(async (c, next) => {
    await next()
    // Shared caches such as Cloudflare keep some files, spreadsheets included, unless told not to. One person's download must never reach another.
    if (!c.res.headers.has('cache-control')) c.header('Cache-Control', 'private, no-store')
  })
  app.use(compress())
  app.use(async (c, next) => {
    // form-action has to name Stripe because browsers apply it to redirects after a form is sent.
    c.header('Content-Security-Policy', "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://checkout.stripe.com https://billing.stripe.com")
    await next()
  })
  app.use(bodyLimit({ maxSize: 3 * 1024 * 1024, onError: (c) => c.text('That file is too big.', 413) }))

  app.get('/assets/*', (c) => {
    const [, version, rel] = c.req.path.match(/^\/assets\/(?:(v-[0-9a-f]+)\/)?(.*)$/)!
    const file = rel === 'vendor/qrcode.js' ? VENDOR : path.join(PUBLIC, path.normalize('/' + rel))
    const type = TYPES[path.extname(file).replace('.mjs', '.js')]
    if (!type || !fs.existsSync(file)) return c.text('Not found', 404)
    const tag = `"${Math.round(fs.statSync(file).mtimeMs).toString(36)}"`
    c.header('ETag', tag); c.header('Cache-Control', version === VERSION || rel.startsWith('fonts/') ? 'public, max-age=31536000, immutable' : 'no-store')
    if (c.req.header('if-none-match')?.includes(tag.slice(1, -1))) return c.body(null, 304)
    return c.body(fs.readFileSync(file), 200, { 'Content-Type': type })
  })
  app.get('/favicon.svg', (c) => c.body(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="-4 -4 48 48"><rect x="-4" y="-4" width="48" height="48" rx="9" fill="${setting('brand_color')}"/><g fill="${setting('ink_color')}"><path fill-rule="evenodd" d="M4 0h20a4 4 0 0 1 4 4v20a4 4 0 0 1-4 4H4a4 4 0 0 1-4-4V4a4 4 0 0 1 4-4zm2 6v16h16V6z"/><rect x="10" y="10" width="8" height="8" rx="1.500"/><path d="M32 0h8v8h-8zM32 12h8v8h-8zM12 32h8v8h-8zM0 32h8v8H0zM24 32h4v-4h4v-4h8v8h-4v8H24z"/></g></svg>`, 200, { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'public, max-age=3600' }))
  app.get('/favicon.ico', (c) => c.redirect('/favicon.svg', 301))
  app.get('/healthz', (c) => c.json({ ok: Boolean(get('SELECT 1 AS ok')) }))
  app.get('/robots.txt', (c) => c.text(`User-agent: *\nDisallow: /links\nDisallow: /admin\nDisallow: /account\nDisallow: /api\nSitemap: ${c.get('base')}/sitemap.xml\n`))
  app.get('/sitemap.xml', (c) => c.body(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${['/', '/pricing', '/guides', ...GUIDES.map((g) => '/guides/' + g.slug), '/terms', '/privacy'].map((p) => `<url><loc>${c.get('base')}${p}</loc></url>`).join('')}</urlset>`, 200, { 'Content-Type': 'application/xml' }))
  // Lets Caddy ask whether to fetch a certificate: for this site, its earlier addresses and customers' domains.
  app.get('/internal/tls-check', (c) => { const d = (c.req.query('domain') ?? '').toLowerCase(); return d === new URL(c.get('base')).hostname || oldHosts().includes(d) || get('SELECT 1 FROM domains WHERE host = ? AND verified_at IS NOT NULL', d) ? c.text('ok') : c.text('no', 404) })

  app.use(async (c, next) => {
    const token = getCookie(c, 'session')
    const who = token ? sessionUser(token) : undefined
    c.set('user', who); c.set('me', who); c.set('team', who && sessionTeam(token!, who.id))
    if (c.req.method !== 'GET' && c.req.method !== 'HEAD' && !c.req.path.startsWith('/api/') && c.req.path !== '/stripe/webhook') {
      // Forms must come from our own pages. Browsers send at least one of these headers on every form.
      const site = c.req.header('sec-fetch-site'), origin = c.req.header('origin')
      let same = site ? site === 'same-origin' || site === 'none' : false
      if (!site && origin) { try { same = new URL(origin).host === c.req.header('host') } catch { /* stays false */ } }
      if (!same) return c.text('This form was sent from another website, so it was refused.', 403)
    }
    const must = c.get('me')?.must_change_password
    if (must && !/^\/(account|logout)/.test(c.req.path) && c.req.method === 'GET' && /^\/(links|admin|styles|domains|bulk|billing)/.test(c.req.path)) { flash(c, 'Choose your own password to continue.', 'warn'); return c.redirect('/account') }
    await next()
  })

  app.get('/', (c) => home(c))
  app.get('/pricing', (c) => pricingPage(c))
  app.get('/guides', (c) => guidesPage(c))
  app.get('/guides/:slug', async (c) => (await guidePage(c, c.req.param('slug'))) ?? notFound(c))
  app.get('/terms', (c) => legalPage(c, 'terms'))
  app.get('/privacy', (c) => legalPage(c, 'privacy'))

  app.route('/', apiRoutes)
  app.route('/', accountRoutes)
  app.route('/', billingRoutes)
  app.route('/', linkRoutes)
  app.route('/', adminRoutes)
  app.route('/', reportRoutes)
  app.route('/', redirectRoutes())

  app.notFound((c) => notFound(c))
  app.onError((e, c) => {
    const known = e instanceof InputError || e instanceof LimitError
    if (!known) console.error(`${c.req.method} ${c.req.path}`, e)
    if (c.req.path.startsWith('/api/')) return c.json({ error: known ? e.message : 'Something went wrong on our side.' }, e instanceof LimitError ? 402 : known ? 422 : 500)
    if (known && c.req.method !== 'GET') { flash(c, e.message, 'bad', e instanceof LimitError); return c.redirect(back(c), 303) }
    if (e instanceof LimitError) return message(c, 'Not in your plan', e.message, 422, html`<a class="button" href="/pricing">See plans</a>`)
    return message(c, 'Something went wrong', known ? e.message : 'The problem is on our side and has been logged. Try again in a minute.', known ? 422 : 500, html`<a class="button line" href="/">Go to the home page</a>`)
  })
  return app
}
