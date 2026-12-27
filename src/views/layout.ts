import type { Context } from 'hono'
import { html, raw } from 'hono/html'
import { getCookie, deleteCookie } from 'hono/cookie'
import type { User } from '../lib/auth.ts'
import type { Team } from '../lib/team.ts'
import { asset } from '../lib/assets.ts'
import { planById } from '../lib/plans.ts'
import { setting } from '../lib/settings.ts'

/** `user` is whose links are being worked on. `me` is the person logged in, and `team` is set when that is someone else's account. */
export type Env = { Variables: { user: User | undefined; me?: User; team?: Team; base: string; ip: string; secure: boolean } }
export type Ctx = Context<Env>
export type Html = ReturnType<typeof html>

export const mark = raw(`<svg class="mark" viewBox="0 0 40 40" aria-hidden="true"><path fill-rule="evenodd" d="M4 0h20a4 4 0 0 1 4 4v20a4 4 0 0 1-4 4H4a4 4 0 0 1-4-4V4a4 4 0 0 1 4-4zm2 6v16h16V6z"/><rect x="10" y="10" width="8" height="8" rx="1.5"/><path d="M32 0h8v8h-8zM32 12h8v8h-8zM12 32h8v8h-8zM0 32h8v8H0zM24 32h4v-4h4v-4h8v8h-4v8H24z"/></svg>`)

/** Black or white, whichever is easier to read on this colour. */
export function readable(hex: string) {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16))
  return (r * 299 + g * 587 + b * 114) / 1000 > 140 ? '#000000' : '#ffffff'
}

interface Page { title: string; plain?: boolean; body: unknown; wide?: boolean; description?: string; scripts?: string[]; index?: boolean; bare?: boolean; nav?: string; status?: number }

export async function page(c: Ctx, p: Page) {
  const user = c.get('user'), me = c.get('me') ?? user, team = user && c.get('team'), site = setting('site_name')
  const brand = setting('brand_color'), ink = setting('ink_color')
  let flash: { kind: string; text: string; upgrade?: boolean } | undefined
  const cookie = getCookie(c, 'flash')
  if (cookie) { try { flash = JSON.parse(cookie) } catch { /* ignore */ } deleteCookie(c, 'flash', { path: '/' }) }
  const plan = user && planById((team?.account ?? user).plan_id), changes = team?.role !== 'viewer'
  const link = (href: string, label: string, key: string) => html`<a href="${href}" ${p.nav === key ? raw('aria-current="page"') : ''}>${label}</a>`
  const doc = html`<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${p.plain ? p.title : p.title === site ? site : `${p.title} | ${site}`}</title>
${p.description ? html`<meta name="description" content="${p.description}"><meta property="og:title" content="${p.title}"><meta property="og:description" content="${p.description}"><meta property="og:type" content="website">` : ''}
${p.index ? html`<link rel="canonical" href="${c.get('base')}${new URL(c.req.url).pathname}">` : html`<meta name="robots" content="noindex">`}
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="preload" href="${asset('fonts/gabarito-latin-wght-normal.woff2')}" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${asset('style.css')}">
<style>:root{--brand:${brand};--on-brand:${readable(brand) === '#000000' ? ink : '#ffffff'};--ink:${ink};--on-ink:${readable(ink)};--radius:${setting('radius')}px}</style>
<script type="module" src="${asset('app.js')}"></script>
${(p.scripts ?? []).map((s) => html`<script type="module" src="${asset(s)}"></script>`)}
</head>
<body class="${user && !p.index ? 'app' : 'site'}">
<a class="skip" href="#main">Skip to content</a>
${p.bare ? '' : html`<header class="top"><div class="wrap">
  <a class="brand" href="${user ? '/links' : '/'}">${mark}<span>${site}</span></a>
  <button class="menu-button" type="button" aria-expanded="false" aria-controls="menu">Menu</button>
  <nav id="menu" aria-label="Main">
    ${user
      ? html`${link('/links', 'Links', 'links')}${changes ? link('/styles', 'Styles', 'styles') : ''}${team ? '' : link('/domains', 'Web addresses', 'domains')}${plan?.limits.bulk && changes ? link('/bulk', 'Bulk create', 'bulk') : ''}${link('/guides', 'Guides', 'guides')}${me?.is_admin ? link('/admin', 'Admin', 'admin') : ''}
        <span class="gap"></span>${!team && plan && plan.price_month === 0 && user.plan_source === 'free' ? html`<a class="button small sun" href="/pricing">Upgrade</a>` : ''}${link('/account', 'Account', 'account')}
        <form method="post" action="/logout"><button class="plain">Log out</button></form>`
      : html`${link('/pricing', 'Pricing', 'pricing')}${link('/guides', 'Guides', 'guides')}<span class="gap"></span>${link('/login', 'Log in', 'login')}<a class="button small" href="/signup">${setting('hero_cta')}</a>`}
  </nav>
</div></header>`}
${team && !p.bare ? html`<div class="acting"><div class="wrap"><p>You are working in <strong>${team.account.name || team.account.email}</strong>'s account.</p><form method="post" action="/account/team/switch"><button class="copy">Go back to your own</button></form></div></div>` : ''}
${flash ? html`<div class="flash ${flash.kind}" role="status"><div class="wrap"><p>${flash.text}</p>${flash.upgrade && !team ? html`<a class="button small" href="/pricing">See plans</a>` : ''}</div></div>` : ''}
<main id="main" class="${p.wide ? '' : 'wrap'}">${p.body}</main>
${p.bare ? '' : html`<footer class="foot"><div class="wrap">
  <span>${setting('business_name') || site}</span>
  <a href="/pricing">Pricing</a><a href="/guides">Guides</a><a href="/terms">Terms</a><a href="/privacy">Privacy</a><a href="/report">Report a link</a>
  ${setting('support_email') ? html`<a href="mailto:${setting('support_email')}">Contact</a>` : ''}
</div></footer>`}
</body></html>`
  c.header('Cache-Control', 'no-store')
  return c.html(doc, (p.status ?? 200) as 200)
}

export const field = (label: string, name: string, value: unknown = '', o: { type?: string; hint?: unknown; attrs?: string; required?: boolean; placeholder?: string } = {}) => html`
<div class="field"><label for="f-${name}">${label}</label>
${o.hint ? html`<p class="hint" id="h-${name}">${o.hint}</p>` : ''}
<input id="f-${name}" name="${name}" type="${o.type ?? 'text'}" value="${value ?? ''}" ${o.placeholder ? html`placeholder="${o.placeholder}"` : ''} ${o.hint ? raw(`aria-describedby="h-${name}"`) : ''} ${o.required ? 'required' : ''} ${raw(o.attrs ?? '')}></div>`

export const checkbox = (label: unknown, name: string, on: unknown, hint?: unknown) => html`<div class="check"><input type="checkbox" id="f-${name}" name="${name}" value="1" ${on ? 'checked' : ''}><label for="f-${name}">${label}${hint ? html`<span class="hint">${hint}</span>` : ''}</label></div>`

export const select = (label: string, name: string, value: string, options: [string, string][], hint?: unknown) => html`<div class="field"><label for="f-${name}">${label}</label>${hint ? html`<p class="hint">${hint}</p>` : ''}
<select id="f-${name}" name="${name}">${options.map(([v, l]) => html`<option value="${v}" ${v === value ? 'selected' : ''}>${l}</option>`)}</select></div>`

export const date = (iso: string | null | undefined) => (iso ? new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }).format(new Date(iso)) : '')
/** How long ago, in the largest unit that fits. */
export function ago(iso: string, from = Date.now()) {
  const mins = Math.max(0, (from - Date.parse(iso)) / 6e4)
  if (mins < 1) return 'Just now'
  for (const [size, unit] of [[525600, 'year'], [43200, 'month'], [1440, 'day'], [60, 'hour'], [1, 'minute']] as const) if (mins >= size) return `${plural(Math.floor(mins / size), unit)} ago`
  return ''
}
export const num = (n: number) => n.toLocaleString('en-GB')
export const plural = (n: number, one: string, many = one + 's') => `${num(n)} ${n === 1 ? one : many}`
export const bareUrl = (u: string) => u.replace(/^https?:\/\//, '')
