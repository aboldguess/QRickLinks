import { html, raw } from 'hono/html'
import type { User } from '../lib/auth.ts'
import { billingReady, hasLivePlan } from '../lib/billing.ts'
import { payload } from '../lib/codes.ts'
import { all } from '../db.ts'
import { destination, FORMATS, PALETTE, SORTS, tagsOf, UTM_FIELDS, type Design, type Link } from '../lib/links.ts'
import { allowance, COUNT_LABELS, isExtra, limitsFor, planById, totalAllowance, used } from '../lib/plans.ts'
import { invitesOf, membersOf, ROLES, teamsOf } from '../lib/team.ts'
import { mailReady } from '../lib/mail.ts'
import { COUNTRIES } from '../lib/countries.ts'
import { DEVICES, goesTo, kindOf, MAX_ITEMS, MAX_RULES, type Rule } from '../lib/pages.ts'
import { money, setting } from '../lib/settings.ts'
import type { Brief, Stats } from '../lib/visits.ts'
import { citiesReady } from '../lib/geo.ts'
import { barChart, cityRanking, closeUp, credit, hourChart, ranking, worldMap } from './charts.ts'
import { linkPageBody } from './public.ts'
import { icon } from './icons.ts'
import { ago, bareUrl, checkbox, date, field, num, page, plural, select, type Ctx } from './layout.ts'

const STATES: Record<string, [string, string]> = { ok: ['ok', 'Destination works'], warn: ['warn', 'Could not check'], down: ['down', 'Destination broken'], unknown: ['', 'Not checked yet'] }
function linkState(l: Link) {
  if (l.blocked_reason) return ['down', 'Blocked']
  if (l.paused) return ['', 'Paused']
  if (l.expires_at && l.expires_at < new Date().toISOString()) return ['', 'Expired']
  if (l.page) return l.page.items.length ? ['ok', 'Page is live'] : ['warn', 'Page has no links yet']
  return STATES[l.health]
}
export const linkBase = (l: Link, base: string) => (l.host ? `https://${l.host}` : base)
const name = (l: Link) => l.title || l.page?.title || l.page_title || l.slug

function localWarning(c: Ctx) {
  const host = new URL(c.get('base')).hostname
  if (host !== 'localhost' && !/^(127|10|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(host) && !host.endsWith('.local')) return ''
  return html`<div class="note warn"><p><strong>Do not print codes yet.</strong> This site's public address is set to ${bareUrl(c.get('base'))}, which only works ${host === 'localhost' || host.startsWith('127.') ? 'on this computer' : 'on your own network'}. ${c.get('user')!.is_admin ? html`<a href="/admin/settings">Set the public address</a> first.` : 'Ask the site owner to set the public address first.'}</p></div>`
}

export function linksPage(c: Ctx, o: { links: Link[]; total: number; q: string; tag: string; sort: string; days: number; briefs: Map<number, Brief>; pageNo: number; draft?: { url?: string; slug?: string } }) {
  const user = c.get('user')!, a = allowance(user, 'links'), t = totalAllowance(user), n = allowance(user, 'custom_names'), base = c.get('base'), tags = tagsOf(user)
  const viewer = c.get('team')?.role === 'viewer'
  const pages = Math.ceil(o.total / 50), qs = (p: number, sort = o.sort) => `/links?${new URLSearchParams(Object.entries({ q: o.q, tag: o.tag, sort: sort === 'made' ? '' : sort, page: p > 1 ? String(p) : '' }).filter(([, v]) => v))}`
  const doms = all('SELECT id, host FROM domains WHERE user_id = ? AND verified_at IS NOT NULL', user.id)
  const key = o.sort.replace(/^-/, ''), names = (s: string) => SORTS[s.replace(/^-/, '')].names[s.startsWith('-') ? 1 : 0]
  const choices = ['made', '-made', 'visits', '-visits', 'recent', 'last', 'scans', 'clicks', 'name', 'url']; if (!choices.includes(o.sort)) choices.push(o.sort)
  const head = (s: string, label: string, cls = '') => {
    const rising = Boolean(SORTS[s].down) === o.sort.startsWith('-'), next = o.sort === s ? '-' + s : s
    return html`<th scope="col" role="columnheader" class="${cls}" ${key === s ? raw(`aria-sort="${rising ? 'ascending' : 'descending'}"`) : ''}><a href="${qs(1, next)}" title="${names(next)}">${label}</a></th>`
  }
  return page(c, {
    title: 'Links', nav: 'links', body: html`${localWarning(c)}
    ${mailReady() && !user.verified_at ? html`<div class="note warn"><p>Confirm your email address to start making links. We sent a message to ${user.email}.</p><form method="post" action="/account/verify"><button class="button small">Send it again</button></form></div>` : ''}
    ${viewer ? '' : html`<form class="maker" method="post" action="/links"><label for="f-url">Where should people end up?</label>
      <div class="line-in"><input id="f-url" name="url" required placeholder="yourshop.co.uk/menu" value="${o.draft?.url ?? ''}" inputmode="url" autocapitalize="off" autocomplete="off" spellcheck="false"><button class="button">Make link and code</button></div>
      <details ${o.draft?.slug ? 'open' : ''}><summary>Choose the name, title or tags</summary><div class="row">
        ${field('Link name', 'slug', o.draft?.slug, { placeholder: 'summer-menu', hint: n.limit == null ? 'Leave blank for three random words' : `${plural(n.left, 'choice')} left this month` })}
        ${field('Title, only you see this', 'title', '', { hint: 'Such as "Window sticker"' })}${field('Tags', 'tags', '', { hint: 'Separate with commas' })}
        ${doms.length ? select('Web address', 'domain_id', '', [['', new URL(base).host], ...doms.map((d): [string, string] => [String(d.id), d.host])]) : ''}</div></details>
      <p class="meter">${t.limit != null && t.left <= a.left ? `You have ${num(t.used)} of the ${plural(t.limit, 'link')} your plan includes.` : a.limit == null ? 'No limit on new links with your plan.' : `${num(a.left)} of ${num(a.limit)} new links left this month.`} ${Math.min(a.left, t.left) <= 3 ? html`<a href="/pricing" style="color:inherit">Get more</a>` : ''} Several places to send people? <a href="/links/page" style="color:inherit">Make a page of links</a></p></form>`}
    <div class="page-head"><h1>Links</h1>${!viewer && (user.is_admin || limitsFor(user).monitoring) ? html`<form method="post" action="/links/check"><button class="button line small">Check all destinations</button></form>` : ''}</div>
    ${o.total || o.q || o.tag ? html`<form class="toolbar" method="get"><div><label class="sr" for="q">Search links</label><input id="q" type="search" name="q" value="${o.q}" placeholder="Search links"></div>
      ${tags.length ? html`<div><label class="sr" for="tag">Show tag</label><select id="tag" name="tag" data-go><option value="">All tags</option>${tags.map((t) => html`<option ${t === o.tag ? 'selected' : ''}>${t}</option>`)}</select></div>` : ''}
      <div><label class="sr" for="sort">Sort by</label><select id="sort" name="sort" data-go>${choices.map((s) => html`<option value="${s}" ${s === o.sort ? 'selected' : ''}>${names(s)}</option>`)}</select></div>
      <button class="button line small">Search</button>${limitsFor(user).export ? html`<a href="/links/export.csv">Download as spreadsheet</a>` : ''}</form>` : ''}
    ${o.links.length ? html`<table class="links" role="table"><thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader"><span class="sr">Code</span></th>${head('name', 'Link')}${head('url', 'Goes to')}${head('visits', 'Visits', 'n')}${head('scans', 'Scans', 'n')}${head('clicks', 'Clicks', 'n')}${head('recent', o.days === 1 ? 'Today' : `Last ${o.days} days`, 'n')}${head('last', 'Last visit')}<th scope="col" role="columnheader"><span class="sr">Options</span></th></tr></thead>
      <tbody role="rowgroup">${o.links.map((l) => row(l, o.briefs.get(l.id)!, base, viewer, o.days))}</tbody></table>
      ${pages > 1 ? html`<p class="actions" style="margin-top:1.5rem">${o.pageNo > 1 ? html`<a href="${qs(o.pageNo - 1)}">Previous</a>` : ''}<span>Page ${o.pageNo} of ${pages}</span>${o.pageNo < pages ? html`<a href="${qs(o.pageNo + 1)}">Next</a>` : ''}</p>` : ''}`
      : o.q || o.tag ? html`<div class="empty"><p>No links match. <a href="/links">Show all links</a></p></div>` : html`<div class="empty"><h2>Your first code is one paste away</h2><p>Put any web address in the yellow box. You get a QR code to print and a short link to share, and you can change where they go at any time.</p></div>`}`,
  })
}

/** An address you can open in a new window or copy. */
const address = (url: string) => html`<span class="address"><a href="${url}" target="_blank" rel="noopener" title="Open in a new window"><span>${bareUrl(url)}</span>${icon('open')}<span class="sr">, opens in a new window</span></a><button type="button" class="tool" data-copy="${url}" title="Copy" aria-label="Copy ${bareUrl(url)}">${icon('copy')}</button></span>`

/** The destination's own picture, its site icon, or a plain tile until there is one. */
function thumb(l: Link, base: string) {
  const [kind] = kindOf(l), pic = `/links/${l.id}/preview?v=${encodeURIComponent(l.checked_at ?? '')}`
  return html`<a class="thumb ${l.has_preview && l.preview_icon ? 'small' : ''}" href="${l.page ? `${linkBase(l, base)}/${l.slug}` : destination(l)}" target="_blank" rel="noopener ${l.page ? '' : 'noreferrer'}" tabindex="-1" aria-hidden="true" ${l.has_preview || l.page || l.blocked_reason ? '' : html`data-later="${pic}"`}>${l.has_preview ? html`<img src="${pic}" alt="" loading="lazy">` : icon(kind)}</a>`
}

const spark = (series: number[]) => {
  const top = Math.max(...series), w = 100 / series.length
  return top ? html`<svg class="spark" viewBox="0 0 100 20" preserveAspectRatio="none" aria-hidden="true">${raw(series.map((n, i) => { const h = n ? Math.max(2, n / top * 20) : 0; return h ? `<rect x="${(i * w).toFixed(2)}" y="${(20 - h).toFixed(2)}" width="${(w * 0.8).toFixed(2)}" height="${h.toFixed(2)}"/>` : '' }).join(''))}</svg>` : ''
}

function row(l: Link, s: Brief, base: string, viewer: boolean, days: number) {
  const [cls, label] = linkState(l), b = linkBase(l, base), [kind, kindName] = kindOf(l), at = `/links/${l.id}`
  const code = `${at}/code.svg?v=${encodeURIComponent(l.design.fg + l.design.bg + l.design.pattern + l.design.format + l.design.caption + l.design.logoId + l.design.eyes + l.design.margin + l.gtin + b)}`
  return html`<tr role="row">
    <td role="cell" class="code"><a href="${viewer ? at : at + '/style'}" aria-label="${viewer ? 'Results for' : 'Style the code for'} ${name(l)}"><img src="${code}" alt="" loading="lazy" width="72" height="72"></a></td>
    <td role="cell" class="who"><h2><span class="kind" title="${kindName}">${icon(kind)}<span class="sr">${kindName}: </span></span><a href="${at}">${name(l)}</a></h2>${address(`${b}/${l.slug}`)}${address(`${b}/${l.code}`)}
      <p><span class="state ${cls}">${label}</span>${l.tags ? l.tags.split(',').map((t) => html` <a class="tag" href="/links?tag=${encodeURIComponent(t)}">${t}</a>`) : ''}</p></td>
    <td role="cell" class="goes">${thumb(l, base)}<p class="to" title="${goesTo(l)}">${l.page ? goesTo(l) : html`<a href="${destination(l)}" target="_blank" rel="noopener noreferrer">${goesTo(l)}</a>`}</p>${l.rules.length ? html`<p class="to">with ${plural(l.rules.length, 'exception')}</p>` : ''}</td>
    <td role="cell" class="n" data-label="Visits"><strong>${num(l.scans + l.clicks)}</strong></td><td role="cell" class="n" data-label="Scans">${num(l.scans)}</td><td role="cell" class="n" data-label="Clicks">${num(l.clicks)}</td>
    <td role="cell" class="n" data-label="${days === 1 ? 'Today' : `Last ${days} days`}">${num(s.recent)}${spark(s.series)}</td><td role="cell" class="last" data-label="Last visit">${s.last ? html`<time datetime="${s.last}" title="${date(s.last)}">${ago(s.last)}</time>` : 'None yet'}</td>
    <td role="cell" class="more"><details class="menu"><summary title="Options" aria-label="Options for ${name(l)}">${icon('more')}</summary><div>
      <a href="${at}">See results</a>${viewer ? '' : html`${l.page ? html`<a href="${at}/page">Change the page</a>` : ''}<a href="${at}/settings">${l.page ? 'Settings' : 'Change destination or settings'}</a><a href="${at}/style">Style the code</a>`}<a href="${at}/code.png?size=1200&amp;download=1">Download the code</a>
      ${viewer ? '' : html`${l.page ? '' : html`<form method="post" action="${at}/check"><button>Check destination</button></form>`}<form method="post" action="${at}/pause"><button name="paused" value="${l.paused ? '' : '1'}">${l.paused ? 'Turn back on' : 'Pause'}</button></form>
      <form method="post" action="${at}/delete" data-sure="Delete ${name(l)}? Printed codes will stop working and its results will be erased. This cannot be undone."><button class="risky">Delete</button></form>`}</div></details></td></tr>`
}

function linkHead(c: Ctx, l: Link, tab: string, extra: unknown = '') {
  const b = linkBase(l, c.get('base')), [cls, label] = linkState(l)
  const t = (key: string, text: string) => html`<a href="/links/${l.id}${key ? '/' + key : ''}" ${tab === key ? raw('aria-current="page"') : ''}>${text}</a>`
  return html`<p class="crumb"><a href="/links">All links</a></p><div class="page-head" style="margin-bottom:.4rem"><h1 class="break">${name(l)}</h1><span class="state ${cls}">${label}</span></div>
    <div class="addresses">${address(`${b}/${l.slug}`)}${address(`${b}/${l.code}`)}</div>
    <p class="break quiet">${l.page ? html`Opens ${goesTo(l)}` : html`Goes to <a href="${destination(l)}" rel="noopener noreferrer" target="_blank">${bareUrl(l.url)}</a>`}${l.rules.length ? html`, with <a href="/links/${l.id}/settings#rules">${plural(l.rules.length, 'exception')}</a>` : ''}</p>
    ${l.blocked_reason ? html`<div class="note bad"><p>This link was blocked by the site owner: ${l.blocked_reason}. Visitors see a warning page.</p></div>` : ''}${extra}
    <nav class="tabs" aria-label="This link">${t('', 'Results')}${c.get('team')?.role === 'viewer' ? '' : html`${l.page ? t('page', 'Page') : ''}${t('style', 'Style and download')}${t('settings', 'Settings')}`}</nav>`
}

/** What to say when there are no towns to show: an upgrade, a setup step for the owner, or that they are on their way. */
function cityHint(user: User) {
  if (!citiesReady()) return user.is_admin ? html`<p class="hint">Want towns and cities here too? <a href="/admin/map">Set up the visitor map</a>. It is free and takes about ten minutes.</p>` : ''
  return limitsFor(user).cities ? html`<p class="hint">None of these visits could be placed in a town. Visits from before towns were turned on keep only their country, and for many phones and some home broadband only the country is known.</p>` : html`<p>See which towns and cities people scan from. <a class="lock" href="/pricing">Upgrade</a></p>`
}

export function resultsPage(c: Ctx, l: Link, s: Stats, days: number, pressed: { name: string; n: number }[] = []) {
  const presses = pressed.reduce((t, p) => t + p.n, 0)
  const user = c.get('user')!, max = limitsFor(user).stats_days
  const ranges: [number, string][] = [[7, '7 days'], [30, '30 days'], [90, '90 days'], [365, '1 year'], [730, '2 years']]
  return page(c, {
    title: name(l), nav: 'links', body: html`${linkHead(c, l, '')}
    <p class="subnav"><span>Show the last</span>${ranges.map(([d, t]) => d <= max ? html`<a href="?days=${d}" ${d === days ? raw('aria-current="true"') : ''}>${t}</a>` : html`<a href="/pricing" class="quiet">${t} <span class="lock">Upgrade</span></a>`)}${limitsFor(user).export ? html`<a href="/links/${l.id}/visits.csv">Download as spreadsheet</a>` : ''}</p>
    <dl class="figures"><div><dt>Visits</dt><dd>${num(s.total)}</dd></div><div><dt>Scans</dt><dd>${num(s.scans)}</dd></div><div><dt>Clicks</dt><dd>${num(s.clicks)}</dd></div><div><dt>Different people each day</dt><dd>${num(s.unique)}</dd></div></dl>
    ${presses ? html`<div class="breakdown" style="margin-bottom:2.2rem">${ranking('Links pressed on the page', pressed, presses, MAX_ITEMS)}</div>` : ''}
    ${s.total ? html`${barChart(s.series, 'Visits')}<div class="breakdown">
      <section style="grid-column:1/-1">${worldMap(s.countries, s.cities)}${s.cities.length ? html`${closeUp(s.cities)}${credit}` : cityHint(user)}</section>${ranking('Countries', s.countries, s.total)}${s.cities.length ? cityRanking(s.cities, s.total) : ''}${ranking('Devices', s.devices, s.total)}${hourChart(s.hours)}
      ${ranking('Came from', s.referrers, s.total)}${ranking('Browsers', s.browsers, s.total)}${ranking('Systems', s.systems, s.total)}</div>`
      : html`<div class="empty"><h2>No visits in this period</h2><p>Scan the code with your phone and refresh this page. You should see one scan.</p><a class="button line" href="/links/${l.id}/style">Get the code</a></div>`}
    ${l.page ? '' : html`<section class="section" style="margin-top:2.5rem"><div><h2>Destination</h2><p>${l.checked_at ? `Checked ${date(l.checked_at)}` : 'Not checked yet'}</p></div><div>
      ${l.has_preview ? html`<p><img src="/links/${l.id}/preview" alt="Picture from the destination page" style="max-height:11rem;border:1px solid var(--line);border-radius:6px"></p>` : ''}
      <p>${l.page_title ? html`<strong>${l.page_title}</strong><br>` : ''}${l.health_note || 'We will open the page and tell you if it works.'}</p>
      <form method="post" action="/links/${l.id}/check"><button class="button line small">Check now</button></form></div></section>`}`,
  })
}

const PATTERN_NAMES: Record<string, string> = { square: 'Squares', rounded: 'Rounded', circle: 'Dots', gapped: 'Tiles', 'bars-horizontal': 'Lines across', 'bars-vertical': 'Lines down' }
const PATTERN_ART: Record<string, string> = {
  square: '<path d="M2 2h12v6H2zM14 8h6v12h-6zM2 14h6v6H2z"/>', rounded: '<path d="M5 2h12a3 3 0 0 1 3 3v12a3 3 0 0 1-6 0V8H5a3 3 0 0 1 0-6z"/><circle cx="5" cy="17" r="3"/>',
  circle: '<circle cx="5" cy="5" r="3"/><circle cx="11" cy="5" r="3"/><circle cx="17" cy="11" r="3"/><circle cx="17" cy="17" r="3"/><circle cx="5" cy="17" r="3"/>',
  gapped: '<path d="M2 2h5v5H2zM8.500 2h5v5h-5zM15 8.500h5v5h-5zM15 15h5v5h-5zM2 15h5v5H2z"/>', 'bars-horizontal': '<rect x="2" y="2" width="18" height="4.500" rx="2.200"/><rect x="8" y="8.700" width="12" height="4.500" rx="2.200"/><rect x="2" y="15.500" width="9" height="4.500" rx="2.200"/>',
  'bars-vertical': '<rect x="2" y="2" width="4.500" height="18" rx="2.200"/><rect x="8.700" y="8" width="4.500" height="12" rx="2.200"/><rect x="15.500" y="2" width="4.500" height="9" rx="2.200"/>',
}

function designFields(user: User, d: Design, gtin: string | null) {
  const L = limitsFor(user), logos = all('SELECT id FROM logos WHERE user_id = ? ORDER BY id DESC LIMIT 8', user.id)
  const lock = html`<a class="lock" href="/pricing">Upgrade</a>`
  const colour = (label: string, key: 'fg' | 'bg') => html`<fieldset><legend>${label}</legend>${L.full_colour ? html`<div class="colours"><input type="color" value="${d[key]}" data-colour="${key}" aria-label="${label}, pick"><input type="text" name="${key}" value="${d[key]}" aria-label="${label}, as a code" pattern="#?[0-9a-fA-F]{3,6}"></div>`
    : html`<div class="swatches">${[...new Set([...PALETTE, d[key]])].map((p) => html`<label style="background:${p}" title="${p}"><input type="radio" name="${key}" value="${p}" ${p === d[key] ? 'checked' : ''} aria-label="${p}"></label>`)}</div><p class="hint" style="margin-top:.5rem">Need your exact brand colour? ${lock}</p>`}</fieldset>`
  return html`
    <fieldset class="qr-only"><legend>Pattern</legend><div class="choices">${Object.entries(PATTERN_NAMES).map(([v, l]) => html`<label><input type="radio" name="pattern" value="${v}" ${v === d.pattern ? 'checked' : ''}><svg viewBox="0 0 22 22" fill="currentColor" aria-hidden="true">${raw(PATTERN_ART[v])}</svg>${l}</label>`)}</div></fieldset>
    <fieldset class="qr-only"><legend>Corners</legend><div class="choices">${[['square', 'Square'], ['rounded', 'Rounded'], ['circle', 'Round']].map(([v, l]) => html`<label><input type="radio" name="eyes" value="${v}" ${v === d.eyes ? 'checked' : ''}>${l}</label>`)}</div></fieldset>
    <div class="row">${colour('Code colour', 'fg')}${colour('Background colour', 'bg')}</div>
    ${field('Words under the code', 'caption', d.caption, { hint: 'Up to 30 letters, such as "See the menu"', attrs: 'maxlength="30"' })}
    ${gtin === null ? html`<input type="hidden" name="logoId" value="">` : html`<fieldset class="qr-only"><legend>Logo ${L.logos ? '' : lock}</legend>${L.logos ? html`<div class="choices"><label><input type="radio" name="logoId" value="" ${d.logoId ? '' : 'checked'}>No logo</label>
      ${logos.map((g) => html`<label><input type="radio" name="logoId" value="${g.id}" data-src="/logos/${g.id}" ${g.id === d.logoId ? 'checked' : ''}><img src="/logos/${g.id}" alt="Logo ${g.id}" style="height:2.2rem;max-width:5rem;object-fit:contain"></label>`)}</div>
      <p style="margin-top:.7rem"><label for="logo">Add a logo</label> <span class="hint">PNG or JPEG, up to 1 MB</span><input id="logo" type="file" name="logo" accept="image/png,image/jpeg"></p>` : html`<p class="hint">Put your logo in the middle of the code.</p>`}</fieldset>`}
    <details ${d.format !== 'qr' ? 'open' : ''}><summary>Printing details${gtin === null ? '' : ' and other code types'}</summary>
      <div class="row">${select('Clear edge', 'margin', String(d.margin), Array.from({ length: 11 }, (_, i): [string, string] => [String(i), i === 4 ? '4 squares (recommended)' : plural(i, 'square')]))}
      <div class="qr-only">${select('Repair strength', 'ecc', d.ecc, [['L', 'Low: simplest pattern'], ['M', 'Normal'], ['Q', 'High: may get scuffed'], ['H', 'Highest: rough surfaces']])}</div></div>
      ${gtin === null ? '' : html`<fieldset><legend>Code type ${L.formats ? '' : lock}</legend><div class="choices tall">${Object.entries(FORMATS).map(([v, f]) => html`<label><input type="radio" name="format" value="${v}" ${v === d.format ? 'checked' : ''} ${(v !== 'qr' && !L.formats && v !== d.format) || (f.needsGtin && !gtin) ? 'disabled' : ''}>${f.name}<span class="hint">${f.note}${f.needsGtin && !gtin ? ' Add a product number under Settings to use it.' : ''}</span></label>`)}</div></fieldset>`}</details>`
}

export function stylePage(c: Ctx, l: Link, svg: string) {
  const user = c.get('user')!, b = linkBase(l, c.get('base')), themes = all('SELECT id, name, design FROM themes WHERE user_id = ? ORDER BY is_default DESC, name', user.id)
  const dl = (q: string) => `/links/${l.id}/code.${q}`
  return page(c, {
    title: `Style: ${name(l)}`, nav: 'links', scripts: ['studio.js'], body: html`${linkHead(c, l, 'style', localWarning(c))}
    <div class="studio"><form method="post" enctype="multipart/form-data" data-studio data-text="${payload(l, b, 'qr')}" data-preview="/links/${l.id}/preview.svg">
      ${themes.length ? html`<fieldset><legend>Start from a saved style</legend><div class="choices">${themes.map((t) => html`<button type="button" class="button line small" data-theme="${t.design}">${t.name}</button>`)}</div></fieldset>` : ''}
      ${designFields(user, l.design, l.gtin)}
      <div class="actions" style="margin-top:1.4rem"><button class="button">Save style</button><button class="button line" name="save_as" value="1">Save and keep as a reusable style</button></div></form>
    <div class="preview"><div class="canvas" id="preview" role="img" aria-label="Preview of the code">${raw(svg)}</div><p class="note warn" id="scan-warning" style="margin-top:1rem" hidden></p>
      <p class="hint" id="unsaved" hidden>Save the style to download this version.</p>
      <div class="actions" id="downloads" style="margin-top:1rem"><a class="button small" href="${dl('svg?download=1')}">SVG for print</a><a class="button line small" href="${dl('png?size=1200&download=1')}">PNG</a><a class="button line small" href="${dl('png?size=4000&download=1')}">Large PNG</a></div>
      <p class="hint" style="margin-top:.8rem">Scan the preview with your phone to test it. <a href="/guides/size">How big should I print it?</a></p></div></div>`,
  })
}

export function settingsPage(c: Ctx, l: Link, error = '') {
  const user = c.get('user')!, L = limitsFor(user), doms = all('SELECT id, host FROM domains WHERE user_id = ? AND verified_at IS NOT NULL', user.id)
  const extra = isExtra(user, l.id)
  const lock = L.controls ? '' : html` <a class="lock" href="/pricing">Upgrade</a>`
  return page(c, {
    title: `Settings: ${name(l)}`, nav: 'links', status: error ? 422 : 200, body: html`${linkHead(c, l, 'settings', error ? html`<div class="note bad" role="alert"><p>${error}</p></div>` : '')}
    <form method="post">
      <section class="section"><div><h2>Where it goes</h2><p>Codes you have already printed follow this straight away.</p></div><div>
        ${extra ? html`<div class="note"><p>You have more links than your plan includes. This one keeps working, but you need to <a href="/pricing">upgrade</a> to change where it goes.</p></div>` : ''}${l.page ? html`<p>This link opens a page of links. <a href="/links/${l.id}/page">Change the page</a></p>` : field('Web address', 'url', l.url, { required: true, attrs: `inputmode="url" autocapitalize="off" spellcheck="false" ${extra ? 'readonly' : ''}` })}${checkbox('Pause this link', 'paused', l.paused, 'Visitors see a short "not available" page until you turn it back on.')}</div></section>
      <section class="section"><div><h2>Name</h2><p>The short code inside the QR never changes, so renaming does not affect anything printed as a code. People using the old name in words will no longer get through.</p></div><div>
        ${field('Link name', 'slug', l.slug, { required: true, attrs: 'autocapitalize="off" spellcheck="false"' })}${field('Title, only you see this', 'title', l.title)}${field('Tags', 'tags', l.tags.replaceAll(',', ', '), { hint: 'Separate with commas' })}
        ${doms.length ? select('Web address to use', 'domain_id', String(l.domain_id ?? ''), [['', new URL(c.get('base')).host], ...doms.map((d): [string, string] => [String(d.id), d.host])], 'Changing this changes the code. Reprint it if you want the new address on it. The old one keeps working.') : ''}</div></section>
      <section class="section"><div><h2>Limits${lock}</h2><p>Stop the link on a date, or ask visitors for a password.</p></div><div>
        <div class="field"><label for="f-exp">Stop working after</label><input id="f-exp" type="datetime-local" name="expires_at" data-utc="${l.expires_at ?? ''}" ${L.controls || l.expires_at ? '' : 'disabled'}></div>
        ${field('Then send people to', 'expired_url', l.expired_url, { hint: 'Leave blank to show a short message', attrs: extra ? 'readonly' : L.controls || l.expired_url ? '' : 'disabled' })}
        ${field(l.password_hash ? 'Change the password' : 'Password', 'password', '', { hint: l.password_hash ? 'Leave blank to keep the current one' : '', attrs: `autocomplete="new-password" ${L.controls ? '' : 'disabled'}` })}${l.password_hash ? checkbox('Remove the password', 'clear_password', false) : ''}</div></section>
      ${rulesSection(user, l, extra)}
      ${l.page ? '' : html`<section class="section"><div><h2>Campaign labels</h2><p>Added to the address so Google Analytics and similar tools know where the visit came from.</p></div><div class="row">${UTM_FIELDS.map((k) => field(k[0].toUpperCase() + k.slice(1), 'utm_' + k, l.utm[k] ?? '', { placeholder: { source: 'window-sticker', medium: 'qr', campaign: 'summer' }[k] }))}</div></section>`}
      <section class="section"><div><h2>Product number</h2><p>For packaging. <a href="/guides/product-codes">Do I need this?</a></p></div><div>${field('GTIN', 'gtin', l.gtin, { hint: 'The number under the barcode, 8 to 14 digits', attrs: 'inputmode="numeric"' })}</div></section>
      <button class="button">Save settings</button></form>
    <section class="section" style="margin-top:2.5rem"><div><h2>Delete</h2></div><div><p>Every printed copy of this code will stop working, and its results will be erased. If you only want to stop it for now, pause it.</p>
      <form method="post" action="/links/${l.id}/delete" data-sure="Delete ${name(l)}? Printed codes will stop working and this cannot be undone."><button class="button bad">Delete link</button></form></div></section>`,
  })
}

/** datetime-local fields are filled in and sent in the visitor's own time zone by app.js. */
const time = (label: string, name: string, iso: string, off: string) => html`<div class="field"><label for="f-${name}">${label}</label><input id="f-${name}" type="datetime-local" name="${name}" data-utc="${iso}" ${off}></div>`
function rulesSection(user: User, l: Link, extra: boolean) {
  const allowed = limitsFor(user).routing, blank: Rule = { device: '', country: '', from: '', to: '', url: '' }
  const rows = allowed && !extra && l.rules.length < MAX_RULES ? [...l.rules, blank] : l.rules
  return html`<section class="section" id="rules"><div><h2>Exceptions${allowed ? '' : html` <a class="lock" href="/pricing">Upgrade</a>`}</h2><p>Send some people somewhere else, by phone, country or date. The first one that fits is used. Everyone else goes to the usual place.</p></div><div>
    ${rows.length ? rows.map((r, i) => html`<fieldset class="rule" ${extra ? 'disabled' : ''}><legend class="sr">Exception ${i + 1}</legend><div class="row">
      ${select('Phone or computer', `rule_device_${i}`, r.device, [['', 'Any'], ...Object.entries(DEVICES)])}${select('Country', `rule_country_${i}`, r.country, [['', 'Any'], ...COUNTRIES])}
      ${time('From', `rule_from_${i}`, r.from, '')}${time('Until', `rule_to_${i}`, r.to, '')}</div>
      ${field('Send them to', `rule_url_${i}`, r.url, { attrs: 'inputmode="url" autocapitalize="off" spellcheck="false"', placeholder: r.url ? '' : 'apps.apple.com/your-app' })}
      ${r.url ? checkbox('Remove this exception', `rule_gone_${i}`, false) : ''}</fieldset>`) : html`<p class="hint">Such as the App Store for iPhones, or a Christmas menu in December.</p>`}
    ${allowed && l.rules.length ? html`<p class="hint">Save to add another. To change the order, remove one and add it again.</p>` : ''}</div></section>`
}

export function newPage(c: Ctx, v: { title?: string; slug?: string } = {}, error = '') {
  return page(c, { title: 'Make a page of links', nav: 'links', status: error ? 422 : 200, body: html`<div class="narrow"><p class="crumb"><a href="/links">All links</a></p><h1>Make a page of links</h1><p>One code opens a page with your menu, bookings, map and social links. You can change it whenever you like.</p>
    ${error ? html`<div class="note bad" role="alert"><p>${error}</p></div>` : ''}<form method="post">${field('Heading', 'title', v.title, { required: true, placeholder: 'The Corner Cafe', attrs: 'maxlength="80"' })}${field('Link name', 'slug', v.slug, { hint: 'Leave blank for three random words', attrs: 'autocapitalize="off" spellcheck="false"' })}<button class="button">Make page</button></form></div>` })
}

export function pageEditor(c: Ctx, l: Link, error = '') {
  const user = c.get('user')!, p = l.page!, extra = isExtra(user, l.id), rows = [...p.items, ...Array.from({ length: Math.min(3, Math.max(0, MAX_ITEMS - p.items.length)) }, () => ({ id: '', label: '', url: '' }))]
  return page(c, {
    title: `Page: ${name(l)}`, nav: 'links', status: error ? 422 : 200, body: html`${linkHead(c, l, 'page', error ? html`<div class="note bad" role="alert"><p>${error}</p></div>` : '')}
    ${extra ? html`<div class="note"><p>You have more links than your plan includes. This page keeps working, but you need to <a href="/pricing">upgrade</a> to change it.</p></div>` : ''}
    <div class="studio"><form method="post"><fieldset ${extra ? 'disabled' : ''}><button class="sr" tabindex="-1" aria-hidden="true">Save page</button>
      ${field('Heading', 'title', p.title, { required: true, attrs: 'maxlength="80"' })}<div class="field"><label for="f-text">A few words</label><textarea id="f-text" name="text" maxlength="300" style="min-height:4.5rem">${p.text}</textarea></div>
      <h2>Links</h2><p class="hint">For a phone number use tel:+441234567890, and for email mailto:you@example.com. Clear both boxes to remove a link.</p>
      ${rows.map((r, i) => html`<div class="item"><input type="hidden" name="id_${i}" value="${r.id}">${field('Words on the button', `label_${i}`, r.label, { attrs: 'maxlength="80"', placeholder: i ? '' : 'See the menu' })}${field('Where it goes', `url_${i}`, r.url, { attrs: 'autocapitalize="off" spellcheck="false"', placeholder: i ? '' : 'yourshop.co.uk/menu' })}${i && r.id ? html`<button class="copy" name="up" value="${i}" aria-label="Move ${r.label} up">Move up</button>` : html`<span></span>`}</div>`)}
      <button class="button">Save page</button></fieldset></form>
    <div class="preview"><div class="canvas">${linkPageBody(c, l, false)}</div><p class="hint" style="margin-top:.8rem">This is the saved page. Its buttons use the colour and logo from <a href="/links/${l.id}/style">Style and download</a>.</p><p><a href="${linkBase(l, c.get('base'))}/${l.slug}" target="_blank" rel="noopener">Open the page</a></p></div></div>`,
  })
}

export function stylesPage(c: Ctx, edit?: { id: number; name: string; design: Design; is_default: number }) {
  const user = c.get('user')!, L = limitsFor(user), rows = all('SELECT * FROM themes WHERE user_id = ? ORDER BY is_default DESC, name', user.id)
  const full = L.themes != null && rows.length >= L.themes
  const d = edit?.design ?? { format: 'qr', fg: '#1e1a4d', bg: '#ffffff', pattern: 'rounded', eyes: 'rounded', margin: 4, ecc: 'M', caption: '', logoId: null }
  return page(c, {
    title: 'Styles', nav: 'styles', scripts: full && !edit ? [] : ['studio.js'], body: html`<h1>Styles</h1><p>Save the look of your codes once and use it on every link. New links use the style you mark as your usual one.</p>
    ${rows.length ? html`<table style="margin-bottom:2.5rem"><tr><th>Style</th><th>Used for new links</th><th></th></tr>${rows.map((t) => html`<tr><td><a href="/styles?edit=${t.id}">${t.name}</a></td><td>${t.is_default ? 'Yes' : 'No'}</td><td class="r"><form method="post" action="/styles/${t.id}/delete" data-sure="Delete the style ${t.name}? Codes that already use it do not change."><button class="copy">Delete</button></form></td></tr>`)}</table>` : ''}
    ${full && !edit ? html`<div class="note"><p>Your plan includes ${plural(L.themes!, 'saved style')}. <a href="/pricing">Upgrade for more</a>, or edit the one you have.</p></div>` : html`<h2>${edit ? `Edit ${edit.name}` : 'New style'}</h2>
    <div class="studio"><form method="post" data-studio data-text="${c.get('base')}/x7Kp2q"><input type="hidden" name="id" value="${edit?.id ?? ''}">${field('Style name', 'name', edit?.name, { required: true, attrs: 'maxlength="50"' })}${designFields(user, d, null)}
      <div style="margin-top:1.2rem">${checkbox('Use this for new links', 'is_default', edit?.is_default)}</div><button class="button">Save style</button></form>
      <div class="preview"><div class="canvas" id="preview" role="img" aria-label="Preview of the style"></div><p class="note warn" id="scan-warning" style="margin-top:1rem" hidden></p></div></div>`}`,
  })
}

export function domainsPage(c: Ctx) {
  const user = c.get('user')!, L = limitsFor(user), rows = all('SELECT * FROM domains WHERE user_id = ? ORDER BY host', user.id), target = new URL(c.get('base')).hostname
  return page(c, {
    title: 'Web addresses', nav: 'domains', body: html`<h1>Your own web addresses</h1><p>Use an address such as go.yourshop.co.uk on your codes instead of ${target}. You need to own the domain and be able to change its DNS records.</p>
    ${rows.map((d) => html`<section class="section"><div><h2 class="break">${d.host}</h2><p><span class="state ${d.verified_at ? 'ok' : 'warn'}">${d.verified_at ? 'Connected' : 'Waiting for DNS'}</span></p></div><div>
      ${d.verified_at ? html`<p>Choose this address when you make a link, or in a link's settings.</p>` : html`<p>Add these two records where you manage ${d.host.split('.').slice(1).join('.')}, then check again. New records can take up to an hour to show.</p><div class="scroll"><table><tr><th>Type</th><th>Name</th><th>Value</th></tr><tr><td>CNAME</td><td>${d.host}</td><td>${target}</td></tr><tr><td>TXT</td><td>_qricklinks.${d.host}</td><td class="break">${d.token}</td></tr></table></div>`}
      <div class="actions">${d.verified_at ? '' : html`<form method="post" action="/domains/${d.id}/verify"><button class="button small">Check again</button></form>`}<form method="post" action="/domains/${d.id}/delete" data-sure="Remove ${d.host}? Codes printed with this address will stop working."><button class="button line small">Remove</button></form></div></div></section>`)}
    ${L.domains === 0 ? html`<div class="note"><p>This comes with the paid plans. <a href="/pricing">See plans</a></p></div>` : L.domains != null && rows.length >= L.domains ? html`<div class="note"><p>Your plan includes ${plural(L.domains, 'address', 'addresses')}. <a href="/pricing">Upgrade for more</a></p></div>`
      : html`<form method="post" style="max-width:32rem">${field('Add an address', 'host', '', { placeholder: 'go.yourshop.co.uk', required: true, attrs: 'autocapitalize="off" spellcheck="false"' })}<button class="button">Add address</button></form>`}`,
  })
}

export function bulkPage(c: Ctx, result?: { made: Link[]; problems: string[] }) {
  return page(c, {
    title: 'Bulk create', nav: 'bulk', body: html`<h1>Make many links at once</h1>
    ${result ? html`<div class="note ${result.problems.length ? 'warn' : ''}"><p>${plural(result.made.length, 'link')} made.${result.problems.length ? ` ${plural(result.problems.length, 'row')} skipped:` : ''}</p>${result.problems.length ? html`<ul>${result.problems.map((p) => html`<li>${p}</li>`)}</ul>` : ''}</div>
      ${result.made.length ? html`<p><a class="button" href="/links/export.csv?ids=${result.made.map((l) => l.id).join('.')}">Download these as a spreadsheet</a></p>` : ''}` : ''}
    <p>Upload a CSV file, which any spreadsheet can save. The first row names the columns. Only <strong>url</strong> is needed. You can also use title, name, tags and gtin. Up to 1,000 rows.</p>
    <pre>url,title,name,tags\nhttps://example.com/red,Red mug,red-mug,mugs\nhttps://example.com/blue,Blue mug,blue-mug,mugs</pre>
    <form method="post" enctype="multipart/form-data"><div class="field"><label for="csv">CSV file</label><br><input id="csv" type="file" name="csv" accept=".csv,text/csv" required></div><button class="button">Make links</button></form>`,
  })
}

function teamSection(user: User, seats: number | null, sent?: { link: string; email: string; sent: boolean }) {
  const people = membersOf(user), waiting = invitesOf(user), used = 1 + people.length + waiting.length, roles = Object.entries(ROLES)
  return html`<section class="section" id="team"><div><h2>Team</h2><p>People you invite log in as themselves and work on your links. They cannot see your payments, password or API keys.</p></div><div>
    ${sent ? html`<div class="note ${sent.sent ? '' : 'warn'}"><p>${sent.sent ? `We emailed an invitation to ${sent.email}. You can also send them this link yourself:` : `We could not email ${sent.email}, so send them this link yourself:`}</p><code class="keybox">${sent.link}</code><p style="margin-top:.7rem"><button class="button small" type="button" data-copy="${sent.link}">Copy link</button></p></div>` : ''}
    ${people.length || waiting.length ? html`<div class="scroll"><table>${people.map((m) => html`<tr><td class="break">${m.name || m.email}<span class="hint">${m.name ? m.email + '. ' : ''}${m.active ? '' : 'Locked out, because your plan has no place left.'}</span></td>
      <td><form method="post" action="/account/team/members/${m.id}"><label class="sr" for="role${m.id}">What ${m.email} can do</label><select id="role${m.id}" name="role" data-go style="margin:0">${roles.map(([v, l]) => html`<option value="${v}" ${v === m.role ? 'selected' : ''}>${l}</option>`)}</select><noscript><button class="copy">Save</button></noscript></form></td>
      <td class="r"><form method="post" action="/account/team/members/${m.id}" data-sure="Remove ${m.email}? They will lose access straight away."><input type="hidden" name="action" value="remove"><button class="copy">Remove</button></form></td></tr>`)}
      ${waiting.map((i) => html`<tr><td class="break">${i.email}<span class="hint">Invited. The link works until ${date(i.expires_at)}.</span></td><td>${ROLES[i.role]}</td><td class="r"><form method="post" action="/account/team/invites/${i.id}/delete"><button class="copy">Cancel</button></form></td></tr>`)}</table></div>` : ''}
    ${seats == null || used < seats ? html`<form method="post" action="/account/team" style="margin-top:1rem"><div class="row">${field('Email of the person to invite', 'email', '', { type: 'email', required: true })}${select('What they can do', 'role', 'editor', roles)}</div><button class="button line">Invite</button>${seats == null ? '' : html`<p class="hint" style="margin-top:.7rem">${num(used)} of ${plural(seats, 'place')} used, counting you.</p>`}</form>`
      : html`<p>${seats > 1 ? `All ${seats} places are used, counting you.` : 'Inviting other people comes with a bigger plan.'} <a href="/pricing">See plans</a></p>`}</div></section>`
}

export function accountPage(c: Ctx, newKey = '', invited?: { link: string; email: string; sent: boolean }) {
  const user = c.get('user')!, p = planById(user.plan_id)!, L = limitsFor(user), a = allowance(user, 'links'), t = totalAllowance(user)
  const pays = all('SELECT * FROM payments WHERE user_id = ? ORDER BY at DESC LIMIT 24', user.id), keys = all('SELECT * FROM api_keys WHERE user_id = ? ORDER BY id DESC', user.id), themes = all('SELECT count(*) AS n FROM themes WHERE user_id = ?', user.id)[0].n
  const teams = teamsOf(user.id), pagesMade = all('SELECT count(*) AS n FROM links WHERE user_id = ? AND page IS NOT NULL', user.id)[0].n
  const row = (label: string, n: number, cap: number | null) => html`<tr><td>${label}</td><td class="r">${cap == null ? `${num(n)}, no limit` : `${num(n)} of ${num(cap)}`}</td></tr>`
  return page(c, {
    title: 'Account', nav: 'account', body: html`<h1>Account</h1>
    ${newKey ? html`<div class="note warn"><p><strong>Copy your new API key now.</strong> It will not be shown again.</p><code class="keybox">${newKey}</code><p style="margin-top:.7rem"><button class="button small" type="button" data-copy="${newKey}">Copy key</button></p></div>` : ''}
    <section class="section"><div><h2>Plan</h2></div><div><p><strong>${p.name}</strong>${user.sub_amount ? `, ${money(user.sub_amount)} a ${user.sub_interval}` : user.plan_source === 'manual' ? ', set up for you by the site owner' : ''}.
      ${user.sub_ends ? (user.sub_cancelling ? `Ends on ${date(user.sub_ends)}. Your links keep working after that.` : `Renews on ${date(user.sub_ends)}.`) : ''}</p>
      ${user.sub_status === 'past_due' ? html`<div class="note bad"><p>Your last payment did not go through. Update your card to keep your plan.</p></div>` : ''}
      <table><tr><th>This month</th><th class="r">Used</th></tr>${t.limit == null ? '' : row(COUNT_LABELS.total_links, t.used, t.limit)}${row(COUNT_LABELS.links, a.used, a.limit)}${row(COUNT_LABELS.custom_names, used(user.id, 'custom_names'), L.custom_names)}${row(COUNT_LABELS.pages, pagesMade, L.pages)}${row(COUNT_LABELS.themes, themes, L.themes)}</table>
      ${user.bonus_links ? html`<p class="hint">Includes ${plural(user.bonus_links, 'bonus link')}.</p>` : ''}
      <div class="actions" style="margin-top:1.2rem"><a class="button" href="/pricing">${p.price_month ? 'Change plan' : 'Upgrade'}</a>${user.stripe_customer && billingReady() ? html`<form method="post" action="/billing/portal"><button class="button line">Card, invoices${hasLivePlan(user) ? ' and cancelling' : ''}</button></form>` : ''}</div>
      ${pays.length ? html`<details style="margin-top:1.5rem"><summary>Payments</summary><table>${pays.map((x) => html`<tr><td>${date(x.at)}</td><td class="r">${money(x.amount, x.currency)}</td></tr>`)}</table></details>` : ''}</div></section>
    ${teamSection(user, L.seats, invited)}
    ${teams.length ? html`<section class="section"><div><h2>Accounts you work in</h2></div><div><table>${teams.map((t) => html`<tr><td class="break">${t.account.name || t.account.email}<span class="hint">${ROLES[t.role]}</span></td><td class="r"><div class="actions" style="justify-content:flex-end"><form method="post" action="/account/team/switch"><input type="hidden" name="account" value="${t.account.id}"><button class="button line small">Open</button></form>
      <form method="post" action="/account/team/leave" data-sure="Leave this account? You will need a new invitation to come back."><input type="hidden" name="account" value="${t.account.id}"><button class="copy">Leave</button></form></div></td></tr>`)}</table></div></section>` : ''}
    <section class="section"><div><h2>Your details</h2></div><form method="post" action="/account">${field('Name', 'name', user.name, { attrs: 'autocomplete="name"' })}${field('Email', 'email', user.email, { type: 'email', required: true, hint: mailReady() && !user.verified_at ? 'Not confirmed yet' : '' })}
      ${L.monitoring ? checkbox('Email me when a destination breaks', 'alerts', user.alerts) : ''}<button class="button line">Save details</button></form></section>
    <section class="section"><div><h2>Password</h2><p>Changing it logs you out everywhere else.</p></div><form method="post" action="/account/password">${user.password_hash ? field('Current password', 'current', '', { type: 'password', required: true, attrs: 'autocomplete="current-password"' }) : ''}
      ${field('New password', 'password', '', { type: 'password', required: true, hint: 'At least 10 characters', attrs: 'autocomplete="new-password" minlength="10"' })}<button class="button line">Change password</button></form></section>
    <section class="section"><div><h2>API</h2><p>Make and manage links from your own software.</p></div><div>${L.api ? html`${keys.length ? html`<table>${keys.map((k) => html`<tr><td>${k.name}<span class="hint">${k.hint}…, ${k.used_at ? `last used ${date(k.used_at)}` : 'not used yet'}</span></td><td class="r"><form method="post" action="/account/keys/${k.id}/delete" data-sure="Delete this key? Software using it will stop working."><button class="copy">Delete</button></form></td></tr>`)}</table>` : ''}
      <form method="post" action="/account/keys" style="margin-top:1rem">${field('Name for a new key', 'name', '', { required: true, placeholder: 'Website' })}<button class="button line">Create key</button></form>
      <details style="margin-top:1.4rem"><summary>How to use it</summary><pre>curl ${c.get('base')}/api/v1/links \\\n  -H "Authorization: Bearer YOUR_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '{"url":"https://example.com/menu","title":"Menu"}'</pre>
      <table><tr><th>Request</th><th>What it does</th></tr><tr><td>GET /api/v1/links</td><td>List links. Add ?q= to search, ?page= to go further back.</td></tr><tr><td>POST /api/v1/links</td><td>Make a link from url, slug, title, tags, utm, gtin, expires_at, password and design.</td></tr><tr><td>GET /api/v1/links/ID</td><td>One link</td></tr><tr><td>PATCH /api/v1/links/ID</td><td>Change any of the fields above</td></tr><tr><td>DELETE /api/v1/links/ID</td><td>Delete a link</td></tr><tr><td>GET /api/v1/links/ID/stats?days=30</td><td>Results</td></tr><tr><td>GET /api/v1/links/ID/code.svg</td><td>The code. Also code.png?size=1200</td></tr></table></details>`
      : html`<p>This comes with a bigger plan. <a href="/pricing">See plans</a></p>`}</div></section>
    <section class="section"><div><h2>Leave</h2></div><div><p>Download everything first if you might want it: <a href="/account/export.json">download my data</a>.</p><form method="post" action="/account/delete" data-sure="Delete your account, all your links and all their results? Printed codes will stop working. This cannot be undone.">${field('Type your email address to confirm', 'confirm', '', { required: true, attrs: 'autocomplete="off"' })}<button class="button bad">Delete my account</button></form></div></section>`,
  })
}
