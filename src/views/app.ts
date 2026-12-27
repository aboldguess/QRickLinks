import { html, raw } from 'hono/html'
import type { User } from '../lib/auth.ts'
import { billingReady, hasLivePlan } from '../lib/billing.ts'
import { payload } from '../lib/codes.ts'
import { all } from '../db.ts'
import { destination, FORMATS, PALETTE, tagsOf, UTM_FIELDS, type Design, type Link } from '../lib/links.ts'
import { allowance, COUNT_LABELS, isExtra, limitsFor, planById, totalAllowance, used } from '../lib/plans.ts'
import { mailReady } from '../lib/mail.ts'
import { money, setting } from '../lib/settings.ts'
import type { Stats } from '../lib/visits.ts'
import { citiesReady } from '../lib/geo.ts'
import { barChart, cityRanking, closeUp, credit, hourChart, ranking, worldMap } from './charts.ts'
import { bareUrl, checkbox, date, field, num, page, plural, select, type Ctx } from './layout.ts'

const STATES: Record<string, [string, string]> = { ok: ['ok', 'Destination works'], warn: ['warn', 'Could not check'], down: ['down', 'Destination broken'], unknown: ['', 'Not checked yet'] }
function linkState(l: Link) {
  if (l.blocked_reason) return ['down', 'Blocked']
  if (l.paused) return ['', 'Paused']
  if (l.expires_at && l.expires_at < new Date().toISOString()) return ['', 'Expired']
  return STATES[l.health]
}
export const linkBase = (l: Link, base: string) => (l.host ? `https://${l.host}` : base)
const name = (l: Link) => l.title || l.page_title || l.slug

function localWarning(c: Ctx) {
  const host = new URL(c.get('base')).hostname
  if (host !== 'localhost' && !/^(127|10|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(host) && !host.endsWith('.local')) return ''
  return html`<div class="note warn"><p><strong>Do not print codes yet.</strong> This site's public address is set to ${bareUrl(c.get('base'))}, which only works ${host === 'localhost' || host.startsWith('127.') ? 'on this computer' : 'on your own network'}. ${c.get('user')!.is_admin ? html`<a href="/admin/settings">Set the public address</a> first.` : 'Ask the site owner to set the public address first.'}</p></div>`
}

export function linksPage(c: Ctx, o: { links: Link[]; total: number; q: string; tag: string; pageNo: number; draft?: { url?: string; slug?: string } }) {
  const user = c.get('user')!, a = allowance(user, 'links'), t = totalAllowance(user), n = allowance(user, 'custom_names'), base = c.get('base'), tags = tagsOf(user)
  const pages = Math.ceil(o.total / 50), qs = (p: number) => `/links?${new URLSearchParams({ q: o.q, tag: o.tag, page: String(p) })}`
  const doms = all('SELECT id, host FROM domains WHERE user_id = ? AND verified_at IS NOT NULL', user.id)
  return page(c, {
    title: 'Links', nav: 'links', body: html`${localWarning(c)}
    ${mailReady() && !user.verified_at ? html`<div class="note warn"><p>Confirm your email address to start making links. We sent a message to ${user.email}.</p><form method="post" action="/account/verify"><button class="button small">Send it again</button></form></div>` : ''}
    <form class="maker" method="post" action="/links"><label for="f-url">Where should people end up?</label>
      <div class="line-in"><input id="f-url" name="url" required placeholder="yourshop.co.uk/menu" value="${o.draft?.url ?? ''}" inputmode="url" autocapitalize="off" autocomplete="off" spellcheck="false"><button class="button">Make link and code</button></div>
      <details ${o.draft?.slug ? 'open' : ''}><summary>Choose the name, title or tags</summary><div class="row">
        ${field('Link name', 'slug', o.draft?.slug, { placeholder: 'summer-menu', hint: n.limit == null ? 'Leave blank for three random words' : `${plural(n.left, 'choice')} left this month` })}
        ${field('Title, only you see this', 'title', '', { hint: 'Such as "Window sticker"' })}${field('Tags', 'tags', '', { hint: 'Separate with commas' })}
        ${doms.length ? select('Web address', 'domain_id', '', [['', new URL(base).host], ...doms.map((d): [string, string] => [String(d.id), d.host])]) : ''}</div></details>
      <p class="meter">${t.limit != null && t.left <= a.left ? `You have ${num(t.used)} of the ${plural(t.limit, 'link')} your plan includes.` : a.limit == null ? 'No limit on new links with your plan.' : `${num(a.left)} of ${num(a.limit)} new links left this month.`} ${Math.min(a.left, t.left) <= 3 ? html`<a href="/pricing" style="color:inherit">Get more</a>` : ''}</p></form>
    <div class="page-head"><h1>Links</h1>${user.is_admin || limitsFor(user).monitoring ? html`<form method="post" action="/links/check"><button class="button line small">Check all destinations</button></form>` : ''}</div>
    ${o.total || o.q || o.tag ? html`<form class="toolbar" method="get"><div><label class="sr" for="q">Search links</label><input id="q" type="search" name="q" value="${o.q}" placeholder="Search links"></div>
      ${tags.length ? html`<div><label class="sr" for="tag">Show tag</label><select id="tag" name="tag" data-go><option value="">All tags</option>${tags.map((t) => html`<option ${t === o.tag ? 'selected' : ''}>${t}</option>`)}</select></div>` : ''}<button class="button line small">Search</button>${limitsFor(user).export ? html`<a href="/links/export.csv">Download as spreadsheet</a>` : ''}</form>` : ''}
    ${o.links.length ? html`<ul class="links">${o.links.map((l) => { const [cls, label] = linkState(l), b = linkBase(l, base); return html`<li class="link">
      <a href="/links/${l.id}/style" aria-label="Style the code for ${name(l)}"><img src="/links/${l.id}/code.svg?v=${encodeURIComponent(l.design.fg + l.design.bg + l.design.pattern + l.design.format + l.design.caption + l.design.logoId + l.design.eyes + l.design.margin + l.gtin + b)}" alt="" loading="lazy" width="80" height="80"></a>
      <div><h2><a href="/links/${l.id}">${name(l)}</a></h2><p><span class="break">${bareUrl(b)}/${l.slug}</span> <button type="button" class="copy" data-copy="${b}/${l.slug}">Copy</button></p><p class="to">Goes to ${bareUrl(l.url)}</p>
        <p><span class="state ${cls}">${label}</span> ${l.tags ? l.tags.split(',').map((t) => html` <a class="tag" href="/links?tag=${encodeURIComponent(t)}">${t}</a>`) : ''}</p></div>
      <p class="tally"><strong>${num(l.scans + l.clicks)}</strong><span>${l.scans + l.clicks === 1 ? 'visit' : 'visits'}</span></p>
      <div class="actions"><a class="button line small" href="/links/${l.id}/code.png?size=1200&amp;download=1">Download</a></div></li>` })}</ul>
      ${pages > 1 ? html`<p class="actions" style="margin-top:1.5rem">${o.pageNo > 1 ? html`<a href="${qs(o.pageNo - 1)}">Newer</a>` : ''}<span>Page ${o.pageNo} of ${pages}</span>${o.pageNo < pages ? html`<a href="${qs(o.pageNo + 1)}">Older</a>` : ''}</p>` : ''}`
      : o.q || o.tag ? html`<div class="empty"><p>No links match. <a href="/links">Show all links</a></p></div>` : html`<div class="empty"><h2>Your first code is one paste away</h2><p>Put any web address in the yellow box. You get a QR code to print and a short link to share, and you can change where they go at any time.</p></div>`}`,
  })
}

function linkHead(c: Ctx, l: Link, tab: string, extra: unknown = '') {
  const b = linkBase(l, c.get('base')), [cls, label] = linkState(l)
  const t = (key: string, text: string) => html`<a href="/links/${l.id}${key ? '/' + key : ''}" ${tab === key ? raw('aria-current="page"') : ''}>${text}</a>`
  return html`<p class="crumb"><a href="/links">All links</a></p><div class="page-head" style="margin-bottom:.4rem"><h1 class="break">${name(l)}</h1><span class="state ${cls}">${label}</span></div>
    <p class="addresses"><span>${bareUrl(b)}/${l.slug} <button type="button" class="copy" data-copy="${b}/${l.slug}">Copy</button></span><span>${bareUrl(b)}/${l.code} <button type="button" class="copy" data-copy="${b}/${l.code}">Copy</button></span></p>
    <p class="break quiet">Goes to <a href="${destination(l)}" rel="noopener noreferrer" target="_blank">${bareUrl(l.url)}</a></p>
    ${l.blocked_reason ? html`<div class="note bad"><p>This link was blocked by the site owner: ${l.blocked_reason}. Visitors see a warning page.</p></div>` : ''}${extra}
    <nav class="tabs" aria-label="This link">${t('', 'Results')}${t('style', 'Style and download')}${t('settings', 'Settings')}</nav>`
}

/** What to say when there are no towns to show: an upgrade, a setup step for the owner, or that they are on their way. */
function cityHint(user: User) {
  if (!citiesReady()) return user.is_admin ? html`<p class="hint">Want towns and cities here too? <a href="/admin/map">Set up the visitor map</a>. It is free and takes about ten minutes.</p>` : ''
  return limitsFor(user).cities ? html`<p class="hint">Towns and cities will appear here as new visits come in.</p>` : html`<p>See which towns and cities people scan from. <a class="lock" href="/pricing">Upgrade</a></p>`
}

export function resultsPage(c: Ctx, l: Link, s: Stats, days: number) {
  const user = c.get('user')!, max = limitsFor(user).stats_days
  const ranges: [number, string][] = [[7, '7 days'], [30, '30 days'], [90, '90 days'], [365, '1 year'], [730, '2 years']]
  return page(c, {
    title: name(l), nav: 'links', body: html`${linkHead(c, l, '')}
    <p class="subnav"><span>Show the last</span>${ranges.map(([d, t]) => d <= max ? html`<a href="?days=${d}" ${d === days ? raw('aria-current="true"') : ''}>${t}</a>` : html`<a href="/pricing" class="quiet">${t} <span class="lock">Upgrade</span></a>`)}${limitsFor(user).export ? html`<a href="/links/${l.id}/visits.csv">Download as spreadsheet</a>` : ''}</p>
    <dl class="figures"><div><dt>Visits</dt><dd>${num(s.total)}</dd></div><div><dt>Scans</dt><dd>${num(s.scans)}</dd></div><div><dt>Clicks</dt><dd>${num(s.clicks)}</dd></div><div><dt>Different people each day</dt><dd>${num(s.unique)}</dd></div></dl>
    ${s.total ? html`${barChart(s.series, 'Visits')}<div class="breakdown">
      <section style="grid-column:1/-1">${worldMap(s.countries, s.cities)}${s.cities.length ? html`${closeUp(s.cities)}${credit}` : cityHint(user)}</section>${ranking('Countries', s.countries, s.total)}${s.cities.length ? cityRanking(s.cities, s.total) : ''}${ranking('Devices', s.devices, s.total)}${hourChart(s.hours)}
      ${ranking('Came from', s.referrers, s.total)}${ranking('Browsers', s.browsers, s.total)}${ranking('Systems', s.systems, s.total)}</div>`
      : html`<div class="empty"><h2>No visits in this period</h2><p>Scan the code with your phone and refresh this page. You should see one scan.</p><a class="button line" href="/links/${l.id}/style">Get the code</a></div>`}
    <section class="section" style="margin-top:2.5rem"><div><h2>Destination</h2><p>${l.checked_at ? `Checked ${date(l.checked_at)}` : 'Not checked yet'}</p></div><div>
      ${l.has_preview ? html`<p><img src="/links/${l.id}/preview" alt="Picture from the destination page" style="max-height:11rem;border:1px solid var(--line);border-radius:6px"></p>` : ''}
      <p>${l.page_title ? html`<strong>${l.page_title}</strong><br>` : ''}${l.health_note || 'We will open the page and tell you if it works.'}</p>
      <form method="post" action="/links/${l.id}/check"><button class="button line small">Check now</button></form></div></section>`,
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
        ${extra ? html`<div class="note"><p>You have more links than your plan includes. This one keeps working, but you need to <a href="/pricing">upgrade</a> to change where it goes.</p></div>` : ''}${field('Web address', 'url', l.url, { required: true, attrs: `inputmode="url" autocapitalize="off" spellcheck="false" ${extra ? 'readonly' : ''}` })}${checkbox('Pause this link', 'paused', l.paused, 'Visitors see a short "not available" page until you turn it back on.')}</div></section>
      <section class="section"><div><h2>Name</h2><p>The short code inside the QR never changes, so renaming does not affect anything printed as a code. People using the old name in words will no longer get through.</p></div><div>
        ${field('Link name', 'slug', l.slug, { required: true, attrs: 'autocapitalize="off" spellcheck="false"' })}${field('Title, only you see this', 'title', l.title)}${field('Tags', 'tags', l.tags.replaceAll(',', ', '), { hint: 'Separate with commas' })}
        ${doms.length ? select('Web address to use', 'domain_id', String(l.domain_id ?? ''), [['', new URL(c.get('base')).host], ...doms.map((d): [string, string] => [String(d.id), d.host])], 'Changing this changes the code. Reprint it if you want the new address on it. The old one keeps working.') : ''}</div></section>
      <section class="section"><div><h2>Limits${lock}</h2><p>Stop the link on a date, or ask visitors for a password.</p></div><div>
        <div class="field"><label for="f-exp">Stop working after</label><input id="f-exp" type="datetime-local" name="expires_at" data-utc="${l.expires_at ?? ''}" ${L.controls || l.expires_at ? '' : 'disabled'}></div>
        ${field('Then send people to', 'expired_url', l.expired_url, { hint: 'Leave blank to show a short message', attrs: extra ? 'readonly' : L.controls || l.expired_url ? '' : 'disabled' })}
        ${field(l.password_hash ? 'Change the password' : 'Password', 'password', '', { hint: l.password_hash ? 'Leave blank to keep the current one' : '', attrs: `autocomplete="new-password" ${L.controls ? '' : 'disabled'}` })}${l.password_hash ? checkbox('Remove the password', 'clear_password', false) : ''}</div></section>
      <section class="section"><div><h2>Campaign labels</h2><p>Added to the address so Google Analytics and similar tools know where the visit came from.</p></div><div class="row">${UTM_FIELDS.map((k) => field(k[0].toUpperCase() + k.slice(1), 'utm_' + k, l.utm[k] ?? '', { placeholder: { source: 'window-sticker', medium: 'qr', campaign: 'summer' }[k] }))}</div></section>
      <section class="section"><div><h2>Product number</h2><p>For packaging. <a href="/guides/product-codes">Do I need this?</a></p></div><div>${field('GTIN', 'gtin', l.gtin, { hint: 'The number under the barcode, 8 to 14 digits', attrs: 'inputmode="numeric"' })}</div></section>
      <button class="button">Save settings</button></form>
    <section class="section" style="margin-top:2.5rem"><div><h2>Delete</h2></div><div><p>Every printed copy of this code will stop working, and its results will be erased. If you only want to stop it for now, pause it.</p>
      <form method="post" action="/links/${l.id}/delete" data-sure="Delete ${name(l)}? Printed codes will stop working and this cannot be undone."><button class="button bad">Delete link</button></form></div></section>`,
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

export function accountPage(c: Ctx, newKey = '') {
  const user = c.get('user')!, p = planById(user.plan_id)!, L = limitsFor(user), a = allowance(user, 'links'), t = totalAllowance(user)
  const pays = all('SELECT * FROM payments WHERE user_id = ? ORDER BY at DESC LIMIT 24', user.id), keys = all('SELECT * FROM api_keys WHERE user_id = ? ORDER BY id DESC', user.id), themes = all('SELECT count(*) AS n FROM themes WHERE user_id = ?', user.id)[0].n
  const row = (label: string, n: number, cap: number | null) => html`<tr><td>${label}</td><td class="r">${cap == null ? `${num(n)}, no limit` : `${num(n)} of ${num(cap)}`}</td></tr>`
  return page(c, {
    title: 'Account', nav: 'account', body: html`<h1>Account</h1>
    ${newKey ? html`<div class="note warn"><p><strong>Copy your new API key now.</strong> It will not be shown again.</p><code class="keybox">${newKey}</code><p style="margin-top:.7rem"><button class="button small" type="button" data-copy="${newKey}">Copy key</button></p></div>` : ''}
    <section class="section"><div><h2>Plan</h2></div><div><p><strong>${p.name}</strong>${user.sub_amount ? `, ${money(user.sub_amount)} a ${user.sub_interval}` : user.plan_source === 'manual' ? ', set up for you by the site owner' : ''}.
      ${user.sub_ends ? (user.sub_cancelling ? `Ends on ${date(user.sub_ends)}. Your links keep working after that.` : `Renews on ${date(user.sub_ends)}.`) : ''}</p>
      ${user.sub_status === 'past_due' ? html`<div class="note bad"><p>Your last payment did not go through. Update your card to keep your plan.</p></div>` : ''}
      <table><tr><th>This month</th><th class="r">Used</th></tr>${t.limit == null ? '' : row(COUNT_LABELS.total_links, t.used, t.limit)}${row(COUNT_LABELS.links, a.used, a.limit)}${row(COUNT_LABELS.custom_names, used(user.id, 'custom_names'), L.custom_names)}${row(COUNT_LABELS.themes, themes, L.themes)}</table>
      ${user.bonus_links ? html`<p class="hint">Includes ${plural(user.bonus_links, 'bonus link')}.</p>` : ''}
      <div class="actions" style="margin-top:1.2rem"><a class="button" href="/pricing">${p.price_month ? 'Change plan' : 'Upgrade'}</a>${user.stripe_customer && billingReady() ? html`<form method="post" action="/billing/portal"><button class="button line">Card, invoices${hasLivePlan(user) ? ' and cancelling' : ''}</button></form>` : ''}</div>
      ${pays.length ? html`<details style="margin-top:1.5rem"><summary>Payments</summary><table>${pays.map((x) => html`<tr><td>${date(x.at)}</td><td class="r">${money(x.amount, x.currency)}</td></tr>`)}</table></details>` : ''}</div></section>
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
