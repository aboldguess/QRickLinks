import { html, raw } from 'hono/html'
import type { User } from '../lib/auth.ts'
import { billingReady, isTestMode } from '../lib/billing.ts'
import { mailReady } from '../lib/mail.ts'
import { COUNT_LABELS, FLAG_LABELS, keptTerms, planById, type Limits, type Plan } from '../lib/plans.ts'
import { envValue, money, SECRET_KEYS, setting, type SettingKey } from '../lib/settings.ts'
import { citiesReady, geoStatus, hasKeys } from '../lib/geo.ts'
import { all, get } from '../db.ts'
import { countryName } from '../lib/countries.ts'
import { credit } from './charts.ts'
import { bareUrl, checkbox, date, field, num, page, plural, select, type Ctx } from './layout.ts'

const sub = (here: string) => { const reports = get('SELECT count(*) AS n FROM reports WHERE resolved_at IS NULL')!.n; return html`<nav class="subnav" aria-label="Admin">${[['', 'Overview'], ['users', 'People'], ['links', reports ? `Links and reports (${reports})` : 'Links and reports'], ['plans', 'Plans and offers'], ['map', 'Visitor map'], ['settings', 'Settings']].map(([k, l]) => html`<a href="/admin${k ? '/' + k : ''}" ${k === here ? raw('aria-current="page"') : ''}>${l}</a>`)}</nav>` }
const PAYING = `sub_status IN ('active','trialing','past_due') AND stripe_subscription IS NOT NULL`

export function overview(c: Ctx) {
  const n = (sql: string, ...a: any[]) => get(sql, ...a)!.n as number
  const month = new Date(Date.now() - 30 * 864e5).toISOString()
  const mrr = n(`SELECT coalesce(sum(CASE sub_interval WHEN 'year' THEN sub_amount / 12.0 ELSE sub_amount END), 0) AS n FROM users WHERE ${PAYING} AND sub_cancelling = 0`)
  const people = n('SELECT count(*) AS n FROM users WHERE is_admin = 0'), paying = n(`SELECT count(*) AS n FROM users WHERE ${PAYING}`)
  const base = c.get('base'), local = /localhost|127\.|192\.168\.|\/\/10\./.test(base)
  const todo: [boolean, string, string, string][] = [
    [!local && base.startsWith('https:'), 'Set your public address', '/admin/settings', local ? 'Codes printed now would only work on your own network.' : 'Use https so browsers trust your links.'],
    [mailReady(), 'Connect an email server', '/admin/settings#email', 'Needed for password resets, confirming new accounts and broken-link alerts.'],
    [billingReady() && !isTestMode(), 'Connect Stripe to take payments', '/admin/settings#money', billingReady() ? 'Stripe is in test mode. Swap in your live key when you are ready.' : 'Until then, people who choose a paid plan join a waiting list.'],
    [Boolean(setting('stripe_webhook_secret')), 'Add the Stripe webhook', '/admin/settings#money', 'So renewals and cancellations arrive at once.'],
    [citiesReady(), hasKeys() ? 'Fix the visitor map' : 'Turn on towns and cities', '/admin/map', hasKeys() ? geoStatus().problem || 'The city database has not been downloaded yet.' : 'Optional and free. Paid plans then show which towns people scan from.'],
    [Boolean(setting('business_name') && setting('support_email')), 'Add your business name and support email', '/admin/settings', 'They appear in the terms and privacy pages. Read both pages before you launch.'],
  ]
  const interest = all('SELECT p.name, count(*) AS n FROM plan_interest i JOIN plans p ON p.id = i.plan_id GROUP BY p.id ORDER BY n DESC')
  return page(c, {
    title: 'Admin', nav: 'admin', body: html`<h1>Admin</h1>${sub('')}
    ${todo.some(([ok]) => !ok) ? html`<h2>Before you launch</h2><ul class="todo">${todo.filter(([ok]) => !ok).map(([, t, href, why]) => html`<li><span class="state warn"><span class="sr">To do</span></span><div><a href="${href}">${t}</a><span class="hint">${why}</span></div></li>`)}</ul>` : ''}
    <dl class="figures"><div><dt>Monthly income</dt><dd>${money(Math.round(mrr))}</dd></div><div><dt>Paying customers</dt><dd>${num(paying)}</dd></div><div><dt>Accounts</dt><dd>${num(people)}</dd></div><div><dt>Pay for a plan</dt><dd>${people ? ((paying / people) * 100).toFixed(1) : '0'}%</dd></div></dl>
    <table><tr><th>Last 30 days</th><th></th></tr>
      <tr><td>New accounts</td><td class="r">${num(n('SELECT count(*) AS n FROM users WHERE is_admin = 0 AND created_at > ?', month))}</td></tr><tr><td>New links</td><td class="r">${num(n('SELECT count(*) AS n FROM links WHERE created_at > ?', month))}</td></tr>
      <tr><td>Scans and clicks</td><td class="r">${num(n('SELECT count(*) AS n FROM visits WHERE at > ?', month))}</td></tr>${all('SELECT currency, sum(amount) AS n FROM payments WHERE at > ? GROUP BY currency', month).map((r) => html`<tr><td>Payments received</td><td class="r">${money(r.n, r.currency)}</td></tr>`)}
      <tr><td>Customers who are cancelling</td><td class="r">${num(n(`SELECT count(*) AS n FROM users WHERE ${PAYING} AND sub_cancelling = 1`))}</td></tr>
      ${interest.map((i) => html`<tr><td>Waiting for ${i.name} to go on sale</td><td class="r">${num(i.n)}</td></tr>`)}</table>
    <p style="margin-top:2rem"><a href="/admin/backup">Download a backup of everything</a><span class="hint">Keep it private: it holds every account. To restore, stop the server and put the file in the data folder as qricklinks.db.</span></p>`,
  })
}

export function usersPage(c: Ctx, q: string) {
  const like = `%${q.replace(/[\\%_]/g, '\\$&')}%`
  const rows = all(`SELECT u.*, p.name AS plan, (SELECT count(*) FROM links WHERE user_id = u.id) AS links, (SELECT coalesce(sum(scans + clicks), 0) FROM links WHERE user_id = u.id) AS visits
    FROM users u JOIN plans p ON p.id = u.plan_id WHERE u.email LIKE ? ESCAPE '\\' OR u.name LIKE ? ESCAPE '\\' ORDER BY u.id DESC LIMIT 200`, like, like)
  return page(c, {
    title: 'People', nav: 'admin', body: html`<h1>People</h1>${sub('users')}<form class="toolbar"><div><label class="sr" for="q">Search people</label><input id="q" type="search" name="q" value="${q}" placeholder="Search by name or email"></div><button class="button line small">Search</button></form>
    <div class="scroll"><table><tr><th>Email</th><th>Plan</th><th class="r">Links</th><th class="r">Visits</th><th>Joined</th></tr>${rows.map((u) => html`<tr><td><a href="/admin/users/${u.id}">${u.email}</a>${u.is_admin ? ' (admin)' : ''}${u.suspended_at ? ' (suspended)' : ''}</td><td>${u.plan}</td><td class="r">${num(u.links)}</td><td class="r">${num(u.visits)}</td><td>${date(u.created_at)}</td></tr>`)}</table></div>${rows.length === 200 ? html`<p class="hint">Showing the newest 200. Search to find others.</p>` : ''}`,
  })
}

export function userPage(c: Ctx, u: User, plans: Plan[]) {
  const links = all('SELECT id, slug, title, url, page, rules, scans + clicks AS visits, blocked_reason FROM links WHERE user_id = ? ORDER BY id DESC LIMIT 50', u.id), pays = all('SELECT * FROM payments WHERE user_id = ? ORDER BY at DESC', u.id)
  const act = (a: string) => html`<input type="hidden" name="action" value="${a}">`
  return page(c, {
    title: u.email, nav: 'admin', body: html`${sub('users')}<h1 class="break">${u.email}</h1><p>${u.name ? u.name + '. ' : ''}Joined ${date(u.created_at)}. ${u.verified_at ? 'Email confirmed.' : 'Email not confirmed.'} ${u.suspended_at ? html`<strong>Suspended ${date(u.suspended_at)}.</strong>` : ''}</p>
    <section class="section"><div><h2>Plan</h2><p>${u.plan_source === 'stripe' ? `Pays ${money(u.sub_amount ?? 0)} a ${u.sub_interval} through Stripe. Change it there.` : 'A plan you set here is free of charge and does not end by itself.'}</p></div>${u.plan_source === 'stripe' ? html`<p><strong>${planById(u.plan_id)!.name}</strong></p>` : html`<form method="post">${act('plan')}${select('Plan', 'plan_id', String(u.plan_id), plans.map((p) => [String(p.id), p.name]))}<button class="button line">Set plan</button></form>`}</section>
    ${keptTerms(u) ? html`<section class="section"><div><h2>Older limits</h2><p>This person joined before the limits were lowered, so they keep their old ones while they stay on this plan.</p></div><form method="post" data-sure="Give this person the current limits of their plan? Links over the limit keep working.">${act('terms')}<button class="button line">Use the current limits</button></form></section>` : ''}
    <section class="section"><div><h2>Bonus links</h2><p>Extra new links every month, on top of the plan. They also raise the number of links in total.</p></div><form method="post">${act('bonus')}${field('Extra links a month', 'bonus', u.bonus_links, { type: 'number', attrs: 'min="0" max="100000"' })}<button class="button line">Save</button></form></section>
    <section class="section"><div><h2>Password</h2><p>Makes a temporary password that has to be changed at the next login.</p></div><form method="post" data-sure="Replace this person's password? They will be logged out.">${act('password')}<button class="button line">Make a temporary password</button></form></section>
    <section class="section"><div><h2>Access</h2></div><div class="actions">${u.id === c.get('user')!.id ? html`<p>This is you.</p>` : html`<form method="post" data-sure="${u.suspended_at ? 'Let this person back in? Their links will work again.' : 'Suspend this account? They will be logged out and all their links will stop.'}">${act(u.suspended_at ? 'restore' : 'suspend')}<button class="button ${u.suspended_at ? 'line' : 'bad'}">${u.suspended_at ? 'Restore account' : 'Suspend account'}</button></form>
      <form method="post" data-sure="${u.is_admin ? 'Remove admin access?' : 'Give this person full admin access, including everyone\'s data?'}">${act('admin')}<button class="button line">${u.is_admin ? 'Remove admin access' : 'Make admin'}</button></form>`}</div></section>
    ${pays.length ? html`<h2>Payments</h2><table>${pays.map((p) => html`<tr><td>${date(p.at)}</td><td class="r">${money(p.amount, p.currency)}</td></tr>`)}</table>` : ''}
    <h2 style="margin-top:2rem">Links</h2>${links.length ? linkTable(links) : html`<p>None yet.</p>`}`,
  })
}

/** Everywhere a link can lead, so that nothing is hidden from the owner of the site. */
const places = (l: { url: string; page?: string | null; rules?: string }) => [l.url, ...(l.page ? JSON.parse(l.page).items : []).map((i: { url: string }) => i.url), ...JSON.parse(l.rules ?? '[]').map((r: { url: string }) => r.url)].filter(Boolean).map(bareUrl).join(', ') || 'An empty page'
const linkTable = (rows: any[]) => html`<div class="scroll"><table><tr><th>Link</th><th>Goes to</th><th class="r">Visits</th><th></th></tr>${rows.map((l) => html`<tr><td>${l.slug}${l.email ? html`<br><a href="/admin/users/${l.user_id}">${l.email}</a>` : ''}</td><td class="break" style="min-width:14rem">${places(l)}${l.blocked_reason ? html`<br><strong>Blocked: ${l.blocked_reason}</strong>` : ''}</td><td class="r">${num(l.visits)}</td><td>
  <form method="post" action="/admin/links/${l.id}">${l.blocked_reason ? html`<button class="copy" name="action" value="unblock">Unblock</button>` : html`<label class="sr" for="why${l.id}">Reason</label><input id="why${l.id}" name="reason" placeholder="Reason" style="min-width:9rem"><button class="copy" name="action" value="block">Block</button>`}</form></td></tr>`)}</table></div>`

export function linksAdmin(c: Ctx, q: string) {
  const reports = all('SELECT r.*, l.slug, l.url, l.page, l.rules, l.id AS lid, l.blocked_reason FROM reports r JOIN links l ON l.id = r.link_id WHERE r.resolved_at IS NULL ORDER BY r.id DESC LIMIT 100')
  const like = `%${q.replace(/[\\%_]/g, '\\$&')}%`
  const rows = all(`SELECT l.id, l.slug, l.url, l.page, l.rules, l.user_id, l.blocked_reason, l.scans + l.clicks AS visits, u.email FROM links l JOIN users u ON u.id = l.user_id WHERE l.slug LIKE ? ESCAPE '\\' OR l.url LIKE ? ESCAPE '\\' OR l.page LIKE ? ESCAPE '\\' OR l.rules LIKE ? ESCAPE '\\' OR l.code = ? ORDER BY l.id DESC LIMIT 100`, like, like, like, like, q)
  return page(c, {
    title: 'Links and reports', nav: 'admin', body: html`<h1>Links and reports</h1>${sub('links')}
    <h2>Reports to look at</h2>${reports.length ? html`<ul class="guides">${reports.map((r) => html`<li><p><strong>${r.slug}</strong> goes to <span class="break">${places(r)}</span></p><p>"${r.reason}"${r.email ? ` from ${r.email}` : ''}, ${date(r.at)}</p><form class="actions" method="post" action="/admin/links/${r.lid}"><input type="hidden" name="reason" value="Reported as harmful"><button class="button bad small" name="action" value="block">Block the link</button><button class="button line small" name="action" value="dismiss">Dismiss</button></form></li>`)}</ul>` : html`<p>None. People can report a link from the foot of any page.</p>`}
    <h2 style="margin-top:2rem">All links</h2><form class="toolbar"><div><label class="sr" for="q">Search</label><input id="q" type="search" name="q" value="${q}" placeholder="Name, code or destination"></div><button class="button line small">Search</button></form>${linkTable(rows)}`,
  })
}

const pounds = (n: number | null) => (n == null ? '' : (n / 100).toFixed(2))
export function plansPage(c: Ctx, plans: Plan[]) {
  const cur = setting('currency').toUpperCase()
  return page(c, {
    title: 'Plans and offers', nav: 'admin', body: html`<h1>Plans and offers</h1>${sub('plans')}
    <p>Changes show on the pricing page straight away. New prices apply to new customers. People who already pay keep their price until they change plan. Limits apply to everyone on the plan, except accounts from before December 2026, which keep their old number of links and length of history if those were better. Links over the limit in total keep working, but where they go cannot be changed.</p>
    ${plans.map((p) => { const free = !p.price_month && !p.price_year, count = get('SELECT count(*) AS n FROM users WHERE plan_id = ?', p.id)!.n; return html`<details><summary>${p.name}: ${free ? 'free' : `${money(p.price_month)} a month or ${money(p.price_year)} a year`}, ${plural(count, 'person', 'people')}${p.archived ? ', hidden' : ''}</summary>
      <form method="post" action="/admin/plans/${p.id}"><div class="row">${field('Name', 'name', p.name, { required: true })}${field('Short description', 'tagline', p.tagline)}${field('Badge', 'badge', p.badge, { placeholder: 'Most popular' })}${field('Position', 'position', p.position, { type: 'number' })}</div>
      <div class="row">${field(`Price a month (${cur})`, 'price_month', pounds(p.price_month), { attrs: 'inputmode="decimal"' })}${field(`Price a year (${cur})`, 'price_year', pounds(p.price_year), { attrs: 'inputmode="decimal"' })}</div>
      <fieldset><legend>Special offer</legend><p class="hint">People who join during the offer keep the offer price.</p><div class="row">${field('Offer name', 'offer_name', p.offer_name, { placeholder: 'New year offer' })}${field('Offer price a month', 'offer_month', pounds(p.offer_month), { attrs: 'inputmode="decimal"' })}${field('Offer price a year', 'offer_year', pounds(p.offer_year), { attrs: 'inputmode="decimal"' })}${field('Last day', 'offer_ends', p.offer_ends, { type: 'date' })}</div>${checkbox('Offer is on', 'offer_on', p.offer_on)}</fieldset>
      <fieldset><legend>What it includes</legend><p class="hint">Leave a number blank for no limit. "People who can log in" counts the owner of the account.</p><div class="row">${(Object.keys(COUNT_LABELS) as (keyof typeof COUNT_LABELS)[]).map((k) => field(COUNT_LABELS[k], k, p.limits[k], { type: 'number', attrs: k === 'stats_days' ? 'min="1" max="730" required' : 'min="0"' }))}</div>
      <div class="row">${(Object.keys(FLAG_LABELS) as (keyof typeof FLAG_LABELS)[]).map((k) => checkbox(FLAG_LABELS[k], k, (p.limits as Limits)[k]))}</div></fieldset>
      ${checkbox('Hide from the pricing page', 'archived', p.archived, 'People already on it keep it.')}<button class="button">Save ${p.name}</button></form>
      ${count === 0 && !free ? html`<form method="post" action="/admin/plans/${p.id}/delete" data-sure="Delete the plan ${p.name}?" style="margin-top:.8rem"><button class="copy">Delete this plan</button></form>` : ''}</details>` })}
    <form method="post" action="/admin/plans" style="max-width:26rem;margin-top:2rem">${field('Add a plan', 'name', '', { required: true, hint: 'It starts hidden, copied from your cheapest paid plan.' })}<button class="button line">Add plan</button></form>`,
  })
}

export function settingsAdmin(c: Ctx) {
  const f = (label: string, key: SettingKey, o: Parameters<typeof field>[3] = {}) => {
    const fixed = Boolean(envValue(key)), secret = SECRET_KEYS.has(key)
    return field(label, key, secret || fixed ? (secret ? '' : setting(key)) : setting(key), { ...o, type: secret ? 'password' : o.type, hint: fixed ? 'Set in the server\'s environment, so it cannot be changed here.' : secret && setting(key) ? 'Saved. Leave blank to keep it.' : o.hint, attrs: `${o.attrs ?? ''} ${fixed ? 'disabled' : ''} ${secret ? 'autocomplete="off"' : ''}` })
  }
  const hook = `${c.get('base')}/stripe/webhook`
  return page(c, {
    title: 'Settings', nav: 'admin', body: html`<h1>Settings</h1>${sub('settings')}<form method="post">
    <section class="section"><div><h2>Site</h2></div><div>${f('Public address', 'public_url', { required: true, hint: 'This is printed inside every code. Changing it later does not update codes that are already printed.' })}${f('Earlier addresses that still work', 'old_addresses', { hint: 'Codes printed with these keep working, as long as each one still points at this server. Changing the public address adds the last one for you. Separate with commas.' })}${f('Site name', 'site_name', { required: true })}${f('Business name', 'business_name')}${f('Support email', 'support_email', { type: 'email' })}
      ${f('Websites nobody may link to', 'blocked_domains', { hint: 'Separate with commas' })}${select('New accounts', 'signups', setting('signups'), [['on', 'Anyone can sign up'], ['off', 'Closed']])}</div></section>
    <section class="section"><div><h2>Look</h2></div><div><div class="row">${f('Main colour', 'brand_color', { type: 'color', attrs: 'style="width:5rem;height:2.8rem;display:block;margin-top:.3rem"' })}${f('Text and button colour', 'ink_color', { type: 'color', attrs: 'style="width:5rem;height:2.8rem;display:block;margin-top:.3rem"' })}${f('Corner rounding', 'radius', { type: 'number', attrs: 'min="0" max="28"' })}</div>
      ${f('Home page headline', 'hero_title', { required: true })}${f('Home page text', 'hero_text', { required: true })}${f('Sign-up button', 'hero_cta', { required: true })}</div></section>
    <section class="section" id="money"><div><h2>Payments</h2><p>Find your key in Stripe under Developers, then API keys. Plans, customers and the billing portal are set up for you.</p></div><div>${f('Stripe secret key', 'stripe_secret')}${f('Webhook signing secret', 'stripe_webhook_secret')}
      <p class="hint">In Stripe, add a webhook to <span class="break">${hook}</span> for these events: customer.subscription.created, customer.subscription.updated, customer.subscription.deleted, invoice.paid and invoice.payment_failed. Then paste its signing secret above.</p>
      <div class="row">${select('Currency', 'currency', setting('currency'), [['gbp', 'British pounds'], ['usd', 'US dollars'], ['eur', 'Euros'], ['aud', 'Australian dollars'], ['cad', 'Canadian dollars'], ['nzd', 'New Zealand dollars']])}${select('Tax', 'stripe_tax', setting('stripe_tax'), [['off', 'I handle tax myself'], ['on', 'Stripe Tax works it out']], 'Prices include tax. Stripe Tax has to be turned on in Stripe first.')}</div></div></section>
    <section class="section" id="email"><div><h2>Email</h2><p>${mailReady() ? 'New accounts must confirm their email before making links.' : 'Without this, password reset messages only appear on the server console.'}</p></div><div><div class="row">${f('Mail server', 'smtp_host', { placeholder: 'smtp.example.com' })}${f('Port', 'smtp_port', { type: 'number' })}${f('User name', 'smtp_user')}${f('Password', 'smtp_pass')}${f('Send from', 'smtp_from', { type: 'email' })}${f('Hours a reset link lasts', 'reset_hours', { type: 'number', attrs: 'min="1" max="72"' })}</div></div></section>
    <section class="section"><div><h2>Log in with Google</h2><p>Optional. In Google Cloud, allow this redirect address: <span class="break">${c.get('base')}/google/callback</span></p></div><div>${f('Client ID', 'google_client_id')}${f('Client secret', 'google_client_secret')}</div></section>
    <button class="button">Save settings</button></form>
    <form method="post" action="/admin/test-email" style="margin-top:2.5rem;max-width:26rem">${field('Send a test email to', 'to', c.get('user')!.email, { type: 'email', required: true })}<button class="button line">Send test</button></form>`,
  })
}

const out = (href: string, label: string) => html`<a href="${href}" target="_blank" rel="noopener">${label}</a>`
export function mapAdmin(c: Ctx, here: { country: string; city: string; ip: string; radius?: number; proxy: boolean } | null, typed = '', error = '') {
  const g = geoStatus(), keys = hasKeys(), fixedId = Boolean(envValue('maxmind_account_id')), fixedKey = Boolean(envValue('maxmind_license_key')), fixed = fixedId && fixedKey
  const inEnv = 'Set in the server\'s environment, so it cannot be changed here.'
  const state = g.working ? html`<div class="note" role="status" data-refresh="4"><p><strong>Downloading the city database.</strong> It is tens of megabytes, so it can take a few minutes. This page updates by itself.</p></div>`
    : g.ready ? html`<div class="note"><p><span class="state ok"></span> <strong>It is working.</strong> ${here?.proxy ? html`But this server sees you as ${here.ip}, which belongs to Cloudflare and not to you. Your proxy is hiding visitors' addresses, so towns will be missing or wrong.` : here?.city ? html`You appear to be in or near ${here.city}, ${countryName(here.country)}${here.radius ? `, give or take ${num(here.radius)} km` : ''}. We see your address as ${here.ip}.` : here ? html`We see your address as ${here.ip}. MaxMind knows its country${here.country ? ` (${countryName(here.country)})` : ''} but not its town, so your own visits do not get a dot. That is common for phones and for some home broadband. If that is not <a href="https://www.google.com/search?q=what+is+my+ip" target="_blank" rel="noopener">your address</a>, a proxy is hiding it.` : 'You are on the same network as this server, so your own town cannot be looked up. Scan a code with a phone on mobile data to try it.'}</p>
        <p>City database from ${date(g.built)}, last checked ${g.checked ? date(g.checked) : 'never'}. New versions are fetched for you, usually twice a week.</p></div>`
    : keys && !g.problem ? html`<div class="note"><p>Your details are saved. The download starts within ten minutes, or press "Check for a new version now".</p></div>` : ''
  return page(c, {
    title: 'Visitor map', nav: 'admin', status: error ? 422 : 200, body: html`<h1>Visitor map</h1>${sub('map')}
    <p>Countries always work. To show towns and cities as well, this server needs a free database from a company called MaxMind. Set it up once and it looks after itself.</p>
    ${error ? html`<div class="note bad" role="alert"><p>${error}</p></div>` : ''}${state}${!g.working && keys && g.problem ? html`<div class="note ${g.ready ? 'warn' : 'bad'}" role="alert"><p>${g.problem}</p>${g.ready ? html`<p>The copy we already have still works. MaxMind's licence means it has to be deleted when it is 30 days old.</p>` : ''}</div>` : ''}
    ${keys && !g.working ? html`<div class="actions" style="margin-bottom:2rem"><form method="post" action="/admin/map/update"><button class="button line small">Check for a new version now</button></form>${fixedId || fixedKey ? '' : html`<form method="post" action="/admin/map/off" data-sure="Turn off towns and cities? This deletes the database and your MaxMind details from this server. Towns already saved with visits stay."><button class="button line small">Turn off</button></form>`}</div>` : ''}
    <details ${keys && !error ? '' : 'open'}><summary>${keys ? 'Setup steps, or change your details' : 'Set it up: five steps, about ten minutes'}</summary>
    <ol class="steps">
      <li><h2>Make a free MaxMind account</h2><p>Open ${out('https://www.maxmind.com/en/geolite2/signup', 'the MaxMind GeoLite sign-up page')}. It opens in a new tab, so this page stays here.</p><p>Fill in your name, company, industry, country and email. If you have no company, your site's name will do. You do not need a payment card. If MaxMind sends you an email, follow its instructions to finish the account.</p></li>
      <li><h2>Copy your account ID</h2><p>Log in to MaxMind, then open ${out('https://www.maxmind.com/en/accounts/current/edit', 'Account Information')}. Your account ID is the <strong>number</strong> near the top. It is not your email address.</p><p>Paste it into the first box in step 4.</p></li>
      <li><h2>Make a license key</h2><p>Open ${out('https://www.maxmind.com/en/accounts/current/license-key', 'Manage License Keys')} and press <strong>Generate new license key</strong>. Type any name, such as "QR codes", and press <strong>Confirm</strong>.</p>
        <p class="note warn"><strong>MaxMind shows the key only once.</strong> Copy it before you close that page. If you lose it, nothing is broken: make another one.</p></li>
      <li><h2>Paste both here</h2><form method="post" action="/admin/map" style="max-width:30rem">
        ${field('Account ID', 'maxmind_account_id', typed || setting('maxmind_account_id'), { required: true, hint: fixedId ? inEnv : 'Only numbers, such as 123456', attrs: `inputmode="numeric" autocomplete="off" ${fixedId ? 'disabled' : ''}` })}
        ${field('License key', 'maxmind_license_key', '', { type: 'password', required: !setting('maxmind_license_key'), hint: fixedKey ? inEnv : setting('maxmind_license_key') ? 'Saved. Leave blank to keep it.' : 'A long mix of letters and numbers', attrs: `autocomplete="off" ${fixedKey ? 'disabled' : ''}` })}
        ${fixed ? '' : html`<button class="button">Save and test</button>`}</form></li>
      <li><h2>Check it worked</h2><p>We ask MaxMind if your details are right and tell you straight away. Then the database downloads, and a green dot at the top of this page says "It is working". Towns appear for new visits from then on. Older visits keep only their country.</p></li>
    </ol></details>
    <details><summary>If something goes wrong</summary><ul>
      <li><strong>"MaxMind did not accept that account ID and license key."</strong> The account ID is the number, and the license key is the long one. Copy each again. If you only just made the key, wait five minutes.</li>
      <li><strong>"This server could not reach MaxMind."</strong> The server needs to be online. If you run a strict firewall, allow HTTPS to download.maxmind.com and to addresses ending in r2.cloudflarestorage.com.</li>
      <li><strong>Every visitor is in the same town, or none has one.</strong> A proxy on another machine may be hiding their addresses. Start the app with <code>--trust-proxy</code>, but only if everything reaches it through that proxy.</li>
      <li><strong>A visit is in the wrong town.</strong> That is normal. The internet only gives a rough idea of place, and phones on mobile data often appear in a big city some way off.</li></ul></details>
    <details><summary>Privacy, cost and the licence</summary><ul>
      <li>The lookup happens on this server. Visitors' addresses are never sent to MaxMind, and are thrown away once the town is known.</li>
      <li>We save the name of the town and a point rounded to about 10 km. Your privacy page now says so by itself when this is on.</li>
      <li>The database is free. In return, MaxMind asks for its name to be shown wherever the towns are, which we do for you, and for old copies to be deleted, which we also do.</li>
      <li>By downloading it you accept ${out('https://www.maxmind.com/en/geolite/eula', 'MaxMind\'s licence')}. Never use it to try to find a particular person or home. If you sell paid plans, read ${out('https://support.maxmind.com/hc/en-us/articles/4408936690075', 'MaxMind\'s page on showing its data to customers')} too.</li>
      <li>Choose which plans see towns in <a href="/admin/plans">Plans and offers</a>. Pro and Business do to begin with.</li></ul></details>
    <div style="margin-top:1.5rem">${credit}</div>`,
  })
}
