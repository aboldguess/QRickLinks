import { html, raw } from 'hono/html'
import qrcode from 'qrcode-generator'
import { renderQr } from '../../public/qr-render.js'
import { billingReady } from '../lib/billing.ts'
import { userById } from '../lib/auth.ts'
import { logoUri } from '../lib/codes.ts'
import type { Link } from '../lib/links.ts'
import { COUNT_LABELS, FLAG_LABELS, freePlan, limitsFor, plans, price, type Plan } from '../lib/plans.ts'
import { money, setting } from '../lib/settings.ts'
import { GUIDES } from './guides.ts'
import { field, num, page, readable, type Ctx } from './layout.ts'
import { citiesHeld, citiesReady } from '../lib/geo.ts'
import { barChart, credit } from './charts.ts'

const sampleCode = (text: string, design = {}) => raw(renderQr(qrcode, text, { ...design }))

function planCard(p: Plan, c: Ctx) {
  const user = c.get('user'), current = user?.plan_id === p.id
  const m = price(p, 'month'), y = price(p, 'year'), free = !p.price_month && !p.price_year
  const L = p.limits
  const show = (o: typeof m, unit: string) => html`<p class="price">${o.offer ? html`<s>${money(o.base)}</s>` : ''}${money(o.amount)} <small>${unit}</small></p>
    ${o.offer ? html`<p class="hint">${o.offer}${o.ends ? `, until ${new Date(o.ends).toLocaleDateString('en-GB', { day: 'numeric', month: 'long' })}` : ''}</p>` : ''}`
  const count = (k: keyof typeof COUNT_LABELS) => L[k] == null ? html`<li>${COUNT_LABELS[k]}: no limit</li>` : L[k] ? html`<li>${COUNT_LABELS[k]}: ${num(L[k])}</li>` : html`<li class="no"><span class="sr">Not included: </span>${COUNT_LABELS[k]}</li>`
  const history = L.stats_days >= 365 ? `${Math.floor(L.stats_days / 365)} year${L.stats_days >= 730 ? 's' : ''}` : `${L.stats_days} days`
  const saving = m.amount * 12 - y.amount
  return html`<section class="plan ${p.badge ? 'pick' : ''}">
    <h3>${p.name}${p.badge ? html`<span class="badge">${p.badge}</span>` : ''}</h3><p class="hint">${p.tagline}</p>
    ${free ? html`<p class="price">${money(0)}</p><p class="hint">No card needed</p>` : html`
      <div class="if-month">${show(m, 'a month')}<p class="hint">Cancel whenever you like</p></div>
      <div class="if-year">${show(y, 'a year')}<p class="hint">${saving > 0 ? `Saves ${money(saving)} a year` : 'Billed once a year'}</p></div>`}
    ${current ? html`<a class="button line" href="/account">Your current plan</a>`
      : free ? (user ? '' : html`<a class="button line" href="/signup">${setting('hero_cta')}</a>`)
      : html`<form method="get" action="/billing/start"><input type="hidden" name="plan" value="${p.id}">
          <button class="button if-month" name="interval" value="month">${billingReady() ? `Choose ${p.name}` : `Tell me when ${p.name} opens`}</button>
          <button class="button if-year" name="interval" value="year">${billingReady() ? `Choose ${p.name}` : `Tell me when ${p.name} opens`}</button></form>`}
    <ul>${(L.total_links == null ? ['links', 'custom_names'] as const : L.links == null || L.links >= L.total_links ? ['total_links', 'custom_names'] as const : ['total_links', 'links', 'custom_names'] as const).map(count)}<li>Scan history: ${history}</li>${(['pages', 'themes', 'domains', 'seats'] as const).map(count)}
      ${(Object.keys(FLAG_LABELS) as (keyof typeof FLAG_LABELS)[]).filter((k) => k !== 'cities' || citiesReady()).map((k) => html`<li class="${L[k] ? '' : 'no'}">${L[k] ? '' : html`<span class="sr">Not included: </span>`}${FLAG_LABELS[k]}</li>`)}</ul>
  </section>`
}

const pricing = (c: Ctx) => html`<div class="pricing">
  <fieldset class="toggle"><legend class="sr">How often to pay</legend><label><input type="radio" name="pay" value="month" checked>Monthly</label><label><input type="radio" name="pay" value="year">Yearly</label></fieldset>
  <div class="plans">${plans().map((p) => planCard(p, c))}</div></div>`

const faq = () => html`<div class="faq">
  <details><summary>What happens to my printed codes if I stop paying?</summary><p>They keep working and keep sending people to the right place. You go back to the free plan, which limits your links and how far back you can see results.${freePlan().limits.total_links == null ? '' : ' Links over that limit still work, but you need to upgrade to change where they go.'} It never switches off what you have already printed.</p></details>
  <details><summary>How can a printed code change where it goes?</summary><p>The code holds a short address on this site, not your final address. When someone scans it, we look up where you want it to go today and send them there.</p></details>
  <details><summary>Do people need an app to scan it?</summary><p>No. The camera on any recent iPhone or Android phone reads QR codes by itself.</p></details>
  <details><summary>What do you record when someone scans?</summary><p>The time, the country${citiesHeld() ? ', the nearest town or city we can work out' : ''}, the type of phone or browser, and the website they came from if there is one. We do not store IP addresses and we do not put cookies on your visitors.</p>${citiesHeld() ? credit : ''}</details>
  <details><summary>Can I make a code without an account?</summary><p>Yes. The maker at the top of the home page is free to use and works in your browser. Codes made that way are fixed: they cannot be changed or counted later.</p></details></div>`

export function home(c: Ctx) {
  const host = new URL(c.get('base')).host
  const today = new Date()
  const series = Array.from({ length: 28 }, (_, i) => { const d = new Date(today); d.setDate(d.getDate() - 27 + i); const w = [3, 5, 6, 8, 14, 19, 11][(d.getDay() + 6) % 7]; return { day: d.toISOString().slice(0, 10), scans: Math.round(w * (0.6 + i / 40)), clicks: Math.round(w / 4) } })
  return page(c, {
    title: setting('site_name'), description: setting('hero_text'), index: true, wide: true, scripts: ['maker.js'],
    body: html`
<section class="hero"><div class="wrap"><div>
  <h1>${setting('hero_title')}</h1><p class="lead">${setting('hero_text')}</p>
  <form id="maker" data-stay>
    <fieldset class="kinds"><legend class="sr">What should the code do?</legend>
      ${[['link', 'Open a page'], ['wifi', 'Join Wi-Fi'], ['contact', 'Save a contact'], ['email', 'Write an email'], ['text', 'Show text']].map(([v, l], i) => html`<label><input type="radio" name="kind" value="${v}" ${i ? '' : 'checked'}>${l}</label>`)}</fieldset>
    <div data-kind="link">${field('Web address', 'url', '', { placeholder: 'yourshop.co.uk/menu', attrs: 'autocomplete="off" inputmode="url" spellcheck="false"' })}</div>
    <div data-kind="wifi" class="row" hidden>${field('Network name', 'ssid')}${field('Password', 'wifipass')}</div>
    <div data-kind="contact" class="row" hidden>${field('Name', 'cname')}${field('Phone', 'cphone', '', { type: 'tel' })}${field('Email', 'cemail')}${field('Business', 'corg')}</div>
    <div data-kind="email" class="row" hidden>${field('Send to', 'mailto')}${field('Subject', 'subject')}</div>
    <div data-kind="text" hidden>${field('Text to show', 'text')}</div>
    <noscript><p>Turn on JavaScript to use the maker, or create an account.</p></noscript>
    <div class="actions"><button type="button" class="button" id="editable">Make it editable, free</button><a class="button line" href="/pricing">See plans</a></div>
  </form></div>
  <div class="sticker"><div class="code" id="sticker" role="img" aria-label="Your QR code">${sampleCode(c.get('base'), { pattern: 'rounded', eyes: 'rounded', margin: 1, fg: setting('ink_color') })}</div>
    <div class="actions"><button class="button small line" type="button" data-save="png">Download PNG</button><button class="button small line" type="button" data-save="svg">Download SVG</button></div>
    <p class="hint" id="sticker-note">Type an address and this becomes your code.</p></div>
</div></section>

<section class="band"><div class="wrap split">
  <div><h2>The code stays the same. Where it goes is up to you.</h2><p>Menus change, offers end and web pages move. Change the address here and every sticker, sign and box you have already printed follows along.</p></div>
  <div class="reroute">${sampleCode(`${c.get('base')}/x7Kp2q`, { margin: 0, fg: setting('ink_color') })}
    <ol><li><strong>In June</strong>summer menu</li><li><strong>In November</strong>Christmas bookings</li><li><strong>In January</strong>gift voucher offer</li></ol></div>
</div></section>

<section class="band mist"><div class="wrap split">
  <div>${barChart(series, 'Example: a café window sticker over four weeks')}</div>
  <div><h2>See which sign is doing the work</h2><p>Give the window, the flyer and the van their own codes and compare them. You get scans by day and hour, the country, and the kind of phone, without tracking anyone personally.</p></div>
</div></section>

<section class="band"><div class="wrap">
  <p class="words">${host}/brave.lucky.otter</p>
  <h2>A link people can say out loud</h2><p>Every code also comes with a web address made of three plain words. Read it over the phone, put it on the radio or write it on a chalkboard. You can choose your own name instead, or use your own web address.</p>
</div></section>

<section class="band mist" id="plans"><div class="wrap"><h2>Plans</h2><p>If you stop paying, every code you have printed keeps working.</p>${pricing(c)}</div></section>
<section class="band"><div class="wrap"><h2>Questions people ask</h2>${faq()}</div></section>`,
  })
}

export const pricingPage = (c: Ctx) => page(c, {
  title: 'Pricing', nav: 'pricing', index: true, description: 'Plans for QR codes and short links you can change after printing. Printed codes keep working even if you stop paying.',
  body: html`<h1>Pricing</h1>${c.get('team') ? html`<p class="note">Plans you choose here are for your own account, not the one you are working in.</p>` : ''}<p>If you stop paying, every code you have printed keeps working.</p>
  ${billingReady() ? '' : html`<p class="note">Paid plans are not on sale yet. Choose one and we will email you when they open.</p>`}${pricing(c)}<h2 style="margin-top:3rem">Questions people ask</h2>${faq()}`,
})

export const guidesPage = (c: Ctx) => page(c, {
  title: 'Guides', nav: 'guides', index: true, description: 'Short, practical guides to printing QR codes that people can scan.',
  body: html`<h1>Guides</h1><ul class="guides">${GUIDES.map((g) => html`<li><h2><a href="/guides/${g.slug}">${g.title}</a></h2><p>${g.summary}</p></li>`)}</ul>`,
})
export function guidePage(c: Ctx, slug: string) {
  const g = GUIDES.find((x) => x.slug === slug)
  return g && page(c, { title: g.title, nav: 'guides', index: true, description: g.summary, body: html`<article class="prose"><p class="crumb"><a href="/guides">All guides</a></p><h1>${g.title}</h1>${g.body}</article>` })
}

export function legalPage(c: Ctx, which: 'terms' | 'privacy') {
  const who = setting('business_name') || setting('site_name'), mail = setting('support_email')
  const contact = mail ? html`<a href="mailto:${mail}">${mail}</a>` : 'the address on our website'
  const body = which === 'terms' ? html`<h1>Terms</h1><p>These terms are between you and ${who}. By creating an account you agree to them.</p>
    <h2>What you get</h2><p>Short links and QR codes that send people to web addresses you choose, and figures about how often they are used. What is included depends on your plan, as shown on the <a href="/pricing">pricing page</a>.</p>
    <h2>Paying and cancelling</h2><p>Paid plans renew each month or year until you cancel. You can cancel from your account page at any time and keep the plan until the end of the period you have paid for. After that your account moves to the free plan and the links you have made keep working.${freePlan().limits.total_links == null ? '' : ' If you have more links than the free plan includes, you cannot change where the extra ones go until you upgrade.'} Nothing here affects your legal rights as a consumer.</p>
    <h2>What is not allowed</h2><p>Do not use links to deceive people, spread malware, collect passwords, send spam, or point to anything illegal. We may block a link or close an account that does. If we block a link by mistake, write to us and we will look at it again.</p>
    <h2>Keeping the service running</h2><p>We work to keep links available but cannot promise the service will never be interrupted. If we ever have to close it, we will give account holders at least 90 days' notice and a way to export their links.</p>
    <h2>Contact</h2><p>Write to ${contact}.</p>`
    : html`<h1>Privacy</h1><p>${who} is responsible for the information described here.</p>
    <h2>If you scan or click a link</h2><p>We record the time, the country${citiesHeld() ? ', the approximate town or city' : ''}, the type of device and browser, and the website you came from. We use your IP address for a moment to work out ${citiesHeld() ? 'the country and town' : 'the country'} and to count repeat visits within the same day, and then discard it. ${citiesHeld() ? 'We look it up on our own server and do not send it to anyone. ' : ''}We do not store it, we do not set cookies, and we cannot tell who you are. These records are deleted after about two years.</p>${citiesHeld() ? credit : ''}
    <h2>If you have an account</h2><p>We store your email address, your name if you give one, a scrambled copy of your password, and the links and pictures you add. If you invite people to your account, they can see its links and results, and you can see their email address. We use one cookie to keep you logged in. ${billingReady() ? 'Payments are handled by Stripe, and we never see your card number.' : ''}</p>
    <h2>Checking destinations</h2><p>Our server visits the pages your links point to, to show their titles and tell you if they stop working.</p>
    <h2>Your choices</h2><p>You can download your links or delete your account from your account page. Deleting it removes your links and their figures straight away. For anything else, or to complain, write to ${contact}. In the UK you can also contact the Information Commissioner's Office.</p>`
  return page(c, { title: which === 'terms' ? 'Terms' : 'Privacy', index: true, body: html`<article class="prose">${body}</article>` })
}

/** The page itself, also shown as a preview in the editor. Presses are counted, except behind a password. */
export function linkPageBody(c: Ctx, l: Link, live = true) {
  const p = l.page!, logo = logoUri(l.design.logoId), site = setting('site_name'), owner = userById(l.user_id)
  const href = (i: { id: string; url: string }) => (live && !l.password_hash && /^http/.test(i.url) ? `/${l.code}/go/${i.id}` : i.url)
  // A phone number or email has to open directly, so the browser reports the press on the side.
  const ping = (i: { id: string; url: string }) => (live && !l.password_hash && !/^http/.test(i.url) ? html`ping="/${l.code}/go/${i.id}"` : '')
  return html`<div class="linkpage" style="--item:${l.design.fg};--on-item:${readable(l.design.fg)}">${logo ? html`<img src="${logo}" alt="">` : ''}<h1>${p.title}</h1>${p.text ? html`<p>${p.text}</p>` : ''}
    ${p.items.length ? html`<ul>${p.items.map((i) => html`<li><a href="${href(i)}" ${ping(i)} rel="noopener">${i.label}</a></li>`)}</ul>` : html`<p>Nothing here yet.</p>`}
    <p class="made">${owner && limitsFor(owner).unbranded ? '' : html`Made with <a href="${c.get('base')}">${site}</a>. `}<a href="${c.get('base')}/report?link=${encodeURIComponent(`${c.get('base')}/${l.slug}`)}">Report this page</a></p></div>`
}
export const linkPage = (c: Ctx, l: Link) => page(c, { title: l.page!.title, plain: true, bare: true, description: l.page!.text || l.page!.title, body: linkPageBody(c, l) })

export const message = (c: Ctx, title: string, text: unknown, status = 200, extra: unknown = '') => page(c, { title, status, body: html`<div class="narrow"><h1>${title}</h1><p>${text}</p>${extra}</div>` })
export const notFound = (c: Ctx) => message(c, 'There is nothing at this address', 'Check the spelling. If you scanned a code, the owner may have deleted its link.', 404, html`<a class="button line" href="/">Go to the home page</a>`)
