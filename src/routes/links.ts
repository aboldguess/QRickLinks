import dns from 'node:dns/promises'
import { Hono } from 'hono'
import { all, get, isUniqueError, now, run } from '../db.ts'
import { randomToken, tooMany } from '../lib/auth.ts'
import { codeSvg, linkSvg, payload, toPng } from '../lib/codes.ts'
import { checkLink, lookSoon, suggestFix } from '../lib/health.ts'
import { cleanDesign, cleanSort, createLink, deleteLink, InputError, listLinks, ownLink, updateLink, UTM_FIELDS, type Design, type Link, type LinkInput } from '../lib/links.ts'
import { oldHosts } from '../lib/settings.ts'
import { CREDIT_TEXT } from '../lib/geo.ts'
import { LimitError, limitsFor, requireFlag } from '../lib/plans.ts'
import { goesTo, MAX_ITEMS, MAX_RULES } from '../lib/pages.ts'
import { briefs, lastDays, stats, taps } from '../lib/visits.ts'
import { bulkPage, domainsPage, linkBase, linksPage, newPage, pageEditor, resultsPage, settingsPage, stylePage, stylesPage } from '../views/app.ts'
import type { Ctx, Env } from '../views/layout.ts'
import { asTeam, back, csv, flash, form, needUser, ourHosts, parseCsv } from './helpers.ts'

export const linkRoutes = new Hono<Env>()
const r = linkRoutes
for (const p of ['/links', '/links/*', '/styles', '/styles/*', '/domains', '/domains/*', '/bulk', '/logos/*']) r.use(p, needUser, asTeam)
const mine = (c: Ctx) => ownLink(c.get('user')!, Number(c.req.param('id')))

const list = (c: Ctx, draft?: { url?: string; slug?: string }) => {
  const q = (c.req.query('q') ?? '').trim(), tag = c.req.query('tag') ?? '', sort = cleanSort(c.req.query('sort')), days = Math.min(30, limitsFor(c.get('user')!).stats_days), since = lastDays(days).start, at = (p: number) => listLinks(c.get('user')!, { q, tag, sort, since, offset: (p - 1) * 50 })
  let pageNo = Math.max(1, Math.trunc(Number(c.req.query('page'))) || 1), found = at(pageNo)
  // Past the end, such as after deleting the last link on a page: show the last page there is.
  if (!found.links.length && found.total) found = at(pageNo = Math.ceil(found.total / 50))
  lookSoon(found.links)
  return linksPage(c, { ...found, q, tag, sort, days, briefs: briefs(found.links.map((l) => l.id), days), pageNo, draft })
}
r.get('/links', (c) => list(c, { url: c.req.query('url') }))
/** Looks at the destination in the background, so making a link is instant. */
export const checkSoon = (link: Link) => void checkLink(link).catch((e) => console.error(`Check of link ${link.id} failed: ${e.message}`))

r.post('/links', async (c) => {
  const f = await form(c), user = c.get('user')!
  try {
    const link = await createLink(user, { url: f.text('url'), slug: f.text('slug'), title: f.text('title'), tags: f.text('tags'), domain_id: Number(f.text('domain_id')) || null }, ourHosts(c))
    checkSoon(link); flash(c, 'Your link and code are ready.')
    return c.redirect(`/links/${link.id}/style`, 303)
  } catch (e) {
    if (!(e instanceof InputError || e instanceof LimitError)) throw e
    flash(c, e.message, 'bad', e instanceof LimitError)
    return c.redirect('/links?url=' + encodeURIComponent(f.text('url')), 303)
  }
})
r.get('/links/page', (c) => newPage(c))
r.post('/links/page', async (c) => {
  const f = await form(c), v = { title: f.text('title'), slug: f.text('slug') }
  try { const l = await createLink(c.get('user')!, { page: { title: v.title, items: [] }, slug: v.slug }, ourHosts(c)); flash(c, 'Your page is ready. Now add the links.'); return c.redirect(`/links/${l.id}/page`, 303) } catch (e) {
    if (e instanceof InputError) return newPage(c, v, e.message)
    throw e
  }
})
r.get('/links/:id{[0-9]+}/page', (c) => { const l = mine(c); return l?.page ? pageEditor(c, l) : c.notFound() })
r.post('/links/:id{[0-9]+}/page', async (c) => {
  const l = mine(c); if (!l?.page) return c.notFound()
  const f = await form(c), rows = Array.from({ length: MAX_ITEMS + 3 }, (_, i) => ({ id: f.text(`id_${i}`), label: f.text(`label_${i}`), url: f.text(`url_${i}`) }))
  const up = Number(f.text('up')); if (up > 0 && up < rows.length) [rows[up - 1], rows[up]] = [rows[up], rows[up - 1]]
  const draft = { title: f.text('title'), text: f.text('text'), items: rows }
  try { await updateLink(c.get('user')!, l, { page: draft }, ourHosts(c)); flash(c, 'Page saved.'); return c.redirect(`/links/${l.id}/page`, 303) } catch (e) {
    if (!(e instanceof InputError || e instanceof LimitError)) throw e
    return pageEditor(c, { ...l, page: { ...draft, items: rows.filter((r) => r.label.trim() || r.url.trim()) } }, e.message)
  }
})
r.post('/links/check', async (c) => {
  const user = c.get('user')!
  if (!user.is_admin) requireFlag(user, 'monitoring')
  if (tooMany(`check:${user.id}`, 3, 10)) throw new InputError('You checked a moment ago. Try again in ten minutes.')
  const links = listLinks(user, { limit: 200 }).links.filter((l) => !l.paused && !l.page)
  void (async () => { for (let i = 0; i < links.length; i += 5) await Promise.allSettled(links.slice(i, i + 5).map(checkLink)) })()
  flash(c, `Checking ${links.length} destination${links.length === 1 ? '' : 's'}. Refresh this page in a minute to see the results.`); return c.redirect('/links')
})
r.get('/links/export.csv', (c) => {
  const user = c.get('user')!; requireFlag(user, 'export')
  const ids = new Set((c.req.query('ids') ?? '').split('.').filter(Boolean).map(Number)), links = listLinks(user, { limit: 100000 }).links.filter((l) => !ids.size || ids.has(l.id))
  return sendCsv(c, 'links.csv', [['title', 'link', 'code link', 'code image', 'goes to', 'tags', 'scans', 'clicks', 'made'], ...links.map((l) => { const b = linkBase(l, c.get('base')); return [l.title, `${b}/${l.slug}`, `${b}/${l.code}`, `${c.get('base')}/links/${l.id}/code.svg`, l.page ? goesTo(l) : l.url, l.tags, l.scans, l.clicks, l.created_at] })])
})
const sendCsv = (c: Ctx, name: string, rows: (string | number)[][]) => c.body(csv(rows), 200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="${name}"` })

r.get('/links/:id{[0-9]+}', (c) => {
  const l = mine(c); if (!l) return c.notFound()
  const L = limitsFor(c.get('user')!), max = L.stats_days, days = Math.min(max, Math.max(1, Math.trunc(Number(c.req.query('days'))) || 30))
  return resultsPage(c, l, stats({ linkId: l.id }, days, L.cities), days, l.page ? taps(l, days) : [])
})
r.get('/links/:id{[0-9]+}/visits.csv', (c) => {
  const l = mine(c); if (!l) return c.notFound()
  requireFlag(c.get('user')!, 'export')
  const L = limitsFor(c.get('user')!), since = new Date(Date.now() - L.stats_days * 864e5).toISOString()
  return sendCsv(c, `${l.slug}-visits.csv`, [['time (UTC)', 'type', 'country', ...(L.cities ? ['region', `city (${CREDIT_TEXT})`] : []), 'device', 'system', 'browser', 'came from'], ...all('SELECT * FROM visits WHERE link_id = ? AND at > ? ORDER BY id', l.id, since).map((v) => [v.at, v.kind, v.country, ...(L.cities ? [v.region, v.city] : []), v.device, v.os, v.browser, v.referrer])])
})
r.post('/links/:id{[0-9]+}/check', async (c) => {
  const l = mine(c); if (!l) return c.notFound()
  if (tooMany(`check1:${c.get('user')!.id}`, 20, 10)) throw new InputError('That is a lot of checks. Try again in ten minutes.')
  const h = await checkLink(l), fix = h.state === 'down' ? await suggestFix(l) : ''
  flash(c, fix ? `${h.note} But ${fix} works. Change it in the link's settings.` : h.note, h.state === 'ok' ? 'good' : h.state === 'down' ? 'bad' : 'warn'); return c.redirect(`/links/${l.id}`)
})
r.get('/links/:id{[0-9]+}/preview', (c) => {
  const l = mine(c), p = l && get('SELECT preview, preview_mime FROM links WHERE id = ?', l.id)
  return p?.preview ? c.body(p.preview, 200, { 'Content-Type': p.preview_mime, 'Cache-Control': c.req.query('v') ? 'private, max-age=86400' : 'private, max-age=300' }) : c.notFound()
})

r.get('/links/:id{[0-9]+}/style', (c) => { const l = mine(c); return l ? stylePage(c, l, linkSvg(l, linkBase(l, c.get('base')))) : c.notFound() })
const PICKS = ['format', 'fg', 'bg', 'pattern', 'eyes', 'margin', 'ecc', 'caption', 'logoId'] as const
type Form = Awaited<ReturnType<typeof form>>
const designFrom = (f: Form) => Object.fromEntries(PICKS.filter((k) => f.has(k)).map((k) => [k, (k === 'fg' || k === 'bg') && f.text(k) && !f.text(k).startsWith('#') ? '#' + f.text(k) : f.text(k)])) as unknown as Partial<Design>

r.post('/links/:id{[0-9]+}/style', async (c) => {
  const l = mine(c), user = c.get('user')!; if (!l) return c.notFound()
  const f = await form(c), design = designFrom(f), file = f.file('logo')
  if (file) design.logoId = await saveLogo(user.id, file, () => requireFlag(user, 'logos'))
  const saved = await updateLink(user, l, { design })
  if (f.on('save_as')) {
    const { logoId: _logo, format: _format, ...rest } = saved.design
    checkThemeRoom(c); run('INSERT INTO themes (user_id, name, design) VALUES (?,?,?)', user.id, (l.title || l.slug).slice(0, 50), JSON.stringify(rest)); flash(c, 'Saved, and added to your styles.')
  } else flash(c, 'Style saved.')
  return c.redirect(`/links/${l.id}/style`)
})
async function saveLogo(userId: number, file: File, allow: () => void) {
  allow()
  if (file.size > 1024 * 1024) throw new InputError('That logo is over 1 MB. Save a smaller version and try again.')
  const data = Buffer.from(await file.arrayBuffer())
  // Decided from the contents, not from what the browser says.
  const mime = data.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])) ? 'image/png' : data[0] === 0xff && data[1] === 0xd8 && data[2] === 0xff ? 'image/jpeg' : ''
  if (!mime) throw new InputError('The logo has to be a PNG or JPEG picture.')
  if (get('SELECT count(*) AS n FROM logos WHERE user_id = ?', userId)!.n >= 200) throw new InputError('You have 200 logos already.')
  return Number(run('INSERT INTO logos (user_id, mime, data, created_at) VALUES (?,?,?,?)', userId, mime, data, now()).lastInsertRowid)
}
r.get('/logos/:id{[0-9]+}', (c) => { const g = get('SELECT mime, data FROM logos WHERE id = ? AND user_id = ?', Number(c.req.param('id')), c.get('user')!.id); return g ? c.body(g.data, 200, { 'Content-Type': g.mime, 'Cache-Control': 'private, max-age=86400' }) : c.notFound() })

/** Sends a link's code as a picture. Shared with the API. */
export function sendCode(c: Ctx, l: Link, kind: 'svg' | 'png') {
  const svg = linkSvg(l, linkBase(l, c.get('base'))), headers: Record<string, string> = { 'Cache-Control': 'private, max-age=60' }
  if (c.req.query('download')) headers['Content-Disposition'] = `attachment; filename="${l.slug}.${kind}"`
  if (kind === 'svg') return c.body(svg, 200, { ...headers, 'Content-Type': 'image/svg+xml' })
  const size = Math.min(4000, Math.max(100, Math.trunc(Number(c.req.query('size'))) || 1200))
  return c.body(new Uint8Array(toPng(svg, size)), 200, { ...headers, 'Content-Type': 'image/png' })
}
r.get('/links/:id{[0-9]+}/code.svg', (c) => { const l = mine(c); return l ? sendCode(c, l, 'svg') : c.notFound() })
r.get('/links/:id{[0-9]+}/code.png', (c) => { const l = mine(c); return l ? sendCode(c, l, 'png') : c.notFound() })
r.get('/links/:id{[0-9]+}/preview.svg', (c) => {
  const l = mine(c); if (!l) return c.notFound()
  let d: Record<string, unknown>
  try { d = JSON.parse(c.req.query('design') ?? '{}') } catch { return c.text('Bad design', 400) }
  const design = cleanDesign(c.get('user')!, d, l.design, l.gtin)
  return c.body(codeSvg(payload(l, linkBase(l, c.get('base')), design.format), design), 200, { 'Content-Type': 'image/svg+xml' })
})

r.get('/links/:id{[0-9]+}/settings', (c) => { const l = mine(c); return l ? settingsPage(c, l) : c.notFound() })
r.post('/links/:id{[0-9]+}/settings', async (c) => {
  const l = mine(c); if (!l) return c.notFound()
  const f = await form(c)
  const input: LinkInput = { slug: f.text('slug'), title: f.text('title'), tags: f.text('tags'), paused: f.on('paused'), gtin: f.text('gtin'), utm: Object.fromEntries(UTM_FIELDS.map((k) => [k, f.text('utm_' + k)])) }
  if (f.has('url')) input.url = f.text('url')
  if (f.has('rule_url_0')) input.rules = Array.from({ length: MAX_RULES }, (_, i) => i).filter((i) => !f.on(`rule_gone_${i}`)).map((i) => ({ device: f.text(`rule_device_${i}`), country: f.text(`rule_country_${i}`), from: f.text(`rule_from_${i}`), to: f.text(`rule_to_${i}`), url: f.text(`rule_url_${i}`) }))
  if (f.has('domain_id')) input.domain_id = Number(f.text('domain_id')) || null
  if (f.has('expires_at')) input.expires_at = f.text('expires_at') || null
  if (f.has('expired_url')) input.expired_url = f.text('expired_url')
  if (f.on('clear_password')) input.password = null; else if (f.text('password')) input.password = f.text('password')
  try {
    const saved = await updateLink(c.get('user')!, l, input, ourHosts(c))
    if (saved.url !== l.url) checkSoon(saved)
    flash(c, saved.url !== l.url ? 'Saved. Printed codes now go to the new address.' : 'Settings saved.')
    return c.redirect(`/links/${l.id}/settings`)
  } catch (e) {
    if (!(e instanceof InputError || e instanceof LimitError)) throw e
    // Show what they typed again, so nothing is lost.
    return settingsPage(c, { ...l, url: input.url ?? l.url, rules: (input.rules as Link['rules'] | undefined)?.filter((r) => r.url || r.device || r.country || r.from || r.to) ?? l.rules, slug: f.text('slug'), title: f.text('title'), tags: f.text('tags'), paused: f.on('paused') ? 1 : 0, gtin: f.text('gtin'), utm: input.utm!, expired_url: input.expired_url ?? l.expired_url, expires_at: input.expires_at !== undefined ? input.expires_at : l.expires_at }, e.message)
  }
})
r.post('/links/:id{[0-9]+}/delete', (c) => { const l = mine(c); if (!l) return c.notFound(); deleteLink(l); flash(c, `${l.title || l.slug} is deleted.`); return toList(c) })
/** Back to the list, sorted and filtered as it was. */
const toList = (c: Ctx) => { const from = back(c); return c.redirect(from.startsWith('/links?') ? from : '/links') }
r.post('/links/:id{[0-9]+}/pause', async (c) => {
  const l = mine(c); if (!l) return c.notFound()
  const paused = (await form(c)).on('paused'); await updateLink(c.get('user')!, l, { paused })
  flash(c, paused ? `${l.title || l.slug} is paused. Visitors see a short "not available" page until you turn it back on.` : `${l.title || l.slug} is working again.`); return toList(c)
})

function checkThemeRoom(c: Ctx) {
  const user = c.get('user')!, cap = limitsFor(user).themes
  if (cap != null && get('SELECT count(*) AS n FROM themes WHERE user_id = ?', user.id)!.n >= cap) throw new LimitError(`Your plan includes ${cap} saved style${cap === 1 ? '' : 's'}. Upgrade to keep more.`)
}
const theme = (c: Ctx, id: number) => { const t = get('SELECT * FROM themes WHERE id = ? AND user_id = ?', id, c.get('user')!.id); return t && { ...t, design: JSON.parse(t.design) } }
r.get('/styles', (c) => stylesPage(c, c.req.query('edit') ? theme(c, Number(c.req.query('edit'))) : undefined))
r.post('/styles', async (c) => {
  const f = await form(c), user = c.get('user')!, old = f.text('id') ? theme(c, Number(f.text('id'))) : undefined
  const name = f.text('name').trim().slice(0, 50); if (!name) throw new InputError('Give the style a name.')
  if (!old) checkThemeRoom(c)
  const { logoId: _logo, format: _format, ...design } = cleanDesign(user, { ...designFrom(f), logoId: null, format: 'qr' }, old?.design)
  if (f.on('is_default')) run('UPDATE themes SET is_default = 0 WHERE user_id = ?', user.id)
  if (old) run('UPDATE themes SET name = ?, design = ?, is_default = ? WHERE id = ?', name, JSON.stringify(design), f.on('is_default') ? 1 : 0, old.id)
  else run('INSERT INTO themes (user_id, name, design, is_default) VALUES (?,?,?,?)', user.id, name, JSON.stringify(design), f.on('is_default') ? 1 : 0)
  flash(c, 'Style saved.'); return c.redirect('/styles')
})
r.post('/styles/:id/delete', (c) => { run('DELETE FROM themes WHERE id = ? AND user_id = ?', Number(c.req.param('id')), c.get('user')!.id); flash(c, 'Style deleted.'); return c.redirect('/styles') })

r.get('/domains', (c) => domainsPage(c))
r.post('/domains', async (c) => {
  const f = await form(c), user = c.get('user')!, cap = limitsFor(user).domains
  if (cap != null && get('SELECT count(*) AS n FROM domains WHERE user_id = ?', user.id)!.n >= cap) throw new LimitError('Your plan does not include another web address.')
  const host = f.text('host').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/:].*$/, '').replace(/\.$/, '')
  if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(host) || host.length > 253) throw new InputError('Enter an address such as go.yourshop.co.uk.')
  if (host === new URL(c.get('base')).hostname || oldHosts().includes(host)) throw new InputError('That is this site\'s own address.')
  try { run('INSERT INTO domains (user_id, host, token, created_at) VALUES (?,?,?,?)', user.id, host, 'qricklinks-' + randomToken(12), now()) } catch (e) { if (isUniqueError(e)) throw new InputError('You have already added that address.'); throw e }
  return c.redirect('/domains')
})
r.post('/domains/:id/verify', async (c) => {
  const d = get('SELECT * FROM domains WHERE id = ? AND user_id = ?', Number(c.req.param('id')), c.get('user')!.id); if (!d) return c.notFound()
  const txt = await dns.resolveTxt(`_qricklinks.${d.host}`).catch(() => [] as string[][])
  if (!txt.some((t) => t.join('') === d.token)) throw new InputError(`We could not find the TXT record for _qricklinks.${d.host} yet. New records can take up to an hour.`)
  try { run('UPDATE domains SET verified_at = ? WHERE id = ?', now(), d.id) } catch (e) { if (isUniqueError(e)) throw new InputError('That address is connected to another account.'); throw e }
  flash(c, `${d.host} is connected.`); return c.redirect('/domains')
})
r.post('/domains/:id/delete', (c) => { run('DELETE FROM domains WHERE id = ? AND user_id = ?', Number(c.req.param('id')), c.get('user')!.id); flash(c, 'Address removed.'); return c.redirect('/domains') })

r.get('/bulk', (c) => { requireFlag(c.get('user')!, 'bulk'); return bulkPage(c) })
r.post('/bulk', async (c) => {
  const user = c.get('user')!; requireFlag(user, 'bulk')
  const file = (await form(c)).file('csv'); if (!file) throw new InputError('Choose a CSV file.')
  const [head, ...rows] = parseCsv(await file.text()), at = Object.fromEntries((head ?? []).map((h, i) => [h.trim().toLowerCase(), i]))
  if (at.url === undefined) throw new InputError('The first row needs a column called url.')
  if (rows.length > 1000) throw new InputError('That file has more than 1,000 rows. Split it into smaller files.')
  const made: Link[] = [], problems: string[] = []
  for (const [i, row] of rows.entries()) {
    const v = (k: string) => (at[k] === undefined ? '' : (row[at[k]] ?? '').trim())
    try { made.push(await createLink(user, { url: v('url'), title: v('title'), slug: v('name'), tags: v('tags'), gtin: v('gtin') }, ourHosts(c))) } catch (e) {
      if (e instanceof LimitError) { problems.push(`Stopped at row ${i + 2}: ${e.message}`); break }
      if (e instanceof InputError) problems.push(`Row ${i + 2}: ${e.message}`); else throw e
    }
  }
  return bulkPage(c, { made, problems })
})
