import { all, get, isUniqueError, now, run, tx } from '../db.ts'
import { hashPassword, type User } from './auth.ts'
import { isExtra, limitsFor, LimitError, requireFlag, spend, spendPage } from './plans.ts'
import { cleanPage, cleanRules, matchRule, type LinkPage, type Rule, type Visitor } from './pages.ts'
import { setting } from './settings.ts'
import { shortCode, wordSlug } from './words.ts'
import { DEFAULT_DESIGN, EYES, PATTERNS } from '../../public/qr-render.js'

export interface Design { format: string; fg: string; bg: string; pattern: string; eyes: string; margin: number; ecc: string; caption: string; logoId: number | null }
export interface Link {
  id: number; user_id: number; slug: string; code: string; url: string; title: string; tags: string; domain_id: number | null; paused: number; blocked_reason: string | null
  expires_at: string | null; expired_url: string; password_hash: string | null; utm: Record<string, string>; gtin: string; design: Design; scans: number; clicks: number
  health: string; health_note: string; checked_at: string | null; page_title: string; has_preview: number; preview_icon: number; preview_tried: number; created_at: string; host: string | null; page: LinkPage | null; rules: Rule[]
}
export class InputError extends Error {}

export const PALETTE = ['#000000', '#1e1a4d', '#000080', '#0b5394', '#008080', '#1b5e20', '#808000', '#5d4037', '#800000', '#b71c1c', '#c2185b', '#800080', '#4a4a4a', '#ffffff', '#fff3c4', '#e3f2fd']
export const FORMATS: Record<string, { name: string; note: string; needsGtin?: boolean; noLink?: boolean }> = {
  qr: { name: 'QR code', note: 'Works with every phone camera. Use this unless you have a reason not to.' },
  'gs1-digital-link': { name: 'GS1 Digital Link QR', note: 'A QR code that also carries your product number, ready for shop tills that read 2D codes.', needsGtin: true },
  datamatrix: { name: 'Data Matrix', note: 'Very small labels and parts. Needs a scanner app on most phones.' },
  aztec: { name: 'Aztec', note: 'Tickets and passes. Needs no clear edge.' },
  pdf417: { name: 'PDF417', note: 'Wide and short, as used on boarding passes and ID.' },
  maxicode: { name: 'MaxiCode', note: 'Parcel sorting. Fixed size.' },
  'gs1-datamatrix': { name: 'GS1 DataMatrix', note: 'Holds only the product number, so it cannot open a web page or count scans.', needsGtin: true, noLink: true },
  'gs1-databar': { name: 'GS1 DataBar', note: 'Small striped barcode for loose produce. Holds only the product number.', needsGtin: true, noLink: true },
}
export const UTM_FIELDS = ['source', 'medium', 'campaign', 'term', 'content']
const RESERVED = new Set('api assets admin app login logout signup setup forgot reset verify google account settings links pricing guides terms privacy report stripe internal healthz robots.txt sitemap.xml favicon.ico favicon.svg domains styles keys billing bulk make help about contact static public qr .well-known'.split(' '))

const COLS = `l.id, l.user_id, l.slug, l.code, l.url, l.title, l.tags, l.domain_id, l.paused, l.blocked_reason, l.expires_at, l.expired_url, l.password_hash, l.utm, l.gtin, l.design,
  l.scans, l.clicks, l.health, l.health_note, l.checked_at, l.page_title, l.preview IS NOT NULL AS has_preview, l.preview_icon, l.preview_tried, l.created_at, l.page, l.rules, d.host`
const FROM = `FROM links l LEFT JOIN domains d ON d.id = l.domain_id AND d.verified_at IS NOT NULL`
const hydrate = (r: any): Link => ({ ...r, utm: JSON.parse(r.utm), page: r.page ? JSON.parse(r.page) : null, rules: JSON.parse(r.rules), design: { ...DEFAULT_DESIGN, ...JSON.parse(r.design) } })

export const linkById = (id: number) => { const r = get(`SELECT ${COLS} ${FROM} WHERE l.id = ?`, id); return r && hydrate(r) }
export const ownLink = (user: User, id: number) => { const l = linkById(id); return l?.user_id === user.id ? l : undefined }
/** Codes are case sensitive, names are not. An exact code always wins. */
export function findLink(key: string): { link: Link; kind: 'scan' | 'click' } | undefined {
  const byCode = get(`SELECT ${COLS} ${FROM} WHERE l.code = ?`, key)
  if (byCode) return { link: hydrate(byCode), kind: 'scan' }
  const bySlug = get(`SELECT ${COLS} ${FROM} WHERE l.slug = ?`, key)
  return bySlug && { link: hydrate(bySlug), kind: 'click' }
}

/** Ways to sort the list: what to compare, whether the highest comes first, and names for that order and its reverse. */
export const SORTS: Record<string, { by: string; down?: boolean; names: [string, string] }> = {
  made: { by: 'l.id', down: true, names: ['Newest first', 'Oldest first'] },
  name: { by: `lower(coalesce(nullif(l.title, ''), json_extract(l.page, '$.title'), nullif(l.page_title, ''), l.slug))`, names: ['Name, A to Z', 'Name, Z to A'] },
  url: { by: `replace(replace(replace(lower(l.url), 'https://', ''), 'http://', ''), 'www.', '')`, names: ['Destination, A to Z', 'Destination, Z to A'] },
  visits: { by: 'l.scans + l.clicks', down: true, names: ['Most visits', 'Fewest visits'] },
  scans: { by: 'l.scans', down: true, names: ['Most scans', 'Fewest scans'] },
  clicks: { by: 'l.clicks', down: true, names: ['Most clicks', 'Fewest clicks'] },
  recent: { by: '(SELECT count(*) FROM visits v WHERE v.link_id = l.id AND v.at >= ?)', down: true, names: ['Busiest lately', 'Quietest lately'] },
  last: { by: '(SELECT max(v.at) FROM visits v WHERE v.link_id = l.id)', down: true, names: ['Visited most recently', 'Visited longest ago'] },
}
/** A sort is one of the names above, with a dash in front for the reverse. Anything else means newest first. */
export const cleanSort = (raw = '') => (Object.hasOwn(SORTS, raw.replace(/^-/, '')) ? raw : 'made')

export function listLinks(user: User, o: { q?: string; tag?: string; limit?: number; offset?: number; sort?: string; since?: string } = {}) {
  const like = `%${(o.q ?? '').replace(/[\\%_]/g, '\\$&')}%`, tag = o.tag ? `%,${o.tag.replace(/[\\%_]/g, '\\$&')},%` : '%'
  const where = `WHERE l.user_id = ? AND (l.slug LIKE ? ESCAPE '\\' OR l.code LIKE ? ESCAPE '\\' OR l.url LIKE ? ESCAPE '\\' OR l.title LIKE ? ESCAPE '\\') AND (',' || l.tags || ',') LIKE ? ESCAPE '\\'`
  const args = [user.id, like, like, like, like, tag]
  const sort = cleanSort(o.sort), key = sort.replace(/^-/, ''), s = SORTS[key], order = `${s.by} ${Boolean(s.down) !== sort.startsWith('-') ? 'DESC' : 'ASC'}${key === 'made' ? '' : ', l.id DESC'}`
  return {
    links: all(`SELECT ${COLS} ${FROM} ${where} ORDER BY ${order} LIMIT ? OFFSET ?`, ...args, ...(key === 'recent' ? [o.since ?? ''] : []), o.limit ?? 50, o.offset ?? 0).map(hydrate),
    total: get<{ n: number }>(`SELECT count(*) AS n ${FROM} ${where}`, ...args)!.n,
  }
}
export const tagsOf = (user: User) => [...new Set(all('SELECT tags FROM links WHERE user_id = ? AND tags != ?', user.id, '').flatMap((r) => r.tags.split(',')))].sort()

export function cleanUrl(raw: string, ownHosts: string[] = []) {
  let text = raw.trim()
  if (!text) throw new InputError('Enter the web address you want people to reach.')
  if (!/^[a-z][a-z0-9+.-]*:/i.test(text) || /^[\w.-]+:\d+(\/|$)/.test(text)) text = 'https://' + text
  let u: URL
  try { u = new URL(text) } catch { throw new InputError(`"${raw.slice(0, 80)}" is not a web address. It should look like example.com/menu.`) }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new InputError('Only web addresses that start with http or https can be used.')
  const host = u.hostname.toLowerCase().replace(/\.$/, '')
  if (!host.includes('.') && !host.startsWith('[') && host !== 'localhost') throw new InputError(`"${host}" is missing its ending, such as .com or .co.uk.`)
  if (u.username || u.password) throw new InputError('Remove the username or password from the address.')
  if (u.href.length > 2048) throw new InputError('That address is too long. The limit is 2,048 characters.')
  if (ownHosts.includes(u.host)) throw new InputError('That address is already one of our short links. Use the page you want people to end up on.')
  const blocked = setting('blocked_domains').split(/[\s,]+/).filter(Boolean)
  if (blocked.some((b) => host === b.toLowerCase() || host.endsWith('.' + b.toLowerCase()))) throw new InputError('Links to that website are not allowed here.')
  return u.href
}

export function cleanGtin(raw: string) {
  const digits = raw.replace(/[\s-]/g, '')
  if (!digits) return ''
  if (!/^(\d{8}|\d{12,14})$/.test(digits)) throw new InputError('A product number (GTIN) has 8, 12, 13 or 14 digits. It is the number under the barcode.')
  const g = digits.padStart(14, '0')
  const sum = Array.from(g.slice(0, 13)).reduce((s, d, i) => s + Number(d) * (i % 2 ? 1 : 3), 0)
  if ((10 - (sum % 10)) % 10 !== Number(g[13])) throw new InputError('That product number has a typo: its last digit does not match the others.')
  return g
}

/** Checks a design and that the plan allows it. `before` is the saved design, whose features are always kept. */
export function cleanDesign(user: User, raw: Record<string, any>, before: Partial<Design> = {}, gtin = ''): Design {
  const limits = limitsFor(user), old: Design = { ...DEFAULT_DESIGN, ...before }
  const d: Design = { ...old, ...Object.fromEntries(Object.entries(raw).filter(([k, v]) => k in DEFAULT_DESIGN && v !== undefined)) }
  for (const k of ['fg', 'bg'] as const) {
    d[k] = String(d[k]).trim().toLowerCase()
    if (/^#[0-9a-f]{3}$/.test(d[k])) d[k] = '#' + Array.from(d[k].slice(1)).map((x) => x + x).join('')
    if (!/^#[0-9a-f]{6}$/.test(d[k])) throw new InputError('Colours should look like #1e1a4d.')
    if (d[k] !== old[k] && !limits.full_colour && !PALETTE.includes(d[k])) requireFlag(user, 'full_colour')
  }
  if (!PATTERNS.includes(d.pattern) || !EYES.includes(d.eyes) || !['L', 'M', 'Q', 'H'].includes(d.ecc)) throw new InputError('Choose one of the listed styles.')
  d.margin = Number(d.margin)
  if (!Number.isInteger(d.margin) || d.margin < 0 || d.margin > 10) throw new InputError('The clear edge can be 0 to 10.')
  d.caption = String(d.caption).trim().slice(0, 30)
  if (!Object.hasOwn(FORMATS, d.format)) throw new InputError('Choose one of the listed code types.')
  if (d.format !== 'qr' && d.format !== old.format) requireFlag(user, 'formats')
  if (FORMATS[d.format].needsGtin && !gtin) throw new InputError('This code type needs a product number. Add it under Settings first.')
  d.logoId = d.logoId ? Number(d.logoId) : null
  if (d.logoId && d.logoId !== old.logoId) {
    requireFlag(user, 'logos')
    if (!get('SELECT 1 FROM logos WHERE id = ? AND user_id = ?', d.logoId, user.id)) throw new InputError('Upload the logo again.')
  }
  return d
}

export function cleanSlug(raw: string, exceptId = 0) {
  const slug = raw.trim().toLowerCase().replace(/\s+/g, '-')
  if (!/^[a-z0-9][a-z0-9._-]{1,63}$/.test(slug)) throw new InputError('Names can use letters, numbers, dots and dashes, and need at least 2 characters.')
  if (RESERVED.has(slug)) throw new InputError(`"${slug}" is used by the site itself. Choose another name.`)
  if (get('SELECT 1 FROM links WHERE (slug = ? OR code = ? COLLATE NOCASE) AND id != ?', slug, slug, exceptId)) throw new InputError(`"${slug}" is already taken. Try adding a word or a number.`)
  return slug
}

const clip = (v: unknown, n: number) => String(v ?? '').trim().slice(0, n)
export const cleanTags = (v: unknown) => [...new Set(clip(v, 200).toLowerCase().split(',').map((t) => t.trim().slice(0, 30)).filter(Boolean))].slice(0, 10).join(',')

export interface LinkInput {
  url?: string; slug?: string; title?: string; tags?: string; domain_id?: number | null; paused?: boolean; expires_at?: string | null; expired_url?: string
  password?: string | null; utm?: Record<string, string>; gtin?: string; design?: Partial<Design>; page?: Partial<LinkPage>; rules?: Partial<Rule>[]
}

async function prepare(user: User, input: LinkInput, before: Link | undefined, hosts: string[]) {
  const out: Record<string, string | number | null> = {}
  const isPage = before ? Boolean(before.page) : input.page !== undefined
  if (isPage && input.url) throw new InputError('A page of links has no address of its own to send people to. Change the links on the page instead.')
  if (!isPage && before && input.page !== undefined) throw new InputError('This link sends people to one address, so it cannot hold a page.')
  if (isPage) { if (!before) out.url = '' } else if (input.url !== undefined || !before) out.url = cleanUrl(input.url ?? '', hosts)
  if (input.page !== undefined) out.page = JSON.stringify(cleanPage(input.page, hosts))
  if (input.rules !== undefined) {
    const rules = cleanRules(input.rules, hosts), old = new Set((before?.rules ?? []).map((r) => JSON.stringify(r)))
    // Taking rules away is always allowed. Adding or changing them depends on the plan.
    if (rules.some((r) => !old.has(JSON.stringify(r)))) requireFlag(user, 'routing')
    out.rules = JSON.stringify(rules)
  }
  if (input.title !== undefined) out.title = clip(input.title, 120)
  if (input.tags !== undefined) out.tags = cleanTags(input.tags)
  if (input.paused !== undefined) out.paused = input.paused ? 1 : 0
  if (input.gtin !== undefined) out.gtin = cleanGtin(input.gtin)
  if (input.utm !== undefined) out.utm = JSON.stringify(Object.fromEntries(UTM_FIELDS.map((k) => [k, clip(input.utm![k], 100)]).filter(([, v]) => v)))
  if (input.domain_id !== undefined) {
    if (input.domain_id && !get('SELECT 1 FROM domains WHERE id = ? AND user_id = ? AND verified_at IS NOT NULL', input.domain_id, user.id)) throw new InputError('Choose one of your connected web addresses.')
    out.domain_id = input.domain_id || null
  }
  if (input.expires_at !== undefined) {
    const when = input.expires_at ? new Date(input.expires_at) : null
    if (when && isNaN(+when)) throw new InputError('Enter the expiry as a date and time.')
    out.expires_at = when ? when.toISOString() : null
    if (out.expires_at && out.expires_at.slice(0, 16) !== before?.expires_at?.slice(0, 16)) requireFlag(user, 'controls')
  }
  if (input.expired_url !== undefined) out.expired_url = input.expired_url.trim() ? cleanUrl(input.expired_url, hosts) : ''
  if (input.password === null) out.password_hash = null
  else if (input.password) { requireFlag(user, 'controls'); out.password_hash = await hashPassword(input.password.slice(0, 200)) }
  const gtin = (out.gtin ?? before?.gtin ?? '') as string
  if (input.design) out.design = JSON.stringify(cleanDesign(user, input.design, before?.design, gtin))
  else if (before && out.gtin === '' && FORMATS[before.design.format]?.needsGtin) throw new InputError('Your code type uses the product number. Change the code type first.')
  return out
}

export const defaultDesign = (user: User): Partial<Design> => { const t = get('SELECT design FROM themes WHERE user_id = ? AND is_default = 1', user.id); return t ? JSON.parse(t.design) : {} }

export async function createLink(user: User, input: LinkInput, hosts: string[] = []) {
  if (setting('smtp_host') && !user.verified_at) throw new InputError('Confirm your email address first. The message is in your inbox, and you can resend it from your account page.')
  const values = await prepare(user, input, undefined, hosts)
  // A saved default style was allowed when it was saved, so it is taken as is.
  values.design ??= JSON.stringify({ ...DEFAULT_DESIGN, ...defaultDesign(user) })
  const id = tx(() => {
    const slug = input.slug?.trim() ? cleanSlug(input.slug) : undefined
    spend(user, 'links')
    if (slug) spend(user, 'custom_names')
    if (values.page) spendPage(user)
    for (let tries = 0; ; tries++) {
      const row: Record<string, string | number | null> = { ...values, user_id: user.id, slug: slug ?? wordSlug(), code: shortCode(), created_at: now() }
      if (get('SELECT 1 FROM links WHERE slug = ? OR code = ?', row.code, row.slug)) continue
      const keys = Object.keys(row)
      try { return Number(run(`INSERT INTO links (${keys}) VALUES (${keys.map(() => '?')})`, ...Object.values(row)).lastInsertRowid) } catch (e) { if (!isUniqueError(e) || tries > 20) throw e }
    }
  })
  return linkById(id)!
}

export async function updateLink(user: User, link: Link, input: LinkInput, hosts: string[] = []) {
  const values = await prepare(user, input, link, hosts)
  const moved = (['url', 'expired_url'] as const).some((k) => values[k] !== undefined && values[k] !== link[k]) || (values.page !== undefined && values.page !== JSON.stringify(link.page)) || (values.rules !== undefined && values.rules !== JSON.stringify(link.rules))
  if (moved && isExtra(user, link.id)) throw new LimitError('This link is over the number your plan includes, so where it goes cannot be changed. It keeps working as it is. Upgrade to change it, or delete an older link you do not need.')
  tx(() => {
    if (input.slug !== undefined && input.slug.trim().toLowerCase() !== link.slug.toLowerCase()) { values.slug = cleanSlug(input.slug, link.id); spend(user, 'custom_names') }
    if (values.url && values.url !== link.url) Object.assign(values, { health: 'unknown', health_note: '', checked_at: null, page_title: '', preview: null, preview_mime: null, preview_icon: 0, preview_tried: 0 })
    const keys = Object.keys(values)
    if (keys.length) run(`UPDATE links SET ${keys.map((k) => k + ' = ?')} WHERE id = ?`, ...Object.values(values), link.id)
  })
  return linkById(link.id)!
}

export const deleteLink = (link: Link) => run('DELETE FROM links WHERE id = ?', link.id)

/** Where to send someone. Blank means the link holds a page and no rule sends this visitor elsewhere. */
export function destination(link: Link, visitor?: () => Visitor) {
  const url = (visitor && link.rules.length ? matchRule(link.rules, visitor())?.url : undefined) ?? link.url
  const entries = Object.entries(link.utm)
  if (!entries.length || !url) return url
  const u = new URL(url)
  for (const [k, v] of entries) u.searchParams.set('utm_' + k, v)
  return u.href
}
export { LimitError }
