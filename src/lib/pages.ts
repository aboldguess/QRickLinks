import { randomToken } from './auth.ts'
import { isCountry } from './countries.ts'
import { cleanUrl, InputError } from './links.ts'

/** A page of several links, shown instead of sending people straight on. */
export interface LinkPage { title: string; text: string; items: PageItem[] }
export interface PageItem { id: string; label: string; url: string }
/** Sends some people to a different address. Every part that is filled in has to match. */
export interface Rule { device: string; country: string; from: string; to: string; url: string }
export interface Visitor { device: string; os: string; country: string }

export const MAX_ITEMS = 30
export const MAX_RULES = 10
export const DEVICES: Record<string, string> = { ios: 'iPhone or iPad', android: 'Android', computer: 'Computer' }

const text = (v: unknown, n: number) => String(v ?? '').trim().slice(0, n)

/** Pages can also ring a number or start an email, which a plain link cannot. */
function itemUrl(raw: string, hosts: string[]) {
  if (/^tel:/i.test(raw)) { const n = raw.slice(4).replace(/[\s().-]/g, ''); if (/^\+?\d{3,20}$/.test(n)) return 'tel:' + n; throw new InputError('A phone number should look like tel:+441234567890.') }
  if (/^mailto:/i.test(raw)) { const e = raw.slice(7).trim(); if (/^[^\s@<>"?&]+@[^\s@<>"?&]+\.[^\s@<>"?&]+$/.test(e)) return 'mailto:' + e; throw new InputError('An email link should look like mailto:you@example.com.') }
  return cleanUrl(raw, hosts)
}

export function cleanPage(raw: unknown, hosts: string[] = []): LinkPage {
  const p = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>, rows = Array.isArray(p.items) ? p.items : []
  const title = text(p.title, 80)
  if (!title) throw new InputError('Give the page a heading, such as the name of your business.')
  const items: PageItem[] = [], seen = new Set<string>()
  for (const r of rows as Record<string, unknown>[]) {
    const label = text(r?.label, 80), url = text(r?.url, 2100)
    if (!label && !url) continue
    if (!url) throw new InputError(`"${label}" needs a web address.`)
    const clean = itemUrl(url, hosts)
    let id = /^[\w-]{4,12}$/.test(String(r.id ?? '')) ? String(r.id) : randomToken(6)
    while (seen.has(id)) id = randomToken(6)
    seen.add(id); items.push({ id, label: label || clean.replace(/^(https?:\/\/(www\.)?|tel:|mailto:)/, '').replace(/\/$/, '').slice(0, 80), url: clean })
  }
  if (items.length > MAX_ITEMS) throw new InputError(`A page can hold up to ${MAX_ITEMS} links.`)
  return { title, text: text(p.text, 300), items }
}

function when(raw: unknown) {
  if (!raw) return ''
  const d = new Date(String(raw)); if (isNaN(+d)) throw new InputError('Enter the dates as a day and time.')
  return d.toISOString()
}
export function cleanRules(raw: unknown, hosts: string[] = []): Rule[] {
  if (!Array.isArray(raw)) throw new InputError('The rules have to be a list.')
  const rules: Rule[] = []
  for (const r of raw as Record<string, unknown>[]) {
    const url = text(r?.url, 2100), device = text(r?.device, 20).toLowerCase(), country = text(r?.country, 2).toUpperCase(), from = when(r?.from), to = when(r?.to)
    if (!url && !device && !country && !from && !to) continue
    if (!url) throw new InputError('Each rule needs a web address to send people to.')
    if (!device && !country && !from && !to) throw new InputError('Each rule needs a kind of phone, a country or a date. For everyone else, use the main web address.')
    if (device && !Object.hasOwn(DEVICES, device)) throw new InputError('The device in a rule can be ios, android or computer.')
    if (country && !isCountry(country)) throw new InputError('Choose a country from the list.')
    if (from && to && from >= to) throw new InputError('A rule has to start before it ends.')
    rules.push({ device, country, from, to, url: cleanUrl(url, hosts) })
  }
  if (rules.length > MAX_RULES) throw new InputError(`A link can have up to ${MAX_RULES} rules.`)
  return rules
}

/** The first rule that fits this visitor right now. */
export function matchRule(rules: Rule[], v: Visitor, at = new Date().toISOString()) {
  const device = v.os === 'iOS' ? 'ios' : v.os === 'Android' ? 'android' : v.device === 'Computer' ? 'computer' : ''
  return rules.find((r) => (!r.device || r.device === device) && (!r.country || r.country === v.country) && (!r.from || at >= r.from) && (!r.to || at < r.to))
}
/** What kind of thing a link opens, for its icon. */
export function kindOf(l: { url: string; page: LinkPage | null }): [icon: string, label: string] {
  if (l.page) return ['page', 'Page of links']
  let u: URL
  try { u = new URL(l.url) } catch { return ['web', 'Web page'] }
  const host = u.hostname.replace(/^(www|m)\./, '')
  if (/^(youtube\.com|youtu\.be|vimeo\.com|tiktok\.com)$/.test(host) || /\.(mp4|mov|webm)$/i.test(u.pathname)) return ['video', 'Video']
  if (/^(maps\.app\.goo\.gl|maps\.apple\.com|openstreetmap\.org|what3words\.com)$/.test(host) || /^maps\.google\./.test(host) || (/^google\./.test(host) && u.pathname.startsWith('/maps'))) return ['map', 'Map']
  if (host === 'docs.google.com' || /\.(pdf|docx?|xlsx?|pptx?|csv|txt)$/i.test(u.pathname)) return ['document', 'Document']
  if (/\.(png|jpe?g|gif|webp|svg)$/i.test(u.pathname)) return ['picture', 'Picture']
  return ['web', 'Web page']
}
/** Where a link leads, in words for lists and spreadsheets. */
export const goesTo = (l: { url: string; page: LinkPage | null }) => (l.page ? `a page with ${l.page.items.length} link${l.page.items.length === 1 ? '' : 's'}` : l.url.replace(/^https?:\/\//, ''))
