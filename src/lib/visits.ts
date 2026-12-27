import crypto from 'node:crypto'
import { all, get, now, run, tx } from '../db.ts'
import { KEEP_DAYS, locate, noteCitySaved } from './geo.ts'
import { internal, saveInternal } from './settings.ts'
import { countryName } from './countries.ts'
import type { Link } from './links.ts'


const BOT = /bot|crawl|spider|slurp|preview|facebookexternalhit|whatsapp|telegram|slack|discord|embedly|curl|wget|python|java\/|go-http|headless|monitor|uptime|lighthouse|link checker|skypeuri|vkshare|bingpreview/i
export const isBot = (ua: string) => !ua || BOT.test(ua)

export function readAgent(ua: string) {
  const device = /ipad|tablet|(android(?!.*mobile))/i.test(ua) ? 'Tablet' : /mobi|iphone|android/i.test(ua) ? 'Phone' : 'Computer'
  const os = /iphone|ipad|ipod/i.test(ua) ? 'iOS' : /android/i.test(ua) ? 'Android' : /windows/i.test(ua) ? 'Windows' : /mac os/i.test(ua) ? 'macOS' : /cros/i.test(ua) ? 'ChromeOS' : /linux/i.test(ua) ? 'Linux' : 'Other'
  const browser = /edg/i.test(ua) ? 'Edge' : /samsungbrowser/i.test(ua) ? 'Samsung Internet' : /opr|opera/i.test(ua) ? 'Opera' : /firefox|fxios/i.test(ua) ? 'Firefox' : /chrome|crios/i.test(ua) ? 'Chrome' : /safari/i.test(ua) ? 'Safari' : 'Other'
  return { device, os, browser }
}

/** One-way visitor id. Its key is replaced every day, so visits cannot be traced back to an IP address or joined across days. */
function visitorId(ip: string, ua: string, linkId: number) {
  const day = now().slice(0, 10)
  let [saved, key] = (internal('visitor_key') ?? '').split(':')
  if (saved !== day) { key = crypto.randomBytes(24).toString('hex'); saveInternal('visitor_key', `${day}:${key}`) }
  return crypto.createHmac('sha256', key).update(`${linkId}|${ip}|${ua}`).digest('base64url').slice(0, 16)
}

export function recordVisit(link: Link, kind: 'scan' | 'click', v: { ip: string; ua: string; referrer: string }) {
  let ref = ''
  try { ref = v.referrer ? new URL(v.referrer).hostname.replace(/^www\./, '').slice(0, 100) : '' } catch { /* not an address */ }
  const a = readAgent(v.ua), p = locate(v.ip)
  tx(() => {
    if (p.city) noteCitySaved()
    run('INSERT INTO visits (link_id, at, kind, visitor, country, region, city, lat, lon, device, os, browser, referrer) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)', link.id, now(), kind, visitorId(v.ip, v.ua, link.id), p.country, p.region, p.city, p.lat, p.lon, a.device, a.os, a.browser, ref)
    run(kind === 'scan' ? 'UPDATE links SET scans = scans + 1 WHERE id = ?' : 'UPDATE links SET clicks = clicks + 1 WHERE id = ?', link.id)
  })
}

/** Counts a press on one of the links on a page. Only a number for each day is kept, nothing about the person. */
export const recordTap = (linkId: number, item: string) => run('INSERT INTO taps (link_id, item, day, n) VALUES (?, ?, ?, 1) ON CONFLICT DO UPDATE SET n = n + 1', linkId, item, now().slice(0, 10))
export function taps(link: Link, days: number) {
  const n = new Map(all('SELECT item, sum(n) AS n FROM taps WHERE link_id = ? AND day > ? GROUP BY item', link.id, new Date(Date.now() - days * 864e5).toISOString().slice(0, 10)).map((r) => [r.item, r.n as number]))
  return (link.page?.items ?? []).map((i) => ({ name: i.label, n: n.get(i.id) ?? 0 })).sort((a, b) => b.n - a.n)
}

export interface Stats {
  days: number; total: number; scans: number; clicks: number; unique: number; series: { day: string; scans: number; clicks: number }[]; hours: number[]
  countries: Row[]; cities: CityRow[]; devices: Row[]; systems: Row[]; browsers: Row[]; referrers: Row[]
}
interface Row { name: string; code?: string; n: number }
export interface CityRow { name: string; region: string; country: string; lat: number; lon: number; n: number }

/** The last so many days on this server's clock: when the first one starts, and a name for each. */
export function lastDays(days: number) {
  const start = new Date(); start.setHours(0, 0, 0, 0); start.setDate(start.getDate() - days + 1)
  const keys = Array.from({ length: days }, (_, i) => {
    const d = new Date(start); d.setDate(d.getDate() + i)
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
  })
  return { start: start.toISOString(), keys }
}
export interface Brief { recent: number; last: string | null; series: number[] }
/** A few figures for each link on the list, read in one go. */
export function briefs(ids: number[], days: number) {
  const { start, keys } = lastDays(days), at = new Map(keys.map((k, i) => [k, i])), list = JSON.stringify(ids)
  const out = new Map<number, Brief>(ids.map((id) => [id, { recent: 0, last: null, series: keys.map(() => 0) }]))
  for (const r of all('SELECT link_id, max(at) AS last FROM visits WHERE link_id IN (SELECT value FROM json_each(?)) GROUP BY link_id', list)) out.get(r.link_id)!.last = r.last
  for (const r of all("SELECT link_id, date(at, 'localtime') AS day, count(*) AS n FROM visits WHERE link_id IN (SELECT value FROM json_each(?)) AND at >= ? GROUP BY link_id, day", list, start)) {
    const b = out.get(r.link_id)!, i = at.get(r.day); b.recent += r.n
    if (i !== undefined) b.series[i] = r.n
  }
  return out
}

/** Figures for one link, or for everything a user owns. Cities are only filled in when asked for, because they depend on the plan. */
export function stats(scope: { linkId: number } | { userId: number }, days: number, withCities = false): Stats {
  const { start, keys } = lastDays(days)
  const where = 'linkId' in scope ? 'link_id = ?' : 'link_id IN (SELECT id FROM links WHERE user_id = ?)'
  const args = ['linkId' in scope ? scope.linkId : scope.userId, start]
  const W = `FROM visits WHERE ${where} AND at >= ?`
  const t = get(`SELECT count(*) AS total, coalesce(sum(kind = 'scan'), 0) AS scans, count(DISTINCT visitor) AS uniq ${W}`, ...args)
  const byDay = new Map(all(`SELECT date(at, 'localtime') AS day, sum(kind = 'scan') AS scans, sum(kind = 'click') AS clicks ${W} GROUP BY day`, ...args).map((r) => [r.day, r]))
  const series = keys.map((day) => ({ day, scans: byDay.get(day)?.scans ?? 0, clicks: byDay.get(day)?.clicks ?? 0 }))
  const hours = Array<number>(24).fill(0)
  for (const r of all(`SELECT CAST(strftime('%H', at, 'localtime') AS INTEGER) AS h, count(*) AS n ${W} GROUP BY h`, ...args)) hours[r.h] = r.n
  const group = (col: string) => all<Row>(`SELECT ${col} AS name, count(*) AS n ${W} GROUP BY ${col} ORDER BY n DESC, name`, ...args)
  return {
    days, total: t.total, scans: t.scans, clicks: t.total - t.scans, unique: t.uniq, series, hours,
    countries: group('country').map((r) => ({ code: r.name, name: countryName(r.name), n: r.n })),
    cities: withCities ? all<CityRow>(`SELECT city AS name, region, country, avg(lat) AS lat, avg(lon) AS lon, count(*) AS n ${W} AND city != '' GROUP BY country, region, city ORDER BY n DESC, name`, ...args).map((r) => ({ ...r })) : [],
    devices: group('device'), systems: group('os'), browsers: group('browser'),
    referrers: group('referrer').map((r) => ({ name: r.name || 'Direct or scanned', n: r.n })),
  }
}

export function purgeOldVisits() {
  const before = new Date(Date.now() - KEEP_DAYS * 864e5).toISOString()
  run('DELETE FROM visits WHERE at < ?', before); run('DELETE FROM taps WHERE day < ?', before)
}
