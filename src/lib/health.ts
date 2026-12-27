import dns from 'node:dns/promises'
import { all, now, run } from '../db.ts'
import { userById } from './auth.ts'
import { toPng } from './codes.ts'
import { linkById, type Link } from './links.ts'
import { limitsFor } from './plans.ts'
import { sendMail } from './mail.ts'
import { setting } from './settings.ts'
import { fetchPage } from './web.ts'

const decode = (s: string) => s.replace(/&(#x?[0-9a-f]+|amp|lt|gt|quot|apos|nbsp);/gi, (all, e: string) => {
  const named: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' }
  if (e[0] !== '#') return named[e.toLowerCase()]
  const n = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)
  return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : all
})

export interface Health { state: 'ok' | 'warn' | 'down' | 'unknown'; note: string; title?: string; image?: string; icon?: string }
/** So that a server that has lost its own connection does not report every link as broken. */
const online = () => Promise.any(['cloudflare.com', 'google.com', 'gov.uk'].map((h) => dns.lookup(h))).then(() => true, () => false)

/** The site's own icon, for pages that do not offer a picture. */
function siteIcon(page: string, base: string) {
  const attr = (tag: string, name: string) => decode(tag.match(new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'))?.slice(1).find((v) => v !== undefined) ?? '')
  const found = (page.match(/<link\s[^>]*>/gi) ?? []).map((t) => ({ rel: attr(t, 'rel').toLowerCase(), href: attr(t, 'href'), size: parseInt(attr(t, 'sizes')) || 0 }))
    .filter((i) => /(^|\s)(icon|apple-touch-icon(-precomposed)?)(\s|$)/.test(i.rel) && i.href && !/\.svg(\?|$)|^data:/i.test(i.href)).map((i) => ({ ...i, size: i.size || (i.rel.includes('apple') ? 180 : 16) })).sort((a, b) => b.size - a.size)
  try { return new URL(found[0]?.href ?? '/favicon.ico', base).href } catch { return undefined }
}

/** Fetches a picture and makes big ones small, so a page of fifty stays quick on a phone. */
async function picture(url: string, types: RegExp) {
  try {
    const r = await fetchPage(url, { maxBytes: 4_000_000 }), mime = r.type.toLowerCase().match(types)?.[0]
    if (r.status !== 200 || !mime || !r.body.length || r.body.length >= 4_000_000) return
    const size = pictureSize(r.body)
    if (size && size.w > 480 && size.w * size.h <= 16_000_000) {
      const small = toPng(`<svg xmlns="http://www.w3.org/2000/svg" width="${size.w}" height="${size.h}"><image width="${size.w}" height="${size.h}" href="data:image/${size.type};base64,${r.body.toString('base64')}"/></svg>`, 360)
      if (small.length < r.body.length) return { data: small, mime: 'image/png' }
    }
    return r.body.length < 600_000 ? { data: r.body, mime } : undefined
  } catch { /* no picture is fine */ }
}
/** Width and height of a PNG or JPEG, read from its first bytes. */
export function pictureSize(b: Buffer): { type: 'png' | 'jpeg'; w: number; h: number } | undefined {
  if (b.length > 24 && b.readUInt32BE(0) === 0x89504e47) return { type: 'png', w: b.readUInt32BE(16), h: b.readUInt32BE(20) }
  if (b.length < 4 || b.readUInt16BE(0) !== 0xffd8) return
  for (let i = 2; i + 9 < b.length && b[i] === 0xff;) {
    const m = b[i + 1]
    if (m === 0xff) { i++; continue }
    if (m >= 0xc0 && m <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(m)) return { type: 'jpeg', w: b.readUInt16BE(i + 7), h: b.readUInt16BE(i + 5) }
    i += 2 + b.readUInt16BE(i + 2)
  }
}

const queue = new Map<number, Link>()
let looking = 0
/** Looks at destinations that have never been looked at, a few at a time, so the list can show what they look like. */
export function lookSoon(links: Link[]) {
  for (const l of links) if (!l.preview_tried && !l.page && !l.blocked_reason) queue.set(l.id, l)
  while (looking < 3 && queue.size) {
    const [id, link] = queue.entries().next().value!
    queue.delete(id); looking++
    checkLink(link).catch((e) => console.error(`Check of link ${id} failed: ${e.message}`)).finally(() => { looking--; lookSoon([]) })
  }
}

export async function inspect(url: string): Promise<Health> {
  try {
    const r = await fetchPage(url)
    if (r.status < 400) {
      const page = /html/.test(r.type) ? r.body.toString('utf8') : ''
      const title = decode((page.match(/<title[^>]*>([^<]*)/i)?.[1] ?? '').replace(/\s+/g, ' ').trim()).slice(0, 150)
      const meta = page.match(/<meta[^>]+(?:property|name)=["']og:image["'][^>]*>/i)?.[0].match(/content=["']([^"']+)/i)?.[1]
      let image: string | undefined
      try { image = meta && new URL(decode(meta), r.url).href } catch { /* a malformed picture address is not worth reporting */ }
      return { state: 'ok', note: 'The page opens.', title, image, icon: page && siteIcon(page, r.url) }
    }
    if (r.status === 404 || r.status === 410) return { state: 'down', note: `The page is not there (error ${r.status}).` }
    if (r.status < 500) return { state: 'warn', note: `The site would not let us check it (error ${r.status}). It may still work for visitors.` }
    return { state: 'down', note: `The site has a problem (error ${r.status}).` }
  } catch (e: any) {
    if (e.code === 'EPRIVATE') return { state: 'warn', note: 'This address is on a private network, so only people on that network can open it.' }
    if (!(await online())) return { state: 'unknown', note: 'This server is not connected to the internet, so we could not check.' }
    if (e.code === 'ENOTFOUND') return { state: 'down', note: 'There is no website at that address. Check the spelling.' }
    if (e.name === 'AbortError' || e.name === 'TimeoutError' || e.code === 'ETIMEDOUT' || e.code === 'ABORT_ERR') return { state: 'down', note: 'The site took too long to answer.' }
    if (/CERT|SSL|TLS|ALT_NAME/.test(String(e.code))) return { state: 'down', note: 'The site has a security certificate problem, so browsers will warn people away.' }
    return { state: 'down', note: 'We could not reach the site.' }
  }
}

export async function checkLink(link: Link): Promise<Health> {
  if (link.page) return { state: 'ok', note: 'This link opens its own page.' }
  run('UPDATE links SET preview_tried = 1 WHERE id = ?', link.id)
  const h = await inspect(link.url), real = h.image ? await picture(h.image, /^image\/(png|jpeg|webp|gif)/) : undefined
  // The icon only stands in while there is no real picture.
  const pic = real ?? (h.icon && (!link.has_preview || link.preview_icon) ? await picture(h.icon, /^image\/(png|jpeg|webp|gif|x-icon|vnd\.microsoft\.icon)/) : undefined)
  // Ignore the result if the destination changed while we were looking.
  run('UPDATE links SET health = ?, health_note = ?, checked_at = ?, page_title = CASE WHEN ? != \'\' THEN ? ELSE page_title END, preview = coalesce(?, preview), preview_mime = coalesce(?, preview_mime), preview_icon = coalesce(?, preview_icon) WHERE id = ? AND url = ?',
    h.state, h.note, now(), h.title ?? '', h.title ?? '', pic?.data ?? null, pic?.mime ?? null, pic ? (real ? 0 : 1) : null, link.id, link.url)
  return h
}

/** The other version of the address (http or https), if that one works when this one does not. */
export async function suggestFix(link: Link) {
  const other = link.url.startsWith('https:') ? link.url.replace('https:', 'http:') : link.url.replace('http:', 'https:')
  return (await inspect(other)).state === 'ok' ? other : ''
}

export async function monitorLinks(batch = 40) {
  const due = all<{ id: number }>(`SELECT l.id FROM links l JOIN users u ON u.id = l.user_id JOIN plans p ON p.id = u.plan_id
    WHERE l.paused = 0 AND l.page IS NULL AND l.blocked_reason IS NULL AND u.suspended_at IS NULL AND json_extract(p.limits, '$.monitoring') = 1
      AND (l.checked_at IS NULL OR l.checked_at < ?) AND (l.expires_at IS NULL OR l.expires_at > ?) ORDER BY l.checked_at LIMIT ?`,
  new Date(Date.now() - 864e5).toISOString(), now(), batch)
  for (const { id } of due) {
    const link = linkById(id); if (!link) continue
    if ((await inspect(link.url)).state === 'down') await new Promise((r) => setTimeout(r, 5000).unref())
    const h = await checkLink(link)
    const user = userById(link.user_id)
    if (h.state === 'down' && link.health !== 'down' && user?.alerts && limitsFor(user).monitoring) {
      const base = setting('public_url')
      await sendMail(user.email, `Your link "${link.title || link.slug}" is sending people to a broken page`,
        `People who scan or click "${link.title || link.slug}" are being sent to:\n${link.url}\n\n${h.note}\n\nYou can point the link somewhere else without reprinting anything:\n${base}/links/${link.id}/settings\n\nYou can turn these emails off on your account page.`)
    }
  }
  return due.length
}
