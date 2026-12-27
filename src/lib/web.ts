// Fetches pages on behalf of users. Refuses anything on a private network, so a link cannot
// be used to look around the machine or the network this server runs on.
import dns from 'node:dns'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'

const blocked = new net.BlockList()
for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4]] as const) blocked.addSubnet(a, p, 'ipv4')
for (const [a, p] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8], ['64:ff9b::', 96], ['2002::', 16]] as const) blocked.addSubnet(a, p, 'ipv6')
const plain = (ip: string) => ip.replace(/^::ffff:(?=\d+\.)/i, '')
export function isPrivate(raw: string) {
  const ip = plain(raw).split('%')[0]
  const v = net.isIP(ip)
  if (v === 6 && /^::ffff:/i.test(ip)) return true
  return v === 0 || blocked.check(ip, v === 4 ? 'ipv4' : 'ipv6')
}
/** True for this machine and home or office networks. Used by --lan. */
const lan = new net.BlockList()
for (const [a, p] of [['10.0.0.0', 8], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16]] as const) lan.addSubnet(a, p, 'ipv4')
for (const [a, p] of [['::1', 128], ['fc00::', 7], ['fe80::', 10]] as const) lan.addSubnet(a, p, 'ipv6')
export const isLan = (raw: string) => { const ip = plain(raw).split('%')[0], v = net.isIP(ip); return v !== 0 && lan.check(ip, v === 4 ? 'ipv4' : 'ipv6') }

/** Cloudflare's own addresses, from https://www.cloudflare.com/ips/ (last changed September 2023). */
const cloudflare = new net.BlockList()
for (const r of '103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 104.16.0.0/13 104.24.0.0/14 108.162.192.0/18 131.0.72.0/22 141.101.64.0/18 162.158.0.0/15 172.64.0.0/13 173.245.48.0/20 188.114.96.0/20 190.93.240.0/20 197.234.240.0/22 198.41.128.0/17'.split(' ')) { const [a, p] = r.split('/'); cloudflare.addSubnet(a, Number(p), 'ipv4') }
for (const r of '2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32'.split(' ')) { const [a, p] = r.split('/'); cloudflare.addSubnet(a, Number(p), 'ipv6') }
export const isCloudflare = (raw: string) => { const ip = plain(raw), v = net.isIP(ip); return v !== 0 && cloudflare.check(ip, v === 4 ? 'ipv4' : 'ipv6') }

const lookup: net.LookupFunction = (host, options, cb) => {
  dns.lookup(host, { ...options, all: true }, (err, found) => {
    if (err) return cb(err, '')
    const list = found as unknown as dns.LookupAddress[]
    if (!list.length || list.some((a) => isPrivate(a.address))) return cb(Object.assign(new Error('private address'), { code: 'EPRIVATE' }), '')
    if ((options as { all?: boolean }).all) (cb as unknown as (e: null, a: dns.LookupAddress[]) => void)(null, list)
    else cb(null, list[0].address, list[0].family)
  })
}

export interface Fetched { status: number; type: string; body: Buffer; url: string }
export async function fetchPage(url: string, { maxBytes = 262144, hops = 5, headers = {} as Record<string, string> } = {}): Promise<Fetched> {
  const u = new URL(url)
  const literal = u.hostname.replace(/^\[|\]$/g, '')
  if (!/^https?:$/.test(u.protocol) || (net.isIP(literal) && isPrivate(literal))) throw Object.assign(new Error('private address'), { code: 'EPRIVATE' })
  const res = await new Promise<{ status: number; location?: string; type: string; body: Buffer }>((resolve, reject) => {
    const req = (u.protocol === 'https:' ? https : http).get(u, {
      lookup, agent: false, signal: AbortSignal.timeout(8000),
      headers: { 'user-agent': 'Mozilla/5.0 (compatible; QRickLinks link checker)', accept: 'text/html,*/*;q=0.8', 'accept-language': 'en', ...headers },
    }, (r) => {
      const done = (body: Buffer) => resolve({ status: r.statusCode!, location: r.headers.location, type: r.headers['content-type'] ?? '', body })
      if (r.statusCode! >= 300 && r.statusCode! < 400 && r.headers.location) { r.resume(); return done(Buffer.alloc(0)) }
      const chunks: Buffer[] = []; let size = 0
      r.on('data', (c: Buffer) => { chunks.push(c); size += c.length; if (size >= maxBytes) { done(Buffer.concat(chunks)); r.destroy() } })
      r.on('end', () => done(Buffer.concat(chunks))); r.on('error', reject)
    })
    req.on('error', reject)
  })
  if (res.location) {
    if (hops <= 0) throw new Error('Too many redirects')
    return fetchPage(new URL(res.location, u).href, { maxBytes, hops: hops - 1, headers })
  }
  return { status: res.status, type: res.type, body: res.body, url: u.href }
}
