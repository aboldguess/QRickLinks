import assert from 'node:assert/strict'
import { once } from 'node:events'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { beforeEach, test } from 'node:test'
import { all, get, run } from '../src/db.ts'
import { checkLink, pictureSize } from '../src/lib/health.ts'
import { toPng } from '../src/lib/codes.ts'
import { linkById } from '../src/lib/links.ts'
import { kindOf } from '../src/lib/pages.ts'
import { Browser, fresh, HOST, member, newest } from './helpers.ts'

beforeEach(fresh)
const make = async (b: Browser, title: string, url = 'https://192.0.2.1/x') => { await b.post('/links', { url, title }); return newest() }
const order = (page: string) => [...page.matchAll(/<h2>.*?<a href="\/links\/\d+">([^<]+)<\/a><\/h2>/gs)].map((m) => m[1])

test('the list shows figures and both addresses, and sorts by any of them', async () => {
  const b = await member(), v = new Browser()
  const beta = await make(b, 'Beta'), alpha = await make(b, 'alpha', 'https://192.0.2.1/a.pdf'), gamma = await make(b, 'Gamma')
  for (let i = 0; i < 3; i++) await v.go('/' + beta.code)
  await v.go('/' + gamma.slug)
  run("UPDATE visits SET at = '2020-01-01T00:00:00.000Z' WHERE link_id = ? AND id IN (SELECT id FROM visits WHERE link_id = ? LIMIT 2)", beta.id, beta.id)
  run("UPDATE visits SET at = ? WHERE link_id = ? AND at > '2021'", new Date(Date.now() - 36e5).toISOString(), beta.id)
  const html = await b.text('/links')
  for (const l of [alpha, beta, gamma]) for (const k of [l.slug, l.code]) { assert.ok(html.includes(`href="${HOST}/${k}" target="_blank"`), k); assert.ok(html.includes(`data-copy="${HOST}/${k}"`), k) }
  assert.match(html, /title="Document"/); assert.match(html, /None yet/); assert.match(html, /Just now/)
  const row = html.split('<tr role="row">').find((r) => r.includes('>Beta<'))!
  assert.match(row, /data-label="Scans">3</); assert.match(row, /data-label="Clicks">0</); assert.match(row, /data-label="Last 30 days">1</)
  assert.deepEqual(order(html), ['Gamma', 'alpha', 'Beta'])
  const want: Record<string, string[]> = { '-made': ['Beta', 'alpha', 'Gamma'], name: ['alpha', 'Beta', 'Gamma'], '-name': ['Gamma', 'Beta', 'alpha'], visits: ['Beta', 'Gamma', 'alpha'], '-visits': ['alpha', 'Gamma', 'Beta'], scans: ['Beta', 'Gamma', 'alpha'], clicks: ['Gamma', 'alpha', 'Beta'], recent: ['Gamma', 'Beta', 'alpha'], '-last': ['alpha', 'Beta', 'Gamma'], url: ['alpha', 'Gamma', 'Beta'], 'l.id; DROP': ['Gamma', 'alpha', 'Beta'], constructor: ['Gamma', 'alpha', 'Beta'] }
  for (const [s, names] of Object.entries(want)) assert.deepEqual(order(await b.text('/links?sort=' + encodeURIComponent(s))), names, s)
})
test('pausing and deleting from the list, keeping the sort', async () => {
  const b = await member(), l = await make(b, 'One'), from = { referer: `${HOST}/links?sort=name` }, other = await member('other@shop.test')
  assert.equal((await other.post(`/links/${l.id}/pause`, { paused: '1' })).status, 404)
  assert.equal((await b.post(`/links/${l.id}/pause`, { paused: '1' }, from)).headers.get('location'), '/links?sort=name')
  assert.equal((await new Browser().go('/' + l.code)).status, 404); assert.match(await b.text('/links'), /Turn back on/)
  await b.post(`/links/${l.id}/pause`, { paused: '' }, from); assert.equal((await new Browser().go('/' + l.code)).status, 302)
  assert.equal((await b.post(`/links/${l.id}/delete`, {}, from)).headers.get('location'), '/links?sort=name'); assert.equal(get('SELECT count(*) AS n FROM links')!.n, 0)
})
test('opening a link from the list is not counted, other visits are', async () => {
  const b = await member(), l = await make(b, 'One'), n = () => all('SELECT id FROM visits').length
  for (const referer of [`${HOST}/links?sort=name`, `${HOST}/links/${l.id}`, `${HOST}/`]) await b.go('/' + l.code, { headers: { referer } })
  assert.equal(n(), 0)
  for (const referer of ['https://elsewhere.test/links', `${HOST}/${l.code}`, '']) await b.go('/' + l.code, { headers: { referer } })
  assert.equal(n(), 3)
})
test('kinds of link and sizes of pictures', () => {
  const kind = (url: string) => kindOf({ url, page: null })[0]
  assert.deepEqual(['https://a.com/', 'https://a.com/m.PDF?x=1', 'https://youtu.be/x', 'https://www.google.com/maps/place/x', 'https://google.com/search', 'https://a.com/p.jpg'].map(kind), ['web', 'document', 'video', 'map', 'web', 'picture'])
  assert.equal(kindOf({ url: '', page: { title: 'x', text: '', items: [] } })[0], 'page')
  assert.deepEqual(pictureSize(Buffer.from(toPng('<svg xmlns="http://www.w3.org/2000/svg" width="40" height="20"/>', 80))), { type: 'png', w: 80, h: 40 })
  assert.deepEqual(pictureSize(Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 4, 0, 0, 0xff, 0xc0, 0, 11, 8, 0, 20, 0, 40, 1, 1, 1])), { type: 'jpeg', w: 40, h: 20 })
  for (const junk of [[], [0xff, 0xd8], [0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0]]) assert.equal(pictureSize(Buffer.from(junk)), undefined)
})

test('a destination without its own picture shows its icon, and big pictures are made small', async (t) => {
  const big = Buffer.from(toPng('<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="600"><filter id="n"><feTurbulence baseFrequency=".9"/></filter><rect width="1200" height="600" filter="url(#n)"/></svg>', 1200)), icon = Buffer.from(toPng('<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><rect width="64" height="64" fill="red"/></svg>', 64))
  const files: Record<string, [string, string | Buffer]> = {
    '/plain': ['text/html', '<title>Plain</title><link rel="stylesheet" href="/a.css"><link href="/i.svg" rel="icon"><link sizes="64x64" rel=\'icon\' href=/i.png><link rel="icon" sizes="16x16" href="/no.png">'],
    '/rich': ['text/html', '<meta property="og:image" content="/big.png"><link rel="icon" href="/i.png">'], '/big.png': ['image/png', big], '/i.png': ['image/png', icon],
  }
  const site = http.createServer((q, s) => { const f = files[q.url!]; s.writeHead(f ? 200 : 404, { 'content-type': f?.[0] ?? 'text/plain' }).end(f?.[1]) }).listen(0, '127.0.0.1')
  await once(site, 'listening'); t.after(() => { site.closeAllConnections(); site.close() })
  // Stands in for the internet, because the app rightly refuses to fetch from this machine.
  const real = http.get, port = (site.address() as AddressInfo).port
  t.mock.method(http, 'get', ((u: URL, o: object, cb: never) => real(new URL(u.pathname, `http://127.0.0.1:${port}`), { ...o, lookup: undefined }, cb)) as never)
  const b = await member(), plain = await make(b, 'Plain', 'http://shop.test/plain'), rich = await make(b, 'Rich', 'http://shop.test/rich')
  await Promise.all([plain, rich].map((l) => checkLink(linkById(l.id)!)))
  const p = linkById(plain.id)!, r = linkById(rich.id)!
  assert.deepEqual([p.has_preview, p.preview_icon, r.has_preview, r.preview_icon], [1, 1, 1, 0])
  const shown = async (id: number) => pictureSize(Buffer.from(await (await b.go(`/links/${id}/preview`)).arrayBuffer()))
  assert.deepEqual(await shown(p.id), { type: 'png', w: 64, h: 64 }); assert.deepEqual(await shown(r.id), { type: 'png', w: 360, h: 180 })
  // Moving the link forgets the old picture, and the list looks at the new place by itself.
  await b.post(`/links/${r.id}/settings`, { url: 'http://shop.test/plain', slug: r.slug, title: 'Rich' })
  for (let i = 0; i < 100 && !linkById(r.id)!.has_preview; i++) { await b.go('/links'); await new Promise((ok) => setTimeout(ok, 20)) }
  assert.equal(linkById(r.id)!.preview_icon, 1)
})
