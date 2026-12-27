import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { beforeEach, test } from 'node:test'
import { all, get, openDb, run } from '../src/db.ts'
import { userByEmail } from '../src/lib/auth.ts'
import { toPng } from '../src/lib/codes.ts'
import { limitsFor } from '../src/lib/plans.ts'
import { setting, saveSetting } from '../src/lib/settings.ts'
import { setupKey } from '../src/routes/account.ts'
import { Browser, fresh, HOST, member, newest, owner, undoNewer } from './helpers.ts'

beforeEach(fresh)
const make = async (b: Browser, extra: Record<string, string> = {}) => { await b.post('/links', { url: 'https://192.0.2.1/menu', ...extra }); return newest() }
const loc = (r: Response) => r.headers.get('location')

test('setup works once and only with the key', async () => {
  const b = new Browser()
  assert.equal((await b.go('/setup?key=wrong')).status, 404)
  assert.equal((await b.go('/setup?key=' + setupKey())).status, 200)
  const key = setupKey(); await owner()
  assert.equal((await b.go('/setup?key=' + key)).status, 404); assert.equal((await b.post('/setup', { key, email: 'x@y.zz', password: 'long-enough-pw', url: HOST })).status, 404)
})
test('make a link, scan it, move it, scan it again', async () => {
  await owner(); const b = await member(), l = await make(b, { slug: 'Summer-Menu', title: 'Window' }), v = new Browser()
  assert.equal(l.slug, 'summer-menu')
  let r = await v.go('/' + l.code); assert.equal(r.status, 302); assert.equal(loc(r), 'https://192.0.2.1/menu'); assert.equal(r.headers.get('cache-control'), 'no-store')
  assert.equal(loc(await v.go('/SUMMER-menu')), 'https://192.0.2.1/menu')
  await b.post(`/links/${l.id}/settings`, { url: 'https://192.0.2.1/xmas?a=1', slug: 'summer-menu', utm_source: 'window' })
  assert.equal(loc(await v.go('/' + l.code)), 'https://192.0.2.1/xmas?a=1&utm_source=window')
  await v.go('/' + l.code, { method: 'HEAD' }); await v.go('/' + l.code, { headers: { 'user-agent': 'Googlebot' } })
  const n = newest(); assert.equal(n.scans, 2); assert.equal(n.clicks, 1)
  assert.equal(get('SELECT count(DISTINCT visitor) AS n FROM visits')!.n, 1)
  assert.doesNotMatch(JSON.stringify(all('SELECT * FROM visits')), /127\.0\.0\.1|Mozilla/)
  const page = await b.text(`/links/${l.id}`); assert.match(page, /Phone/); assert.match(page, /<svg class="map"/)
})
test('codes are case sensitive and never clash with names', async () => {
  const b = await member(), l = await make(b), other = l.code === l.code.toLowerCase() ? l.code.toUpperCase() : l.code.toLowerCase()
  if (other !== l.code) assert.equal((await b.go('/' + other)).status, 404)
  await b.post('/links', { url: 'https://a.com', slug: l.code }); assert.match(b.flash, /already taken/)
  await b.post('/links', { url: 'https://a.com', slug: 'admin' }); assert.match(b.flash, /used by the site/)
})
test('paused, ended, blocked and password links', async () => {
  const boss = await owner(), b = await member('pro@shop.test', 'Pro'), l = await make(b), s = `/links/${l.id}/settings`, base = { url: l.url, slug: l.slug }, v = new Browser()
  await b.post(s, { ...base, paused: '1' }); assert.equal((await v.go('/' + l.code)).status, 404)
  await b.post(s, { ...base, expires_at: '2020-01-01T00:00:00Z' }); assert.equal((await v.go('/' + l.code)).status, 410)
  await b.post(s, { ...base, expires_at: '2020-01-01T00:00:00Z', expired_url: 'https://a.com/over' }); assert.equal(loc(await v.go('/' + l.code)), 'https://a.com/over')
  await b.post(s, { ...base, expires_at: '', password: 'open sesame' })
  const ask = await v.go('/' + l.code); assert.equal(ask.status, 200); assert.doesNotMatch(await ask.text(), /192\.0\.2\.1/)
  assert.equal((await v.post('/' + l.code, { password: 'no' })).status, 422); assert.equal(loc(await v.post('/' + l.code, { password: 'open sesame' })), l.url)
  await v.post('/report', { link: `${HOST}/${l.slug}`, reason: 'Phishing' }); assert.match(await boss.text('/admin/links'), /Phishing/)
  await boss.post(`/admin/links/${l.id}`, { action: 'block', reason: 'Phishing' }); assert.equal((await v.go('/' + l.code)).status, 410)
})
test('the free plan has limits, bonus links raise them, and old links keep working', async () => {
  const boss = await owner(), b = await member()
  for (let i = 0; i < 5; i++) await make(b)
  await make(b); assert.match(b.flash, /5 links in total/); assert.equal(get('SELECT count(*) AS n FROM links')!.n, 5)
  const uid = get("SELECT id FROM users WHERE email = 'cafe@shop.test'")!.id
  await boss.post(`/admin/users/${uid}`, { action: 'bonus', bonus: '1' }); await make(b); assert.equal(get('SELECT count(*) AS n FROM links')!.n, 6)
  const l = newest(); await b.post(`/links/${l.id}/style`, { fg: '#123456' }); assert.match(b.flash, /Any colour.*Pro/)
  await b.post(`/links/${l.id}/style`, { fg: '#800000', pattern: 'circle' }); assert.equal(JSON.parse(newest().design).pattern, 'circle')
  await b.post(`/links/${l.id}/style`, { format: 'aztec' }); assert.match(b.flash, /Pro/)
  assert.equal((await b.go('/bulk')).status, 422); assert.equal((await b.go('/links/export.csv')).status, 422)
  assert.equal((await new Browser().go('/' + l.code)).status, 302)
})
test('deleting links makes room, but the monthly limit still holds', async () => {
  const b = await member()
  for (let i = 0; i < 10; i++) { const l = await make(b); await b.post(`/links/${l.id}/delete`) }
  assert.equal(get('SELECT count(*) AS n FROM links')!.n, 0); await make(b); assert.match(b.flash, /all 10/)
})
test('after leaving a paid plan, links over the total keep working but cannot be sent elsewhere', async () => {
  const b = await member('cafe@shop.test', 'Pro'), made: ReturnType<typeof newest>[] = []
  for (let i = 0; i < 7; i++) made.push(await make(b))
  const urlOf = (l: any) => get('SELECT url FROM links WHERE id = ?', l.id)!.url, save = (l: any, url: string, more = {}) => b.post(`/links/${l.id}/settings`, { url, slug: l.slug, title: l.title, ...more })
  run("UPDATE users SET plan_id = (SELECT id FROM plans WHERE name = 'Free')")
  await save(made[4], 'https://new.example/5'); assert.equal(urlOf(made[4]), 'https://new.example/5')
  const no = await save(made[5], 'https://new.example/6'); assert.equal(no.status, 422); assert.match(await no.text(), /over the number your plan includes/); assert.equal(urlOf(made[5]), made[5].url)
  assert.match(await b.text(`/links/${made[5].id}/settings`), /readonly/); assert.doesNotMatch(await b.text(`/links/${made[4].id}/settings`), /readonly/)
  assert.equal((await save(made[5], made[5].url, { expired_url: 'https://new.example/x' })).status, 422)
  await save(made[5], made[5].url, { title: 'Van', paused: '1' }); assert.deepEqual({ ...get('SELECT title, paused FROM links WHERE id = ?', made[5].id)! }, { title: 'Van', paused: 1 })
  assert.equal((await new Browser().go('/' + made[6].code)).status, 302)
  await b.post(`/links/${made[0].id}/delete`); await save(made[5], 'https://new.example/6'); assert.equal(urlOf(made[5]), 'https://new.example/6')
})
test('lowering the limits spares existing accounts until they change plan', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qrl-')), file = path.join(dir, 'qricklinks.db')
  try {
    openDb(dir)
    run("UPDATE plans SET limits = json_remove(json_set(limits, '$.links', json(CASE name WHEN 'Free' THEN '10' WHEN 'Pro' THEN '200' ELSE 'null' END), '$.stats_days', CASE name WHEN 'Free' THEN 30 ELSE 730 END), '$.total_links')")
    for (const p of ['Free', 'Pro', 'Business']) run('INSERT INTO users (email, plan_id, created_at) VALUES (?, (SELECT id FROM plans WHERE name = ?), ?)', p, p, '2026-12-01')
    openDb(':memory:')
    const old = new DatabaseSync(file); undoNewer(old); old.exec('PRAGMA user_version = 2'); old.close(); openDb(dir)
    const of = (email: string) => { const L = limitsFor(userByEmail(email)!); return [L.total_links ?? null, L.links, L.stats_days] }
    assert.deepEqual(['Free', 'Pro', 'Business'].map(of), [[null, 10, 30], [null, 200, 730], [null, null, 730]])
    for (const p of ['Free', 'Pro', 'Business']) run('INSERT INTO users (email, plan_id, created_at) VALUES (?, (SELECT id FROM plans WHERE name = ?), ?)', 'new' + p, p, '2026-12-28')
    assert.deepEqual(['newFree', 'newPro', 'newBusiness'].map(of), [[5, 10, 30], [100, 200, 365], [null, 1000, 730]])
    run("UPDATE users SET plan_id = (SELECT id FROM plans WHERE name = 'Free') WHERE email = 'Pro'"); assert.deepEqual(of('Pro'), [5, 10, 30])
  } finally { openDb(':memory:'); fs.rmSync(dir, { recursive: true, force: true }) }
})
test('failed links do not use up the allowance', async () => {
  const b = await member(); await make(b, { slug: 'taken' }); await make(b, { slug: 'taken' }); await b.post('/links', { url: 'nope' })
  assert.deepEqual(all('SELECT metric, count FROM usage ORDER BY metric').map((r) => ({ ...r })), [{ metric: 'custom_names', count: 1 }, { metric: 'links', count: 1 }])
})
test('nobody can see or change what belongs to someone else', async () => {
  await owner(); const a = await member('a@shop.test'), b = await member('b@shop.test'), l = await make(a)
  for (const p of ['', '/style', '/settings', '/code.svg', '/code.png', '/preview', '/preview.svg', '/visits.csv']) assert.equal((await b.go(`/links/${l.id}${p}`)).status, 404, p)
  for (const p of ['/style', '/settings', '/delete', '/check']) assert.equal((await b.post(`/links/${l.id}${p}`, { url: 'https://evil.com', slug: 'x1' })).status, 404, p)
  assert.equal(newest().url, l.url)
  for (const p of ['', '/users', '/links', '/plans', '/settings', '/backup']) { assert.equal((await b.go('/admin' + p)).status, 404); assert.equal((await new Browser().go('/admin' + p)).status, 302) }
  assert.equal((await b.post('/admin/settings', { site_name: 'Hacked' })).status, 404)
})
test('forms from other websites are refused', async () => {
  const b = await member()
  assert.equal((await b.post('/links', { url: 'https://a.com' }, { 'sec-fetch-site': 'cross-site' })).status, 403)
  assert.equal((await b.go('/links', { method: 'POST', body: new URLSearchParams({ url: 'https://a.com' }) })).status, 403)
  assert.equal((await b.go('/links', { method: 'POST', body: new URLSearchParams({ url: 'https://a.com' }), headers: { origin: 'http://evil.test' } })).status, 403)
  assert.equal((await b.go('/links', { method: 'POST', body: new URLSearchParams({ url: 'https://192.0.2.1' }), headers: { origin: HOST } })).status, 303)
})
test('what people type is shown as text, not run', async () => {
  const b = await member(); await make(b, { title: '<script>alert(1)</script>' }); const l = newest()
  for (const p of ['/links', `/links/${l.id}`, `/links/${l.id}/style`, `/links/${l.id}/settings`]) assert.doesNotMatch(await b.text(p), /<script>alert/)
  await b.post(`/links/${l.id}/style`, { caption: '"/><script>x' }); assert.doesNotMatch(await b.text(`/links/${l.id}/code.svg`), /<script/)
  await b.post(`/links/${l.id}/style`, { fg: '#000"/><script>' }); assert.match(b.flash, /Colours should/)
})
test('logos: real pictures only, and they appear in the code', async () => {
  const b = await member('pro@shop.test', 'Pro'), l = await make(b)
  const up = async (data: Uint8Array, name: string) => { const f = new FormData(); f.set('logo', new File([data as Uint8Array<ArrayBuffer>], name)); await b.post(`/links/${l.id}/style`, f) }
  await up(new TextEncoder().encode('<svg onload="x"/>'), 'x.png'); assert.match(b.flash, /PNG or JPEG/)
  await up(toPng('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 9 9"><circle cx="4" cy="4" r="4"/></svg>', 50), 'ok.png')
  assert.match(await b.text(`/links/${l.id}/code.svg`), /<image /)
  const png = await b.go(`/links/${l.id}/code.png?size=600&download=1`); assert.equal(png.headers.get('content-type'), 'image/png'); assert.match(png.headers.get('content-disposition')!, /attachment/)
})
test('styles are saved, limited and used for new links', async () => {
  const b = await member(); await b.post('/styles', { name: 'House', fg: '#800000', bg: '#ffffff', pattern: 'rounded', eyes: 'circle', margin: '4', ecc: 'M', is_default: '1' })
  await make(b); assert.equal(JSON.parse(newest().design).fg, '#800000')
  await b.post('/styles', { name: 'Two', fg: '#000000', bg: '#ffffff' }); assert.match(b.flash, /includes 1/)
})
test('log in, wrong password, reset, suspend', async () => {
  const boss = await owner(), b = await member(), v = new Browser()
  assert.equal((await v.post('/login', { email: 'cafe@shop.test', password: 'wrong' })).status, 422)
  const log: string[] = [], was = console.log; console.log = (s: string) => log.push(s)
  await v.post('/forgot', { email: 'cafe@shop.test' }); console.log = was
  const link = log.join('').match(/http:\/\/links\.test(\/reset\/\S+)/)![1]
  assert.equal(loc(await v.post(link, { password: 'brand-new-password' })), '/login'); assert.equal((await v.post(link, { password: 'brand-new-password' })).status, 410)
  assert.equal((await b.go('/links')).status, 302, 'old sessions end')
  assert.equal(loc(await v.post('/login', { email: 'CAFE@shop.test', password: 'brand-new-password', next: '//evil.com' })), '/links')
  const l = await make(v), uid = l.user_id
  await boss.post(`/admin/users/${uid}`, { action: 'suspend' }); assert.equal((await v.go('/links')).status, 302); assert.equal((await new Browser().go('/' + l.code)).status, 410)
  await boss.post(`/admin/users/${uid}`, { action: 'restore' }); await boss.post(`/admin/users/${uid}`, { action: 'password' })
  const temp = boss.flash.match(/: (\S+) {2}Send/)![1]; assert.equal(loc(await v.post('/login', { email: 'cafe@shop.test', password: temp })), '/account'); assert.equal(loc(await v.go('/links')), '/account')
})
test('password guessing is slowed down', async () => { await member(); const v = new Browser(); let last = ''; for (let i = 0; i < 12; i++) last = await (await v.post('/login', { email: 'cafe@shop.test', password: 'x' })).text(); assert.match(last, /Too many attempts/) })
test('bulk create reports problems by row', async () => {
  const b = await member('biz@shop.test', 'Business'), f = new FormData()
  f.set('csv', new File(['url,title,name,gtin\nhttps://192.0.2.1/a,Red,red-mug,9506000134352\nnope,Bad,,\nhttps://192.0.2.1/b,Blue,red-mug,\n'], 'x.csv'))
  const t = await (await b.post('/bulk', f)).text(); assert.match(t, /1 link made/); assert.match(t, /Row 3/); assert.match(t, /Row 4.*already taken/s)
  const l = newest(); assert.equal(l.gtin, '09506000134352'); await b.post(`/links/${l.id}/style`, { format: 'gs1-digital-link' })
  assert.equal((await new Browser().go(`/${l.code}/01/${l.gtin}`)).status, 302); assert.equal((await new Browser().go(`/${l.code}/01/123`)).status, 404)
  assert.match(await b.text('/links/export.csv'), /red-mug/)
})
test('the API', async () => {
  const b = await member('biz@shop.test', 'Business'), key = (await (await b.post('/account/keys', { name: 'Shop' })).text()).match(/qrl_[\w-]+/)![0]
  const api = (method: string, path: string, body?: unknown, k = key) => new Browser().go('/api/v1' + path, { method, body: body === undefined ? undefined : JSON.stringify(body), headers: { authorization: `Bearer ${k}`, 'content-type': 'application/json' } })
  assert.equal((await api('GET', '/links', undefined, 'qrl_nope')).status, 401)
  const r = await api('POST', '/links', { url: 'https://192.0.2.1', slug: 'api-one', tags: ['a', 'b'], design: { fg: '#123456', pattern: 'circle' } }); assert.equal(r.status, 201); const l = await r.json() as any
  assert.equal(l.link, `${HOST}/api-one`); assert.deepEqual(l.tags, ['a', 'b']); assert.equal(l.design.fg, '#123456')
  assert.equal((await api('PATCH', `/links/${l.id}`, { paused: true })).status, 200); assert.equal((await new Browser().go('/api-one')).status, 404)
  assert.equal((await api('PATCH', `/links/${l.id}`, { paused: 'false' })).status, 422)
  assert.equal((await api('POST', '/links', { url: 5 })).status, 422); assert.equal((await api('POST', '/links', [])).status, 422)
  assert.equal(((await (await api('GET', `/links/${l.id}/stats`)).json()) as any).total, 0); assert.match(await (await api('GET', `/links/${l.id}/code.svg`)).text(), /^<svg/)
  assert.equal((await api('DELETE', `/links/${l.id}`)).status, 204); assert.equal((await api('GET', `/links/${l.id}`)).status, 404)
  run("UPDATE users SET plan_id = 1"); assert.equal((await api('GET', '/links')).status, 402)
})
test('a customer\'s own address serves only their links', async () => {
  await owner(); const a = await member('pro@shop.test', 'Pro'), b = await member('b@shop.test'), mine = await make(a), theirs = await make(b)
  await a.post('/domains', { host: 'https://go.shop.test/' }); const d = get('SELECT * FROM domains')!; assert.equal(d.host, 'go.shop.test')
  const v = new Browser(), at = (p: string) => v.go('http://go.shop.test' + p)
  run("UPDATE domains SET verified_at = '2026-01-01'")
  assert.equal(loc(await at('/' + mine.code)), mine.url); assert.equal(newest().id, theirs.id); assert.equal((await at('/' + theirs.code)).status, 404); assert.equal(loc(await at('/')), HOST)
  assert.equal((await at('/login')).status, 404); assert.equal((await at('/assets/style.css')).status, 200)
  await a.post(`/links/${mine.id}/settings`, { url: mine.url, slug: mine.slug, domain_id: String(d.id) }); assert.match(await a.text(`/links/${mine.id}/style`), /https:\/\/go\.shop\.test\//)
  assert.equal((await v.go('/internal/tls-check?domain=go.shop.test')).status, 200); assert.equal((await v.go('/internal/tls-check?domain=evil.test')).status, 404)
})
test('admin can change prices, offers, looks and settings', async () => {
  const boss = await owner(), pro = get("SELECT * FROM plans WHERE name = 'Pro'")!, limits = JSON.parse(pro.limits)
  const f: Record<string, string> = { name: 'Pro', price_month: '£12.50', price_year: '120', offer_on: '1', offer_name: 'New year', offer_month: '6', offer_year: '60', offer_ends: '2999-01-01' }
  for (const [k, v] of Object.entries(limits)) if (v !== false && v !== null) f[k] = v === true ? '1' : String(v)
  await boss.post(`/admin/plans/${pro.id}`, f); assert.match(await new Browser().text('/pricing'), /£12\.50.*£6.*New year/s)
  await boss.post('/admin/settings', { public_url: 'https://qr.example.com/', site_name: 'Codey', brand_color: '#00aa88', ink_color: '#101010', smtp_pass: '' })
  assert.match(await new Browser().text('/'), /Codey/); assert.match(await new Browser().text('/'), /--brand:#00aa88/)
  await boss.post('/admin/settings', { stripe_secret: 'pk_live_x' }); assert.match(boss.flash, /not a Stripe secret/)
  const free = get("SELECT id FROM plans WHERE name = 'Free'")!.id; await boss.post(`/admin/plans/${free}`, { name: 'Free', price_month: '5', price_year: '50' }); assert.match(boss.flash, /Keep this plan free/)
  for (const p of ['', '/users', '/users/1', '/links', '/plans', '/settings']) assert.equal((await boss.go('/admin' + p)).status, 200, p)
  const file = Buffer.from(await (await boss.go('/admin/backup')).arrayBuffer()); assert.equal(file.subarray(0, 15).toString(), 'SQLite format 3')
})
test('accounts must confirm their email once mail is set up', async () => {
  saveSetting('smtp_host', '127.0.0.1'); saveSetting('smtp_port', '1'); const was = console.error; console.error = () => {}
  const b = await member(); console.error = was; await make(b).catch(() => {}); assert.match(b.flash, /Confirm your email/); assert.equal(get('SELECT count(*) AS n FROM links')!.n, 0)
})
test('people can take their data and leave', async () => {
  const b = await member(), l = await make(b); await new Browser().go('/' + l.code)
  assert.equal((JSON.parse(await b.text('/account/export.json'))).links[0].visits.length, 1)
  await b.post('/account/delete', { confirm: 'wrong' }); assert.ok(get("SELECT 1 FROM users WHERE email = 'cafe@shop.test'"))
  assert.equal((await b.post('/account/delete', { confirm: 'cafe@shop.test' })).status, 200); assert.equal(get('SELECT count(*) AS n FROM visits')!.n, 0); assert.equal((await b.go('/' + l.code)).status, 404)
})
test('without Stripe, people can ask to be told', async () => { const b = await member(), p = get("SELECT id FROM plans WHERE name = 'Pro'")!.id; await b.go(`/billing/start?plan=${p}&interval=month`); assert.match(b.flash, /on the list/); assert.equal(get('SELECT count(*) AS n FROM plan_interest')!.n, 1) })

test('moving to a new domain keeps codes printed with the old one working', async () => {
  const boss = await owner(), b = await member(), l = await make(b), v = new Browser(), tls = async (d: string) => (await v.go('/internal/tls-check?domain=' + d)).status
  await boss.post('/admin/settings', { public_url: 'https://old.example.com' })
  assert.equal(setting('old_addresses'), 'links.test')
  // The form always sends both fields, so the change has to win over the list that was on the page.
  await boss.post('/admin/settings', { public_url: 'https://new.example', old_addresses: '' })
  assert.equal(setting('old_addresses'), 'old.example.com')
  assert.equal(await tls('new.example'), 200); assert.equal(await tls('old.example.com'), 200); assert.equal(await tls('evil.test'), 404)
  assert.equal(loc(await v.go('https://old.example.com/' + l.code)), l.url); assert.equal(loc(await v.go('https://new.example/' + l.code)), l.url)
  assert.match(await b.text(`/links/${l.id}/style`), /https:\/\/new\.example\//)
  await b.post('/links', { url: `https://old.example.com/${l.code}` }); assert.match(b.flash, /already one of our short links/)
  await boss.post('/admin/settings', { old_addresses: 'https://Older.example.com/, old.example.com' }); assert.equal(setting('old_addresses'), 'older.example.com, old.example.com')
  await boss.post('/admin/settings', { old_addresses: 'nonsense' }); assert.match(boss.flash, /not an address/)
  await boss.post('/admin/settings', { public_url: 'https://old.example.com' }); assert.equal(setting('old_addresses'), 'older.example.com, new.example')
})
test('an address that is not proper text is a normal "not found"', async () => { for (const p of ['/%25', '/%25zz', '/%E0%A4%A']) assert.equal((await new Browser().go(p)).status, 404, p) })
test('pages that have run out or are not in the plan say something useful', async () => {
  const b = await member(); await make(b, { title: 'Only one' })
  assert.match(await b.text('/links?page=99'), /Only one/); assert.match(await b.text('/bulk'), /Not in your plan.*href="\/pricing"/s)
  assert.match(await b.text('/styles'), /studio\.js/); await b.post('/styles', { name: 'House', fg: '#000000', bg: '#ffffff' }); assert.doesNotMatch(await b.text('/styles'), /studio\.js/)
})

test('a new version is never drawn with an old style sheet, and private files are never cached for others', async () => {
  const v = new Browser(), css = (await v.text('/')).match(/href="(\/assets\/v-[0-9a-f]{12}\/style\.css)"/)![1], r = await v.go(css), cache = async (b: Browser, p: string) => (await b.go(p)).headers.get('cache-control')
  assert.equal(r.status, 200); assert.match(r.headers.get('cache-control')!, /immutable/); assert.match(await r.text(), /\.dots i/)
  const at = css.replace('style.css', ''); for (const f of ['app.js', 'maker.js', 'studio.js', 'qr-render.js', 'glyphs.js', 'vendor/qrcode.js', 'fonts/gabarito-latin-wght-normal.woff2']) assert.equal((await v.go(at + f)).status, 200, f)
  assert.equal(await cache(v, '/assets/v-000000000000/style.css'), 'no-store'); assert.equal(await cache(v, '/assets/style.css'), 'no-store'); assert.equal((await v.go(at + '../../package.json')).status, 404)
  const b = await member('biz@shop.test', 'Business'), l = await make(b)
  for (const p of ['/links/export.csv', `/links/${l.id}/visits.csv`, `/links/${l.id}/preview.svg`, '/account/export.json']) { assert.equal((await b.go(p)).status, 200, p); assert.match((await cache(b, p))!, /private, no-store/, p); assert.match((await cache(v, p))!, /no-store/, p) }
})
