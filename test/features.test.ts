import assert from 'node:assert/strict'
import { beforeEach, test } from 'node:test'
import { all, get, run } from '../src/db.ts'
import { matchRule, type Rule } from '../src/lib/pages.ts'
import { saveSetting } from '../src/lib/settings.ts'
import { Browser, fresh, member, newest, owner, PHONE } from './helpers.ts'

beforeEach(fresh)
const loc = (r: Response) => r.headers.get('location')
const ANDROID = 'Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36'
const PC = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36'
const as = (ua: string) => ({ headers: { 'user-agent': ua } })
const plan = (name: string) => JSON.parse(get('SELECT limits FROM plans WHERE name = ?', name)!.limits)

test('a page holds several links, counts presses and keeps to the plan', async () => {
  const b = await member(), v = new Browser()
  await b.post('/links/page', { title: 'Corner Cafe', slug: 'corner' }); const l = newest(); assert.equal(l.slug, 'corner')
  await b.post(`/links/${l.id}/page`, { title: 'Corner <b>Cafe', text: 'Open daily', id_0: '', label_0: 'Menu', url_0: '192.0.2.1/menu', id_1: '', label_1: 'Call us', url_1: 'tel:+44 1234 567890' })
  const items = JSON.parse(newest().page).items; assert.equal(items.length, 2); assert.equal(items[1].url, 'tel:+441234567890')
  const r = await v.go('/' + l.code), text = await r.text(); assert.equal(r.status, 200); assert.match(text, /Corner &lt;b&gt;Cafe/); assert.match(text, /Menu/)
  assert.equal(newest().scans, 1)
  assert.equal(loc(await v.go(`/${l.slug}/go/${items[0].id}`)), items[0].url); assert.equal((await v.go(`/${l.slug}/go/nope`)).status, 404)
  await v.go(`/${l.slug}/go/${items[0].id}`, as('Googlebot')); assert.equal(get('SELECT sum(n) AS n FROM taps')!.n, 1)
  assert.match(text, new RegExp(`href="tel:\\+441234567890" ping="/${l.code}/go/${items[1].id}"`)); assert.equal((await v.post(`/${l.code}/go/${items[1].id}`)).status, 204); assert.equal(get('SELECT sum(n) AS n FROM taps')!.n, 2)
  assert.match(await b.text(`/links/${l.id}`), /Links pressed/)
  for (const bad of ['javascript:alert(1)', 'tel:javascript', 'mailto:a@b.cc?bcc=x@y.zz', 'data:text/html,x']) await b.post(`/links/${l.id}/page`, { title: 'X', label_0: 'Bad', url_0: bad })
  assert.equal(JSON.parse(newest().page).items.length, 2)
  await b.post('/links/page', { title: 'Second' }); assert.equal(get('SELECT count(*) AS n FROM links')!.n, plan('Free').pages)
})
test('moving a link up a page keeps its count', async () => {
  const b = await member(); await b.post('/links/page', { title: 'P' }); const l = newest(), p = `/links/${l.id}/page`
  await b.post(p, { title: 'P', label_0: 'One', url_0: 'https://192.0.2.1/1', label_1: 'Two', url_1: 'https://192.0.2.1/2' })
  const [x, y] = JSON.parse(newest().page).items
  await b.post(p, { title: 'P', id_0: x.id, label_0: x.label, url_0: x.url, id_1: y.id, label_1: y.label, url_1: y.url, up: '1' })
  assert.deepEqual(JSON.parse(newest().page).items.map((i: { id: string }) => i.id), [y.id, x.id])
})
test('a page behind a password gives nothing away and still works once it is opened', async () => {
  const b = await member('pro@shop.test', 'Pro'), v = new Browser(); await b.post('/links/page', { title: 'Secret' }); const l = newest()
  await b.post(`/links/${l.id}/page`, { title: 'Secret', label_0: 'Plans', url_0: 'https://192.0.2.1/plans' })
  await b.post(`/links/${l.id}/settings`, { slug: l.slug, password: 'open sesame' })
  const item = JSON.parse(newest().page).items[0]
  assert.doesNotMatch(await v.text('/' + l.code), /Plans/); assert.equal(loc(await v.go(`/${l.code}/go/${item.id}`)), '/' + l.code)
  assert.match(await (await v.post('/' + l.code, { password: 'open sesame' })).text(), /192\.0\.2\.1\/plans/)
})
test('people go to different places by phone, country and date', async () => {
  const free = await member(), b = await member('pro@shop.test', 'Pro'), v = new Browser(), base = 'https://192.0.2.1/'
  await b.post('/links', { url: base }); const l = newest(), s = `/links/${l.id}/settings`
  await b.post(s, { url: base, slug: l.slug, rule_device_0: 'ios', rule_url_0: base + 'apple', rule_device_1: 'android', rule_url_1: base + 'google', rule_from_2: '2020-01-01T00:00:00Z', rule_to_2: '2021-01-01T00:00:00Z', rule_url_2: base + 'old' })
  assert.equal(JSON.parse(newest().rules).length, 3)
  assert.equal(loc(await v.go('/' + l.code, as(PHONE))), base + 'apple'); assert.equal(loc(await v.go('/' + l.code, as(ANDROID))), base + 'google'); assert.equal(loc(await v.go('/' + l.code, as(PC))), base)
  await free.post('/links', { url: base }); const f = newest()
  await free.post(`/links/${f.id}/settings`, { url: base, slug: f.slug, rule_device_0: 'ios', rule_url_0: base + 'apple' }); assert.equal(newest().rules, '[]')
  const rule = (r: Partial<Rule>): Rule => ({ device: '', country: '', from: '', to: '', url: 'x', ...r }), who = { device: 'Phone', os: 'iOS', country: 'FR' }
  assert.ok(matchRule([rule({ country: 'FR', device: 'ios' })], who)); assert.ok(!matchRule([rule({ country: 'GB', device: 'ios' })], who))
  assert.ok(matchRule([rule({ from: '2026-01-01' })], who, '2026-01-01')); assert.ok(!matchRule([rule({ to: '2026-01-01' })], who, '2026-01-01'))
})

/** Invites someone and returns the link they would be sent. */
async function invited(b: Browser, email: string, role = 'editor') { return (await (await b.post('/account/team', { email, role })).text()).match(/\/account\/join\/[\w-]+/)?.[0] ?? '' }
async function teamOf(role: string) {
  await owner(); const boss = await member('boss@shop.test', 'Business'), pal = await member('pal@shop.test')
  await boss.post('/links', { url: 'https://192.0.2.1/boss', slug: 'bosslink' }); const l = newest()
  const join = await invited(boss, 'pal@shop.test', role); assert.ok(join); await pal.post(join)
  return { boss, pal, l, join, bossId: l.user_id as number }
}
test('an editor works on the owner\'s links but never on their account', async () => {
  const { boss, pal, l, join, bossId } = await teamOf('editor')
  assert.match(await pal.text('/links'), /bosslink/); assert.match(await pal.text('/links'), /You are working in/)
  await pal.post('/links', { url: 'https://192.0.2.1/new' }); assert.equal(newest().user_id, bossId)
  await pal.post(`/links/${l.id}/settings`, { url: 'https://192.0.2.1/moved', slug: l.slug }); assert.equal(get('SELECT url FROM links WHERE id = ?', l.id)!.url, 'https://192.0.2.1/moved')
  const account = await pal.text('/account'); assert.match(account, /pal@shop\.test/)
  assert.doesNotMatch(await pal.text('/account/export.json'), /bosslink/)
  await pal.post('/domains', { host: 'go.evil.test' }); assert.equal(get('SELECT count(*) AS n FROM domains')!.n, 0)
  assert.equal((await new Browser().go(join)).status, 302); assert.equal((await pal.go(join)).status, 410)
  await pal.post('/account/team/switch'); assert.doesNotMatch(await pal.text('/links'), /bosslink/); assert.equal((await pal.go(`/links/${l.id}`)).status, 404)
  await pal.post('/account/team/switch', { account: String(bossId) }); assert.match(await pal.text('/links'), /bosslink/)
  await boss.post(`/account/team/members/${get('SELECT id FROM members')!.id}`, { action: 'remove' })
  assert.equal((await pal.go(`/links/${l.id}`)).status, 404); await pal.post('/account/team/switch', { account: String(bossId) }); assert.doesNotMatch(await pal.text('/links'), /bosslink/)
})
test('a viewer can look but change nothing', async () => {
  const { pal, l } = await teamOf('viewer'), before = JSON.stringify(all('SELECT * FROM links'))
  assert.equal((await pal.go(`/links/${l.id}`)).status, 200)
  for (const p of ['/links', '/links/page', '/bulk', '/styles', `/links/${l.id}/settings`, `/links/${l.id}/style`, `/links/${l.id}/delete`, `/links/${l.id}/check`]) await pal.post(p, { url: 'https://192.0.2.1/x', title: 'x', name: 'x', slug: 'x' })
  assert.equal(JSON.stringify(all('SELECT * FROM links')), before); assert.equal(get('SELECT count(*) AS n FROM themes')!.n, 0)
  assert.equal(loc(await pal.go(`/links/${l.id}/settings`)), `/links/${l.id}`)
})
test('an owner who runs the site does not hand over admin', async () => {
  const boss = await owner(), pal = await member('pal@shop.test'); run("UPDATE users SET plan_id = (SELECT id FROM plans WHERE name = 'Business'), plan_source = 'manual' WHERE is_admin = 1")
  await pal.post(await invited(boss, 'pal@shop.test')); assert.match(await pal.text('/links'), /You are working in/)
  assert.notEqual((await pal.go('/admin')).status, 200); assert.doesNotMatch(await pal.text('/links'), /href="\/admin"/)
})
test('places in a team follow the plan', async () => {
  const { boss, pal, l } = await teamOf('editor'); const free = await member('free@shop.test')
  assert.equal(await invited(free, 'x@y.test'), '')
  run("UPDATE plans SET limits = json_set(limits, '$.seats', 2) WHERE name = 'Business'"); assert.equal(await invited(boss, 'third@shop.test'), '')
  run("UPDATE plans SET limits = json_set(limits, '$.seats', 1) WHERE name = 'Business'"); assert.equal((await pal.go(`/links/${l.id}`)).status, 404)
  run("UPDATE plans SET limits = json_set(limits, '$.seats', 5) WHERE name = 'Business'"); assert.equal((await pal.go(`/links/${l.id}`)).status, 200)
  run('UPDATE users SET suspended_at = ? WHERE id = ?', new Date().toISOString(), l.user_id); assert.equal((await pal.go(`/links/${l.id}`)).status, 404)
})
test('only the owner can manage their team, and old invitations stop working', async () => {
  const { boss, pal } = await teamOf('viewer'), other = await member('other@shop.test'), id = get('SELECT id FROM members')!.id
  for (const b of [pal, other]) await b.post(`/account/team/members/${id}`, { role: 'editor' }); assert.equal(get('SELECT role FROM members')!.role, 'viewer')
  const join = await invited(boss, 'late@shop.test'); run("UPDATE invites SET expires_at = '2020-01-01'"); assert.equal((await other.post(join)).status, 410)
  await invited(boss, 'gone@shop.test'); const i = get('SELECT id FROM invites ORDER BY id DESC')!.id
  await other.post(`/account/team/invites/${i}/delete`); assert.ok(get('SELECT 1 FROM invites WHERE id = ?', i)); await boss.post(`/account/team/invites/${i}/delete`); assert.ok(!get('SELECT 1 FROM invites WHERE id = ?', i))
})
test('someone invited can sign up even when new accounts are closed', async () => {
  const { boss } = await teamOf('editor'); saveSetting('signups', 'off')
  const join = await invited(boss, 'new@shop.test'), b = new Browser(), data = { email: 'new@shop.test', password: 'another-password' }
  await b.post('/signup', data); await b.post('/signup', { ...data, next: '/account/join/made-up' }); assert.ok(!get("SELECT 1 FROM users WHERE email = 'new@shop.test'"))
  assert.equal(loc(await b.post('/signup', { ...data, next: join })), join); await b.post(join); assert.match(await b.text('/links'), /bosslink/)
})
test('every plan amount can be changed in Admin', async () => {
  const boss = await owner(), id = get("SELECT id FROM plans WHERE name = 'Free'")!.id, form = await boss.text('/admin/plans')
  for (const k of ['total_links', 'links', 'pages', 'seats', 'routing', 'unbranded']) assert.match(form, new RegExp(`name="[^"]*${k}"`), k)
  const pub = new Browser(); await boss.post(`/admin/plans/${id}`, { name: 'Free', price_month: '0', price_year: '0', total_links: '2', links: '7', pages: '3', seats: '0', stats_days: '30', routing: '1' })
  const L = plan('Free'); assert.deepEqual([L.total_links, L.links, L.pages, L.seats, L.routing, L.unbranded], [2, 7, 3, 1, true, false])
  assert.match(await pub.text('/pricing'), /Links in total:?\s*(<[^>]*>)*\s*2\b/i)
  const b = await member(); for (let i = 0; i < 3; i++) await b.post('/links', { url: 'https://192.0.2.1/' }); assert.equal(get('SELECT count(*) AS n FROM links')!.n, 2)
})
test('the API makes pages and rules', async () => {
  const b = await member('biz@shop.test', 'Business'), key = (await (await b.post('/account/keys', { name: 'k' })).text()).match(/class="keybox">([^<]+)</)?.[1]
  assert.ok(key, 'key'); const call = (body: object) => new Browser().go('/api/v1/links', { method: 'POST', body: JSON.stringify(body), headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' } })
  const r = await call({ page: { title: 'Hi', items: [{ label: 'A', url: 'https://192.0.2.1/a' }] } }); assert.equal(r.status, 201, await r.clone().text())
  assert.equal((await call({ url: 'https://192.0.2.1/', rules: [{ device: 'ios', url: 'https://192.0.2.1/i' }] })).status, 201); assert.equal(JSON.parse(newest().rules)[0].device, 'ios')
  assert.ok((await call({ url: 'https://192.0.2.1/', rules: [{ device: 'toaster', url: 'https://192.0.2.1/i' }] })).status >= 400)
})
